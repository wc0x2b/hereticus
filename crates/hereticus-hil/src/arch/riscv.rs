//! The rules of the IL view of RISC-V code.

use hereticus_il::Width;
use hereticus_il::arch::Insn;
use hereticus_il::arch::riscv::{self, Op};
use hereticus_il::tree::{BinaryOp, Expr, Line, Relation, Shift, ShiftSpelling, UnaryOp};

use super::{Reading, Rules};
use crate::build;

/// The rules of RISC-V code, of 32 and 64 bits.
pub(super) struct RiscV;

impl Rules for RiscV {
    fn own_statement(&self, insn: &Insn, shown: &[&Expr], _reading: &mut Reading) -> Option<Line> {
        let op = riscv::op_of(insn)?;
        let (dest, sources) = shown.split_first()?;
        let value = match sources {
            [source] => of_one(op, insn, source)?,
            [left, right] => word_operation(op, insn, left, right)
                .or_else(|| address_of_element(op, left, right))
                .or_else(|| of_two(op, left, right))?,
            _ => return None,
        };
        Some(build::one(build::assign(dest, value)))
    }

    /// `auipc` gives the page of an address, 4096 bytes from the program
    /// counter for each unit it holds.
    fn forms_page(&self, insn: &Insn) -> bool {
        riscv::op_of(insn) == Some(Op::Auipc)
    }

    fn forms_upper_part(&self, insn: &Insn) -> bool {
        matches!(riscv::op_of(insn), Some(Op::Auipc | Op::Lui))
    }

    /// The IL holds the constant of `lui` shifted.
    fn upper_half_shift(&self, _insn: &Insn) -> Option<u32> {
        Some(0)
    }
}

/// `name(arguments)`.
fn apply<const COUNT: usize>(name: &str, arguments: [Expr; COUNT]) -> Expr {
    Expr::Apply(Box::new(Expr::Name(name.to_string())), arguments.into())
}

/// The low 32 bits of `value` with copies of their sign above, as each
/// instruction on a word leaves its result in a 64-bit register.
fn signed_word(value: Expr) -> Expr {
    apply("sxtw", [value])
}

/// The low 32 bits of `value` with zeros above.
fn unsigned_word(value: &Expr) -> Expr {
    apply("uxtw", [value.clone()])
}

fn shifted(shift: Shift) -> BinaryOp {
    BinaryOp::Shift(shift, ShiftSpelling::Operator)
}

/// The value of an instruction that reads one operand, where the name it
/// prints says less than it does.
fn of_one(op: Op, insn: &Insn, source: &Expr) -> Option<Expr> {
    let name = match op {
        Op::Addiw => "sxtw",
        Op::AddUw => "uxtw",
        Op::SextB => "sxtb",
        Op::SextH => "sxth",
        Op::ZextH | Op::ZextHWide => "uxth",
        // `zext.b`, the only alias of `andi` with one source.
        Op::Andi => "uxtb",
        Op::OrcB => "orc_b",
        Op::Subw => {
            let negated = Expr::Unary(UnaryOp::Negate, Box::new(source.clone()));
            return Some(signed_word(negated));
        }
        // `fcvt.w.d` and its kin name the type they give and the one they
        // read.
        _ if is_conversion(op) => return Some(apply(&conversion_name(insn), [source.clone()])),
        _ => return None,
    };
    Some(apply(name, [source.clone()]))
}

fn is_conversion(op: Op) -> bool {
    op.name().starts_with("fcvt.")
}

/// The name of a conversion as a function, as `fcvt_w_d`.
fn conversion_name(insn: &Insn) -> String {
    hereticus_il::arch::printed_name(insn).replace('.', "_")
}

/// The value of an instruction that works on the low words of 64-bit
/// registers.
///
/// The result of each is a word with copies of its sign above. An operation
/// whose low word depends on the low words alone, as an add, reads the
/// registers whole. The tree of any other holds the width it reads, and
/// the text shows it where the bits above would change the result.
fn word_operation(op: Op, insn: &Insn, left: &Expr, right: &Expr) -> Option<Expr> {
    let word =
        |value: &Expr| Expr::AtWidth { width: Width::Bits32, value: Box::new(value.clone()) };
    let of = |op, left, right| Some(signed_word(build::binary(op, left, right)));
    let whole = |op| of(op, left.clone(), right.clone());
    let unsigned = |op| of(op, unsigned_word(left), unsigned_word(right));
    match op {
        Op::Addiw => {
            // An add of a negative constant reads as a subtract.
            let constant = riscv::parts(insn)?.constant;
            match crate::negative_magnitude(constant as u64) {
                Some(magnitude) => {
                    let magnitude = hereticus_il::constant_tree(magnitude);
                    of(BinaryOp::Subtract, left.clone(), magnitude)
                }
                None => whole(BinaryOp::Add),
            }
        }
        Op::Addw => whole(BinaryOp::Add),
        Op::Subw => whole(BinaryOp::Subtract),
        Op::Mulw => whole(BinaryOp::Multiply),
        Op::Slliw | Op::Sllw => of(shifted(Shift::Left), word(left), right.clone()),
        Op::Sraiw | Op::Sraw => of(shifted(Shift::RightArithmetic), word(left), right.clone()),
        // A shift by a constant that is not 0 leaves no sign to copy.
        Op::Srliw if riscv::parts(insn)?.constant != 0 => {
            Some(build::binary(shifted(Shift::Right), unsigned_word(left), right.clone()))
        }
        Op::Srliw | Op::Srlw => {
            of(shifted(Shift::Right), word(&unsigned_word(left)), right.clone())
        }
        Op::Roriw | Op::Rorw => {
            of(BinaryOp::Shift(Shift::RotateRight, ShiftSpelling::Word), word(left), right.clone())
        }
        Op::Divw => of(BinaryOp::Divide, word(left), word(right)),
        Op::Remw => of(BinaryOp::Remainder, word(left), word(right)),
        Op::Divuw => unsigned(BinaryOp::UnsignedDivide),
        Op::Remuw => unsigned(BinaryOp::UnsignedRemainder),
        _ => None,
    }
}

/// The value of an instruction of Zba, which scales an index and adds the
/// base: `sh2add a0, a1, a2` is `(a1 << 2) + a2`.
fn address_of_element(op: Op, index: &Expr, base: &Expr) -> Option<Expr> {
    let index_word = || unsigned_word(index);
    let (index, scale) = match op {
        Op::Sh1add => (index.clone(), 1),
        Op::Sh2add => (index.clone(), 2),
        Op::Sh3add => (index.clone(), 3),
        Op::Sh1addUw => (index_word(), 1),
        Op::Sh2addUw => (index_word(), 2),
        Op::Sh3addUw => (index_word(), 3),
        Op::AddUw => return Some(build::binary(BinaryOp::Add, index_word(), base.clone())),
        Op::SlliUw => return Some(build::binary(shifted(Shift::Left), index_word(), base.clone())),
        _ => return None,
    };
    let scaled = build::binary(shifted(Shift::Left), index, hereticus_il::constant_tree(scale));
    Some(build::binary(BinaryOp::Add, build::group(scaled), base.clone()))
}

/// The value of an instruction that reads two operands, where the IL holds
/// no operator for it.
fn of_two(op: Op, left: &Expr, right: &Expr) -> Option<Expr> {
    let of = |op| build::binary(op, left.clone(), right.clone());
    Some(match op {
        Op::Divu => of(BinaryOp::UnsignedDivide),
        Op::Rem => of(BinaryOp::Remainder),
        Op::Remu => of(BinaryOp::UnsignedRemainder),
        Op::Xnor => Expr::Unary(UnaryOp::Not, Box::new(build::group(of(BinaryOp::Xor)))),
        Op::FeqS | Op::FeqD => of(BinaryOp::Compare(Relation::Equal)),
        Op::FltS | Op::FltD => of(BinaryOp::Compare(Relation::Less)),
        Op::FleS | Op::FleD => of(BinaryOp::Compare(Relation::LessOrEqual)),
        Op::FaddS | Op::FaddD => of(BinaryOp::Add),
        Op::FsubS | Op::FsubD => of(BinaryOp::Subtract),
        Op::FmulS | Op::FmulD => of(BinaryOp::Multiply),
        Op::FdivS | Op::FdivD => of(BinaryOp::Divide),
        Op::Min | Op::Max | Op::Minu | Op::Maxu | Op::Rol | Op::Rolw => {
            apply(op.name(), [left.clone(), right.clone()])
        }
        // `czero.eqz a0, a1, a2` gives 0 where `a2` is 0, else `a1`.
        Op::CzeroEqz => apply("czero_eqz", [left.clone(), right.clone()]),
        Op::CzeroNez => apply("czero_nez", [left.clone(), right.clone()]),
        // The second is the rounding mode, as `rtz`.
        _ if is_conversion(op) => {
            apply(&op.name().replace('.', "_"), [left.clone(), right.clone()])
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use hereticus_il::arch::riscv::RiscV;
    use hereticus_recovery::arch::decode_all;

    fn line(reader: &RiscV, word: u32) -> String {
        let code = word.to_le_bytes();
        let (insns, _) = decode_all(reader, &code, 0x1000);
        crate::il_lines(reader, &code, &insns).join("; ")
    }

    #[test]
    fn an_instruction_of_64_bits_reads_as_what_it_does() {
        for (word, text) in [
            (0x00c5_853b, "a0 = sxtw(a1 + a2)"),
            (0xfd05_851b, "a0 = sxtw(a1 - 0x30)"),
            (0x0005_851b, "a0 = sxtw(a1)"),
            (0x40b0_053b, "a0 = sxtw(-a1)"),
            (0x0105_d51b, "a0 = uxtw(a1) u>> 0x10"),
            (0x0005_d51b, "a0 = sxtw(uxtw(a1) u>> 0x0)"),
            (0x40c5_d53b, "a0 = sxtw(a1 >> a2)"),
            (0x02c5_c53b, "a0 = sxtw(a1 / a2)"),
            (0x02c5_f53b, "a0 = sxtw(uxtw(a1) u% uxtw(a2))"),
            (0x02c5_e533, "a0 = a1 % a2"),
            (0x0ff5_f513, "a0 = uxtb(a1)"),
            (0x0805_853b, "a0 = uxtw(a1)"),
            (0x20c5_c533, "a0 = (a1 << 2) + a2"),
            (0x20c5_c53b, "a0 = (uxtw(a1) << 2) + a2"),
            (0x40c5_c533, "a0 = ~(a1 ^ a2)"),
            (0x02c5_f553, "fa0 = fa1 + fa2"),
            (0xa2c5_9553, "a0 = fa1 < fa2"),
            (0xc205_9553, "a0 = fcvt_w_d(fa1, rtz)"),
            (0x8000_0537, "a0 = 0xffffffff80000000"),
            (0x0000_000b, "(unknown) 0x0000000b"),
        ] {
            assert_eq!(line(&RiscV::BITS64, word), text);
        }
    }

    /// A register of 32 bits holds the constant of `lui` whole.
    #[test]
    fn the_constant_of_lui_has_the_width_of_a_register() {
        assert_eq!(line(&RiscV::BITS32, 0x8007_8537), "a0 = 0x80078000");
        // `lw a0, 0(a1)` fills no bits above on 32 bits.
        assert_eq!(line(&RiscV::BITS32, 0x0005_a503), "a0 = load.32 [a1]");
        assert_eq!(line(&RiscV::BITS64, 0x0005_a503), "a0 = sload.32 [a1]");
    }
}
