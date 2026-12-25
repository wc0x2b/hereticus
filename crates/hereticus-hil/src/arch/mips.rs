//! The rules of the IL view of MIPS32 and MIPS16e code.

use hereticus_il::Reg;
use hereticus_il::arch::Insn;
use hereticus_il::arch::mips::{self, Decoded as MipsDecoded};
use hereticus_il::arch::mips16::Op as Mips16Op;
use hereticus_il::arch::mips32::Op as Mips32Op;
use rabbitizer::opcodes::Opcode as MipsOpcode;

use hereticus_il::tree::{
    BinaryOp, Constant, Expr, Line, Relation, Signedness, Statement, StoreTarget, UnaryOp,
};

use super::{FrameStep, Reading, Rules, WholeFrame};
use crate::build;

/// The rules of MIPS32 and MIPS16e code.
pub(super) struct Mips;

impl Rules for Mips {
    /// A load of a double from a slot prints with `ld` first.
    fn is_named_load(&self, insn: &Insn) -> bool {
        matches!(
            mips::decoded(insn),
            Some(MipsDecoded::Rabbitizer(MipsOpcode::core_ldc1 | MipsOpcode::core_ldc2))
        )
    }

    fn reads_as_printed(&self, insn: &Insn) -> bool {
        mips::moves_part_of_a_word(insn)
    }

    fn own_statement(&self, insn: &Insn, shown: &[&Expr], reading: &mut Reading) -> Option<Line> {
        mips_statement(insn, shown, &mut reading.float_conditions)
    }

    /// `lui` puts its constant in the upper half.
    fn upper_half_shift(&self, insn: &Insn) -> Option<u32> {
        mips::is(insn, MipsOpcode::core_lui).then_some(16)
    }

    fn joins_page_offset(&self, insn: &Insn) -> bool {
        mips::is(insn, MipsOpcode::core_addiu) || mips::is(insn, MipsOpcode::core_ori)
    }

    fn loads_page(&self, insn: &Insn) -> bool {
        mips::is(insn, MipsOpcode::core_lw)
    }

    fn whole_frame(&self, insn: &Insn) -> Option<WholeFrame> {
        let frame = hereticus_il::arch::mips16::frame(insn)?;
        let reg = |name: &&str| {
            let number =
                hereticus_il::arch::mips32::REGISTERS.iter().position(|known| known == name)?;
            Some(Reg::General(u8::try_from(number).ok()?))
        };
        Some(WholeFrame {
            step: if frame.saves { FrameStep::Makes } else { FrameStep::Drops },
            size: i64::from(frame.size),
            kept: frame.kept.iter().map(reg).collect(),
            arguments: frame.arguments.iter().map(reg).collect(),
        })
    }
}

/// The test of the last float compare into each of the eight condition
/// codes, so a branch on a code reads as `if (fv0 < fv1) goto $+0xc`.
#[derive(Default)]
pub(super) struct FloatConditions([Option<Expr>; 8]);

impl FloatConditions {
    /// The name of condition code `code`. Code 0 is the only one MIPS I
    /// has, and most code uses no other, so it keeps the short name.
    fn name(code: u8) -> String {
        match code {
            0 => "fcc".to_string(),
            code => format!("fcc{code}"),
        }
    }

    /// Keep `test` as what code `code` holds, and give the statement that
    /// sets it.
    fn set(&mut self, code: u8, test: Expr) -> Line {
        let line = build::one(build::assign_named(&Self::name(code), test.clone()));
        self.0[usize::from(code & 7)] = Some(test);
        line
    }

    /// The statement of a branch to `target` where code `code` is `when`.
    fn branch(&self, code: u8, when: Truth, target: &Expr) -> Line {
        let test = self.0[usize::from(code & 7)].clone();
        let name = || Expr::Name(Self::name(code));
        let not = |value| Expr::Unary(UnaryOp::LogicalNot, Box::new(value));
        let cond = match (when, test) {
            (Truth::True, Some(test)) => test,
            (Truth::True, None) => name(),
            (Truth::False, Some(Expr::Unary(UnaryOp::LogicalNot, negated))) => match *negated {
                Expr::Group(test) => *test,
                negated => not(negated),
            },
            // A test the tree holds as text, as `!(a < b || a > b)`.
            (Truth::False, Some(Expr::Raw(text))) if text.starts_with("!(") => {
                Expr::Raw(text[2..text.len() - 1].to_string())
            }
            (Truth::False, Some(test)) => not(build::group(test)),
            (Truth::False, None) => not(name()),
        };
        build::one(Statement::Branch { cond, target: target.clone() })
    }
}

/// Which value of a condition code a branch takes.
#[derive(Clone, Copy)]
enum Truth {
    True,
    False,
}

/// The statement of a MIPS instruction whose operands the code does not
/// print: the `hi` and `lo` that a multiply or divide writes, the
/// condition code that a float compare sets and `bc1t` and `bc1f` test,
/// and the stores and loads of the MIPS16e `save` and `restore`.
fn mips_statement(
    insn: &Insn,
    operands: &[&Expr],
    float_conditions: &mut FloatConditions,
) -> Option<Line> {
    use MipsDecoded::{Mips16, Mips32, Rabbitizer};
    use hereticus_il::arch::mips32::{FloatBranch, FloatCompare};
    let decoded = mips::decoded(insn)?;
    // `multu` and `divu` read their operands unsigned, as `u>>` does.
    let unsigned = matches!(
        decoded,
        Rabbitizer(MipsOpcode::core_multu | MipsOpcode::core_divu)
            | Mips32(Mips32Op::Multu | Mips32Op::Maddu | Mips32Op::Msubu)
    );
    let (multiply, divide, remainder) = match unsigned {
        true => (BinaryOp::UnsignedMultiply, BinaryOp::UnsignedDivide, BinaryOp::UnsignedRemainder),
        false => (BinaryOp::Multiply, BinaryOp::Divide, BinaryOp::Remainder),
    };
    let is_zero =
        |operand: &Expr| matches!(operand, Expr::Register(register) if register.reg().is_none());
    let hi = || build::register(insn, "hi");
    let lo = || build::register(insn, "lo");
    let hi_lo = || build::pair(&hi(), &lo());
    let to_hi_lo = |value| build::one(build::assign(&hi_lo(), value));
    let product = |left: &Expr, right: &Expr| build::binary(multiply, left.clone(), right.clone());
    let line = match (decoded, operands) {
        (
            Rabbitizer(MipsOpcode::core_mult | MipsOpcode::core_multu)
            | Mips32(Mips32Op::Mult | Mips32Op::Multu),
            [left, right],
        ) => to_hi_lo(product(left, right)),
        (Mips32(Mips32Op::Madd | Mips32Op::Maddu), [left, right]) => {
            to_hi_lo(build::binary(BinaryOp::Add, hi_lo(), product(left, right)))
        }
        (Mips32(Mips32Op::Msub | Mips32Op::Msubu), [left, right]) => {
            to_hi_lo(build::binary(BinaryOp::Subtract, hi_lo(), product(left, right)))
        }
        // The assembler prints the `zero` that the encoding holds first.
        (Rabbitizer(MipsOpcode::core_div | MipsOpcode::core_divu), [left, right])
        | (Rabbitizer(MipsOpcode::core_div | MipsOpcode::core_divu), [_, left, right])
            if operands.len() == 2 || is_zero(operands[0]) =>
        {
            let of = |op| build::binary(op, (*left).clone(), (*right).clone());
            Line::Statements(vec![
                build::assign(&lo(), of(divide)),
                build::assign(&hi(), of(remainder)),
            ])
        }
        (Mips16(Mips16Op::Save | Mips16Op::Restore), _) => {
            return frame_statement(insn, &hereticus_il::arch::mips16::frame(insn)?);
        }
        (Rabbitizer(MipsOpcode::core_mfhi) | Mips32(Mips32Op::Mfhi), [dest]) => {
            build::one(build::assign(dest, hi()))
        }
        (Rabbitizer(MipsOpcode::core_mflo) | Mips32(Mips32Op::Mflo), [dest]) => {
            build::one(build::assign(dest, lo()))
        }
        (Rabbitizer(MipsOpcode::core_mthi) | Mips32(Mips32Op::Mthi), [source]) => {
            build::one(build::assign(&hi(), (*source).clone()))
        }
        (Rabbitizer(MipsOpcode::core_mtlo) | Mips32(Mips32Op::Mtlo), [source]) => {
            build::one(build::assign(&lo(), (*source).clone()))
        }
        (
            Rabbitizer(MipsOpcode::core_bc1t) | Mips32(Mips32Op::FloatBranch(FloatBranch::True)),
            [target],
        ) => float_conditions.branch(mips::float_condition_code(insn)?, Truth::True, target),
        (
            Rabbitizer(MipsOpcode::core_bc1f) | Mips32(Mips32Op::FloatBranch(FloatBranch::False)),
            [target],
        ) => float_conditions.branch(mips::float_condition_code(insn)?, Truth::False, target),
        (Rabbitizer(opcode), [left, right]) => {
            let test = float_test(compare_condition(opcode)?, left, right);
            float_conditions.set(0, test)
        }
        (Mips32(Mips32Op::FloatCompare(FloatCompare { condition, .. })), [left, right]) => {
            let test = float_test(condition, left, right);
            float_conditions.set(mips::float_condition_code(insn)?, test)
        }
        _ => return None,
    };
    Some(line)
}

/// The condition of a MIPS float compare that `rabbitizer` reads, by its
/// number in the encoding: from 0 (`c.f`) to 15 (`c.ngt`). `rabbitizer`
/// spells `c.sf.d` as `c.df.d`.
fn compare_condition(opcode: MipsOpcode) -> Option<u8> {
    use MipsOpcode as O;
    const COMPARES: [(MipsOpcode, MipsOpcode); 16] = [
        (O::core_c_f_s, O::core_c_f_d),
        (O::core_c_un_s, O::core_c_un_d),
        (O::core_c_eq_s, O::core_c_eq_d),
        (O::core_c_ueq_s, O::core_c_ueq_d),
        (O::core_c_olt_s, O::core_c_olt_d),
        (O::core_c_ult_s, O::core_c_ult_d),
        (O::core_c_ole_s, O::core_c_ole_d),
        (O::core_c_ule_s, O::core_c_ule_d),
        (O::core_c_sf_s, O::core_c_df_d),
        (O::core_c_ngle_s, O::core_c_ngle_d),
        (O::core_c_seq_s, O::core_c_seq_d),
        (O::core_c_ngl_s, O::core_c_ngl_d),
        (O::core_c_lt_s, O::core_c_lt_d),
        (O::core_c_nge_s, O::core_c_nge_d),
        (O::core_c_le_s, O::core_c_le_d),
        (O::core_c_ngt_s, O::core_c_ngt_d),
    ];
    let found =
        COMPARES.iter().position(|&(single, double)| opcode == single || opcode == double)?;
    u8::try_from(found).ok()
}

/// What a MIPS float compare of condition `condition` tests, as an
/// expression of `left` and `right`. Each operator is false on a NaN, so a
/// compare that is true on one reads as the negation of its opposite:
/// `c.ult` is `!(a >= b)`. The signaling eight, 8 to 15, test as the quiet
/// eight do.
fn float_test(condition: u8, left: &Expr, right: &Expr) -> Expr {
    let test = |relation| build::binary(BinaryOp::Compare(relation), left.clone(), right.clone());
    let not = |value| Expr::Unary(UnaryOp::LogicalNot, Box::new(build::group(value)));
    match condition & 7 {
        0 => Expr::Const(Constant::decimal(0)),
        1 => Expr::Apply(
            Box::new(Expr::Name("unordered".to_string())),
            vec![left.clone(), right.clone()],
        ),
        2 => test(Relation::Equal),
        // `||` is no operator of the tree.
        3 => Expr::Raw(format!("!({left} < {right} || {left} > {right})")),
        4 => test(Relation::Less),
        5 => not(test(Relation::GreaterOrEqual)),
        6 => test(Relation::LessOrEqual),
        _ => not(test(Relation::Greater)),
    }
}

/// The statement of a MIPS16e `save` or `restore`: the arguments `save`
/// stores into the frame of the caller, the size of the frame, then the
/// registers kept in the frame, lowest address first:
///
/// ```text
/// save    a0, 0x20, s0, ra   store.32 [sp] = a0; store.32 [sp - 8] = s0, ra; sp = sp - 0x20
/// restore 0x20, s0, ra       s0, ra = load.32 [sp + 0x18]; sp = sp + 0x20
/// ```
fn frame_statement(insn: &Insn, frame: &hereticus_il::arch::mips16::Frame) -> Option<Line> {
    let (arguments, kept) = (&frame.arguments, &frame.kept);
    let size = u64::from(frame.size);
    let kept_size = 4 * kept.len() as u64;
    let sp = || build::register(insn, "sp");
    let registers = |names: &[&str]| -> Vec<Expr> {
        names.iter().map(|name| build::register(insn, name)).collect()
    };
    let store = |address, values| Statement::Store {
        width: hereticus_il::Width::Bits32,
        target: StoreTarget::Memory(address),
        values,
    };
    let moved =
        |op| build::assign(&sp(), build::binary(op, sp(), hereticus_il::constant_tree(size)));
    let mut parts = Vec::new();
    match frame.saves {
        true => {
            if !arguments.is_empty() {
                parts.push(store(sp(), registers(arguments)));
            }
            if !kept.is_empty() {
                let offset = hereticus_il::constant_tree(kept_size);
                parts.push(store(build::binary(BinaryOp::Subtract, sp(), offset), registers(kept)));
            }
            parts.push(moved(BinaryOp::Subtract));
        }
        _ => {
            if !kept.is_empty() {
                let address = match size.checked_sub(kept_size)? {
                    0 => sp(),
                    offset => {
                        build::binary(BinaryOp::Add, sp(), hereticus_il::constant_tree(offset))
                    }
                };
                parts.push(Statement::Assign {
                    places: registers(kept).iter().map(build::place_of).collect(),
                    value: Expr::Load {
                        width: hereticus_il::Width::Bits32,
                        signed: Signedness::Unsigned,
                        address: Box::new(address),
                    },
                });
            }
            parts.push(moved(BinaryOp::Add));
        }
    }
    Some(Line::Statements(parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_too_small_for_its_registers_has_no_statement() {
        let too_small = hereticus_il::arch::mips16::Frame {
            saves: false,
            arguments: Vec::new(),
            size: 4,
            kept: vec!["s0", "ra"],
        };
        let insn = Insn::new(0x1000, &[], hereticus_il::arch::InsnKind::Normal, Default::default());
        assert_eq!(frame_statement(&insn, &too_small), None, "a frame too small");
    }
}
