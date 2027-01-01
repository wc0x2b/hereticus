//! The rules of the IL view of A64 code.

use hereticus_il::arch::{Insn, aarch64};
use hereticus_il::tree::{BinaryOp, Constant, Expr, Line, Radix, UnaryOp};
use yaxpeax_arm::armv8::a64::{Opcode as A64Opcode, Operand, SizeCode};

use super::Rules;
use crate::{Compares, build, compare, select_line};

/// The rules of A64 code.
pub(super) struct Aarch64;

impl Rules for Aarch64 {
    fn is_named_load(&self, insn: &Insn) -> bool {
        aarch64::decoded(insn).is_some_and(aarch64::is_named_load)
    }

    fn operand_statement(
        &self,
        insn: &Insn,
        tokens: &[&Expr],
        last_compare: &mut Compares,
    ) -> Option<Line> {
        aarch64_statement(insn, tokens, last_compare)
    }

    /// `brk` traps.
    fn traps(&self, insn: &Insn) -> bool {
        aarch64_opcode(insn) == Some(A64Opcode::BRK)
    }

    fn forms_page(&self, insn: &Insn) -> bool {
        aarch64_opcode(insn) == Some(A64Opcode::ADRP)
    }

    /// `mneg` is a multiply-subtract of zero.
    fn subtracts_product(&self, insn: &Insn) -> bool {
        matches!(
            aarch64_opcode(insn),
            Some(A64Opcode::MSUB | A64Opcode::UMSUBL | A64Opcode::SMSUBL)
        )
    }

    fn divides_unsigned(&self, insn: &Insn) -> bool {
        aarch64_opcode(insn) == Some(A64Opcode::UDIV)
    }

    fn compares_by_adding(&self, insn: &Insn) -> bool {
        aarch64_opcode(insn) == Some(A64Opcode::ADDS)
    }

    /// `csetm` is a `csinv` of the zero register, and `cset` a `csinc`.
    fn select_constant(&self, insn: &Insn) -> Expr {
        match aarch64_opcode(insn) {
            Some(A64Opcode::CSINV) => negative(one()),
            _ => one(),
        }
    }

    fn select_statement(
        &self,
        insn: &Insn,
        [dest, chosen, other, cond]: [&Expr; 4],
        other_is_zero: bool,
    ) -> Line {
        let printed = hereticus_il::arch::printed_name(insn);
        let plus_one = |value: &Expr| build::binary(BinaryOp::Add, value.clone(), one());
        let not = |value: &Expr| Expr::Unary(UnaryOp::Not, Box::new(value.clone()));
        let (then, otherwise) = match (aarch64_opcode(insn), printed.as_str()) {
            // `cinc x0, x1, ne` is `csinc x0, x1, x1, eq`: it prints the
            // condition of the change.
            (Some(A64Opcode::CSINC), "cinc") => (plus_one(chosen), chosen.clone()),
            (Some(A64Opcode::CSINV), "cinv") => (not(chosen), chosen.clone()),
            (Some(A64Opcode::CSNEG), "cneg") => (negative(chosen.clone()), chosen.clone()),
            // Else `csinc` adds 1 to what it picks where the condition
            // fails, `csinv` inverts it and `csneg` negates it.
            (Some(A64Opcode::CSINC), _) if other_is_zero => (chosen.clone(), one()),
            (Some(A64Opcode::CSINC), _) => (chosen.clone(), plus_one(other)),
            (Some(A64Opcode::CSINV), _) if other_is_zero => (chosen.clone(), negative(one())),
            (Some(A64Opcode::CSINV), _) => (chosen.clone(), not(other)),
            (Some(A64Opcode::CSNEG), _) if other_is_zero => {
                (chosen.clone(), Expr::Const(Constant::decimal(0)))
            }
            (Some(A64Opcode::CSNEG), _) => (chosen.clone(), negative(other.clone())),
            _ => (chosen.clone(), other.clone()),
        };
        select_line(dest, cond, then, otherwise)
    }
}

/// The constant 1.
fn one() -> Expr {
    Expr::Const(Constant::decimal(1))
}

/// `-value`.
fn negative(value: Expr) -> Expr {
    Expr::Unary(UnaryOp::Negate, Box::new(value))
}

/// The value of an immediate operand, as code reads a constant: `5` of
/// `#0x5`. Another operand stays as it is.
fn immediate(token: &Expr) -> Expr {
    match token.clone().without_mark() {
        Expr::Const(Constant { value, radix: Radix::Hex }) => hereticus_il::constant_tree(value),
        other @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => other,
    }
}

/// Whether `token` is a lane of a vector, as `v0.s[1]`.
fn is_lane(token: &Expr) -> bool {
    let text = token.to_string();
    text.contains('.') && text.ends_with(']')
}

/// The statement of an AArch64 instruction whose operands the IL does not
/// read as an operator does: a conditional compare, a vector constant, and
/// a move between a general register and a lane of a vector.
fn aarch64_statement(insn: &Insn, tokens: &[&Expr], last_compare: &mut Compares) -> Option<Line> {
    let opcode = aarch64::decoded(insn)?.opcode;
    let assign = |dest: &Expr, value| build::text_if_raw(build::one(build::assign(dest, value)));
    let line = match (opcode, tokens) {
        // `ccmp x1, x2, #4, eq` compares where its condition holds, and
        // else sets the flags to the constant it names. A branch after it
        // tests the flags, not one compare.
        (
            A64Opcode::CCMP | A64Opcode::CCMN | A64Opcode::FCCMP | A64Opcode::FCCMPE,
            [left, right, flags, cond],
        ) => {
            last_compare.forget_all();
            let right = immediate(right);
            let right = if opcode == A64Opcode::CCMN { negative(right) } else { right };
            let nzcv =
                Expr::Apply(Box::new(Expr::Name("nzcv".to_string())), vec![immediate(flags)]);
            let flags = Expr::Name("flags".to_string());
            build::text_if_raw(select_line(&flags, cond, compare(left, &right), nzcv))
        }
        (A64Opcode::MOVI, [dest, value]) => assign(dest, immediate(value)),
        // `movk w4, #0x51eb, lsl #16` sets 16 bits and keeps the others.
        (A64Opcode::MOVK, [dest, _]) => {
            let instruction = aarch64::instruction(insn)?;
            let (Operand::ImmShift(value, shift), Operand::Register(size, _)) =
                (instruction.operands[1], instruction.operands[0])
            else {
                return None;
            };
            let set = 0xffff_u64 << shift;
            let width_mask = match size {
                SizeCode::W => u64::from(u32::MAX),
                SizeCode::X => u64::MAX,
            };
            let kept = build::binary(
                BinaryOp::And,
                (*dest).clone(),
                Expr::Const(Constant::hex(!set & width_mask)),
            );
            let value = Expr::Const(Constant::hex(u64::from(value) << shift));
            assign(dest, build::binary(BinaryOp::Or, build::group(kept), value))
        }
        // A shifted value is named as one, as `3 msl 16`.
        (A64Opcode::MVNI, [dest, value]) if value.to_string().contains(' ') => {
            assign(dest, Expr::Unary(UnaryOp::Not, Box::new(build::group((*value).clone()))))
        }
        (A64Opcode::MVNI, [dest, value]) => {
            assign(dest, Expr::Unary(UnaryOp::Not, Box::new(immediate(value))))
        }
        // `ins`, `umov` and `dup` of a lane print as `mov`.
        (A64Opcode::INS | A64Opcode::UMOV | A64Opcode::DUP, [dest, source])
            if is_lane(dest) || is_lane(source) =>
        {
            assign(dest, (*source).clone())
        }
        (A64Opcode::SMOV | A64Opcode::DUP, [dest, source]) => {
            let name = Expr::Name(hereticus_il::arch::printed_name(insn).to_string());
            assign(dest, Expr::Apply(Box::new(name), vec![(*source).clone()]))
        }
        _ => return None,
    };
    Some(line)
}

/// The opcode of `insn`, where it is A64.
fn aarch64_opcode(insn: &Insn) -> Option<A64Opcode> {
    aarch64::decoded(insn).map(|decoded| decoded.opcode)
}
