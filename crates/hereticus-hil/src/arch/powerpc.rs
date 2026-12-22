//! The rules of the IL view of PowerPC code.

use hereticus_il::arch::{Insn, InsnKind, powerpc};
use hereticus_il::tree::{BinaryOp, Constant, Expr, FlagsField, Line, Relation, Statement};

use super::{Reading, ResultFlags, Rules};
use crate::build;

/// The rules of PowerPC code, of 32 and 64 bits.
pub(super) struct PowerPc;

impl Rules for PowerPc {
    /// A record form, as `mr.` or `add.`, sets `cr0` by a signed compare
    /// of its result with zero.
    fn result_flags(&self) -> ResultFlags {
        ResultFlags::ComparedWithZero
    }

    fn reads_as_printed(&self, insn: &Insn) -> bool {
        powerpc::reads_as_printed(insn)
    }

    fn inserts(&self, insn: &Insn) -> bool {
        powerpc::inserts(insn)
    }

    /// The field that the code names, as `cr2` of `ble cr2, $-0x34`, or
    /// `cr0`, which a compare and a branch that name none use. `isel r3,
    /// r6, r7, crb10` names a bit, and each field has four.
    fn flags_field(&self, insn: &Insn) -> FlagsField {
        let text = insn.to_string();
        text.split([' ', ','])
            .find_map(|token| {
                let name = token.strip_prefix("cr")?;
                let field = match name.strip_prefix('b') {
                    Some(bit) => bit.parse::<u8>().ok()? / 4,
                    None => name.parse().ok()?,
                };
                FlagsField::new(field)
            })
            .unwrap_or(FlagsField::FIRST)
    }

    /// The branches through `ctr` and `lr`, which the IL holds as other
    /// operations: `bctrl` is `call ctr`, `bctr` is `goto ctr`, `bdnz`
    /// counts `ctr` down and branches where it is not zero, and `bcl 20,
    /// 31, $+0x4` reads the address of the next instruction into `lr`.
    fn own_statement(&self, insn: &Insn, _shown: &[&Expr], _reading: &mut Reading) -> Option<Line> {
        let text = insn.to_string();
        let (name, operands) = text.split_once(' ').unwrap_or((&text, ""));
        let ctr = || Expr::Name("ctr".to_string());
        Some(match (name, operands) {
            ("bctrl", "") => build::one(Statement::CallRegisters(ctr())),
            ("bctr", "") => build::one(Statement::Goto(ctr())),
            ("bdnz", target) if target.starts_with('$') => {
                let InsnKind::Branch { target: Some(target) } = insn.kind else { return None };
                let target = Expr::Relative(target.wrapping_sub(insn.address) as i64);
                let one = Expr::Const(Constant::decimal(1));
                let zero = Expr::Const(Constant::decimal(0));
                let counted = build::binary(BinaryOp::Subtract, ctr(), one);
                let cond = build::binary(BinaryOp::Compare(Relation::NotEqual), ctr(), zero);
                Line::Statements(vec![
                    build::assign(&ctr(), counted),
                    Statement::Branch { cond, target },
                ])
            }
            ("bcl", "20, 31, $+0x4") => {
                let next = Expr::Absolute(Constant::hex(insn.address + 4));
                build::one(build::assign_named("lr", next))
            }
            _ => return None,
        })
    }

    /// `lis` puts its constant in the upper half, which the IL holds
    /// shifted.
    fn upper_half_shift(&self, _insn: &Insn) -> Option<u32> {
        Some(0)
    }
}
