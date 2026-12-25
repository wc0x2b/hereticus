//! The rules of the IL view of PowerPC code.

use std::sync::LazyLock;

use hereticus_il::arch::powerpc::{BitValue, BranchTest, CountTest};
use hereticus_il::arch::{Decoder, Insn, InsnKind, powerpc};
use hereticus_il::tree::{BinaryOp, Constant, Expr, FlagsField, Line, Relation, Statement};
use hereticus_il::{Op, Width};

use super::{Reading, ResultFlags, Rules};
use crate::build;

/// The name of what a branch that counts tests of `ctr`, as `--ctr != 0`,
/// with the bit of the condition register that it also tests, where it
/// tests one. A branch that does not count gives none.
fn count_test_name(test: BranchTest) -> Option<&'static str> {
    const BITS: usize = 32;
    const VALUES: [BitValue; 2] = [BitValue::Set, BitValue::Clear];
    const COUNTS: [CountTest; 2] = [CountTest::Zero, CountTest::NotZero];
    static NAMES: LazyLock<Vec<(BranchTest, String)>> = LazyLock::new(|| {
        let bit_name = |bit: u8, when| match (bit / 4, powerpc::bit_name(bit, when)) {
            (0, name) => name.to_string(),
            (field, name) => format!("cr{field}.{name}"),
        };
        let count_name = |until| match until {
            CountTest::Zero => "--ctr == 0",
            CountTest::NotZero => "--ctr != 0",
        };
        let alone =
            COUNTS.map(|until| (BranchTest::Count { until, bit: None }, count_name(until).into()));
        let with_bit = COUNTS.into_iter().flat_map(|until| {
            (0..BITS as u8).flat_map(|bit| VALUES.map(|when| (bit, when))).map(
                move |(bit, when)| {
                    let name = format!("{} && {}", count_name(until), bit_name(bit, when));
                    (BranchTest::Count { until, bit: Some((bit, when)) }, name)
                },
            )
        });
        alone.into_iter().chain(with_bit).collect()
    });
    NAMES.iter().find(|(known, _)| *known == test).map(|(_, name)| name.as_str())
}

/// The rules of PowerPC code, of 32 and 64 bits.
pub(super) struct PowerPc;

impl Rules for PowerPc {
    /// A record form, as `mr.` or `add.`, sets `cr0` by a signed compare
    /// of its result with zero.
    fn result_flags(&self) -> ResultFlags {
        ResultFlags::ComparedWithZero
    }

    /// What a return that counts tests, as the `--ctr != 0` of `bdnzlr`.
    /// The IL holds the test of any other return, as that of `beqlr`.
    fn condition(&self, insn: &Insn, _op: Option<Op>) -> Option<&'static str> {
        let through_register = matches!(insn.kind, InsnKind::Branch { target: None });
        count_test_name(BranchTest::of(powerpc::word_of(insn).filter(|_| through_register)?))
    }

    /// `slw` and `srw` shift the low word of a 64-bit register.
    fn shifted_width(&self, insn: &Insn) -> Option<Width> {
        let is_wide = powerpc::reader(insn)
            .is_some_and(|reader| reader.pointer_width() == Width::Bits64.bits() as usize / 8);
        let name = hereticus_il::arch::printed_name(insn);
        (is_wide && matches!(name.trim_end_matches('.'), "slw" | "srw")).then_some(Width::Bits32)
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
        let ctr = || build::register(insn, "ctr");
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
                build::one(build::assign(&build::register(insn, "lr"), next))
            }
            _ => return None,
        })
    }

    /// `lis` puts its constant in the upper half, which the IL holds
    /// shifted.
    fn forms_upper_part(&self, insn: &Insn) -> bool {
        let text = insn.to_string();
        matches!(text.split(' ').next(), Some("lis" | "addis"))
    }

    fn upper_half_shift(&self, _insn: &Insn) -> Option<u32> {
        Some(0)
    }
}
