//! The rules of the IL view of MIPS32, MIPS64 and MIPS16e code.

use std::collections::HashSet;

use hereticus_il::arch::mips::{self, Decoded as MipsDecoded};
use hereticus_il::arch::mips16::Op as Mips16Op;
use hereticus_il::arch::mips32::Op as Mips32Op;
use hereticus_il::arch::{ByteOrder, Insn, InsnKind, Opcode};
use hereticus_il::{AccessKind, Operand, Reg, Width};
use rabbitizer::opcodes::Opcode as MipsOpcode;

use hereticus_il::tree::{
    BinaryOp, Constant, Expr, Line, Relation, Signedness, Statement, StoreTarget, UnaryOp,
};

use super::{FrameStep, Reading, Rules, WholeFrame};
use crate::build;

/// The rules of MIPS32, MIPS64 and MIPS16e code.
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

    /// A move on a test, as `movn v1, at, a1`, is `v1 = a1 != 0 ? at : v1`:
    /// it writes its register either way. `movt` and `movf` test a condition
    /// code of the float compares.
    fn own_statement(&self, insn: &Insn, shown: &[&Expr], reading: &mut Reading) -> Option<Line> {
        // Half of an access to a word, whose other half is not in view.
        if let ([register, place], Some(half)) = (shown, HalfAccess::of(insn)) {
            let name = Expr::Name(hereticus_il::arch::printed_name(insn).to_string());
            let register = (*register).clone();
            return Some(build::one(match half.kind {
                AccessKind::Load => {
                    let value =
                        Expr::Apply(Box::new(name), vec![register.clone(), (*place).clone()]);
                    build::assign(&register, value)
                }
                AccessKind::Store | AccessKind::LoadStore => {
                    build::assign(place, Expr::Apply(Box::new(name), vec![register]))
                }
            }));
        }
        if let [dest, source, test] = shown {
            let name = hereticus_il::arch::printed_name(insn);
            let zero = || Expr::Const(Constant::decimal(0));
            let against_zero =
                |relation| build::binary(BinaryOp::Compare(relation), (*test).clone(), zero());
            let test = match name.as_str() {
                "movn" => Some(against_zero(Relation::NotEqual)),
                "movz" => Some(against_zero(Relation::Equal)),
                "movt" | "movf" => {
                    let when = if name == "movt" { Truth::True } else { Truth::False };
                    let code = test.to_string().strip_prefix("fcc")?.parse().ok()?;
                    Some(reading.float_conditions.test(code, when))
                }
                _ => None,
            };
            if let Some(test) = test {
                let value = Expr::Choose {
                    test: Box::new(test),
                    then: Box::new((*source).clone()),
                    otherwise: Box::new((*dest).clone()),
                };
                return Some(build::one(build::assign(dest, value)));
            }
        }
        mips_statement(insn, shown, &mut reading.float_conditions)
    }

    /// A shift of a word in a register of 64 bits, as `srl` of MIPS64.
    fn shifted_width(&self, insn: &Insn) -> Option<Width> {
        mips::gives_a_word(insn).then_some(Width::Bits32)
    }

    /// An operation on words extends the sign of its result over a register
    /// of 64 bits, so `addu a0, a1, a2` of MIPS64 reads as `a0 = sext32(a1 +
    /// a2)`, and `daddu` as `a0 = a1 + a2`.
    ///
    /// The stack pointer is an address that no add takes out of 32 bits, so
    /// the n32 code that moves it reads plainly.
    fn finished(&self, insn: &Insn, line: Line) -> Line {
        if !mips::gives_a_word(insn) {
            return line;
        }
        let Line::Statements(mut parts) = line else { return line };
        if let [Statement::Assign { value, .. }] = parts.as_mut_slice() {
            let whole = core::mem::replace(value, Expr::Raw(String::new()));
            *value = sign_extended(whole);
        }
        Line::Statements(parts)
    }

    /// `lui` puts its constant in the upper half.
    fn upper_half_shift(&self, insn: &Insn) -> Option<u32> {
        mips::is(insn, MipsOpcode::core_lui).then_some(16)
    }

    fn joins_page_offset(&self, insn: &Insn) -> bool {
        mips::adds_to_pointer(insn) || mips::is(insn, MipsOpcode::core_ori)
    }

    fn loads_page(&self, insn: &Insn) -> bool {
        mips::loads_pointer(insn)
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

/// `value`, a word, with its sign over the upper half of a register of 64
/// bits, as `sext32(a1 + a2)`. A constant takes the sign itself, and an
/// address, which the linker or the stack gives, has none to extend.
fn sign_extended(value: Expr) -> Expr {
    /// The stack pointer, a general register of MIPS.
    const STACK: Reg = Reg::General(29);
    let from_stack = |tree: &Expr| {
        matches!(tree, Expr::Binary(BinaryOp::Add | BinaryOp::Subtract, base, _)
            if matches!(base.as_ref(), Expr::Register(register) if register.reg() == Some(STACK)))
    };
    // A copy of a word is a shift by 0: `sll a0, a1, 0`.
    let value = match value {
        Expr::AtWidth { value, .. } if is_shift_by_zero(&value) => match *value {
            Expr::Binary(_, shifted, _) => shifted.without_widths(),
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
        },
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
    };
    match value {
        Expr::Unary(UnaryOp::Negate, ref constant) if matches!(**constant, Expr::Const(_)) => value,
        Expr::Const(constant) => match u32::try_from(constant.value) {
            Ok(word) if word > i32::MAX as u32 => {
                hereticus_il::constant_tree(i64::from(word as i32) as u64)
            }
            _ => Expr::Const(constant),
        },
        value @ (Expr::Name(_)
        | Expr::Register(_)
        | Expr::Binary(..)
        | Expr::Unary(..)
        | Expr::Apply(..)
        | Expr::AtWidth { .. })
            if !from_stack(&value) && !crate::is_address_of(&value) =>
        {
            crate::words::sign_extended(value)
        }
        value @ (Expr::Name(_)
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
        | Expr::Raw(_)) => value,
    }
}

/// Whether `value` shifts by no bits.
fn is_shift_by_zero(value: &Expr) -> bool {
    matches!(value, Expr::Binary(BinaryOp::Shift(..), _, amount)
        if matches!(amount.as_ref(), Expr::Const(constant) if constant.value == 0))
}

/// An access to a word at any address, which MIPS makes in two halves, as
/// `lwl a0, 0x4(v1)` and `lwr a0, 0x7(v1)` of big-endian code do for the
/// word at `v1 + 0x4`.
pub(crate) struct UnalignedWord {
    /// The index of the first half.
    pub(crate) first: usize,
    /// The index of the second half.
    pub(crate) second: usize,
    /// What both do, as `a0 = load.32 [v1 + 0x4]`.
    pub(crate) line: Line,
}

/// One half of an access to a word.
#[derive(Clone, Copy, PartialEq, Eq)]
struct HalfAccess {
    kind: AccessKind,
    /// Whether the address of this half is that of the word: the left half
    /// of big-endian code, and the right half of little-endian code.
    is_lowest: bool,
    /// The register, or `None` for a store of `zero`.
    register: Option<Reg>,
    base: Reg,
    /// The offset of the word from the base.
    offset: i64,
}

impl HalfAccess {
    fn of(insn: &Insn) -> Option<Self> {
        let kinds = [
            (MipsOpcode::core_lwl, AccessKind::Load, true),
            (MipsOpcode::core_lwr, AccessKind::Load, false),
            (MipsOpcode::core_swl, AccessKind::Store, true),
            (MipsOpcode::core_swr, AccessKind::Store, false),
        ];
        let (_, kind, is_left) = kinds.into_iter().find(|&(opcode, ..)| mips::is(insn, opcode))?;
        let Opcode::Mips(_, order) = insn.opcode else { return None };
        let is_lowest = is_left == (order.order() == ByteOrder::Big);
        let named = hereticus_il::arch::lift_named(insn)?;
        let [register, Operand::Memory { base: Some(base), offset, .. }] =
            named.lifted.operands.as_slice()
        else {
            return None;
        };
        let register = match register {
            Operand::Reg(register) => Some(*register),
            Operand::Zero
            | Operand::Const(_)
            | Operand::Shifted { .. }
            | Operand::Memory { .. }
            | Operand::Target(_)
            | Operand::RegisterList(_)
            | Operand::Other => None,
        };
        let offset = offset.unwrap_or(0) - if is_lowest { 0 } else { 3 };
        Some(Self { kind, is_lowest, register, base: *base, offset })
    }

    /// Whether `other` is the other half of the same access.
    fn completes(self, other: Self) -> bool {
        other == Self { is_lowest: !self.is_lowest, ..self }
    }
}

/// Each access to a word at any address that `insns` make in two halves.
pub(crate) fn unaligned_words(insns: &[Insn]) -> Vec<UnalignedWord> {
    let halves: Vec<(usize, HalfAccess)> = insns
        .iter()
        .enumerate()
        .filter_map(|(index, insn)| Some((index, HalfAccess::of(insn)?)))
        .collect();
    if halves.is_empty() {
        return Vec::new();
    }
    let targets: HashSet<u64> = insns
        .iter()
        .filter_map(|insn| match insn.kind {
            InsnKind::Jump { target } | InsnKind::Branch { target } => target,
            InsnKind::Normal | InsnKind::Unknown | InsnKind::Call { .. } | InsnKind::Return => None,
        })
        .collect();
    let mut paired = HashSet::new();
    let mut words: Vec<UnalignedWord> = Vec::new();
    for &(first, half) in &halves {
        if paired.contains(&first) {
            continue;
        }
        if let Some(second) = half.other_half(first, insns, &targets)
            && let Some(line) = half.line(&insns[second])
        {
            paired.insert(second);
            words.push(UnalignedWord { first, second, line });
        }
    }
    words
}

impl HalfAccess {
    /// The index of the other half of this access, which is instruction
    /// `first` of `insns`, where nothing between the halves tells them from
    /// one access at the second: no code there leaves or can enter, names
    /// the register, writes the base, or touches memory that a store of
    /// either could change. `targets` holds where the branches go.
    fn other_half(self, first: usize, insns: &[Insn], targets: &HashSet<u64>) -> Option<usize> {
        /// How far apart a compiler schedules the two halves.
        const FARTHEST: usize = 40;
        // A load over its own base leaves no base for the second half.
        if self.kind == AccessKind::Load && self.register == Some(self.base) {
            return None;
        }
        for (index, insn) in insns.iter().enumerate().skip(first + 1).take(FARTHEST) {
            if targets.contains(&insn.address) {
                return None;
            }
            let other = Self::of(insn);
            if other.is_some_and(|other| self.completes(other)) {
                return Some(index);
            }
            if insn.kind != InsnKind::Normal {
                return None;
            }
            let lifted = hereticus_il::arch::lift_named(insn)?.lifted;
            let names_register = self.register.is_some_and(|register| {
                lifted.writes.contains(register)
                    || (self.kind == AccessKind::Load && lifted.reads.contains(register))
            });
            // The halves of another word from the same base are apart from
            // this one where the words are.
            let apart = other.is_some_and(|other| {
                other.base == self.base && (other.offset - self.offset).abs() >= 4
            });
            let conflicts = match (self.kind, lifted.memory.map(|access| access.kind)) {
                (_, None) | (AccessKind::Load, Some(AccessKind::Load)) => false,
                _ => !apart,
            };
            if names_register || lifted.writes.contains(self.base) || conflicts {
                return None;
            }
        }
        None
    }
}

impl HalfAccess {
    /// The statement of the whole access, whose second half is `second`.
    fn line(self, second: &Insn) -> Option<Line> {
        let named = hereticus_il::arch::lift_named(second)?;
        let [register, Expr::Memory(address)] = named.trees.as_slice() else { return None };
        let base = build::leftmost(address).clone();
        let Expr::Memory(address) = hereticus_il::memory_tree(base, None, Some(self.offset)) else {
            return None;
        };
        let width = hereticus_il::Width::Bits32;
        Some(build::one(match self.kind {
            AccessKind::Load => {
                // A 64-bit register holds the sign of a word above it.
                let signed = match mips::mode_of(second) {
                    mips::Mode::Bits32 => Signedness::Unsigned,
                    mips::Mode::N32 | mips::Mode::N64 => Signedness::Signed,
                };
                build::assign(register, Expr::Load { width, signed, address })
            }
            AccessKind::Store | AccessKind::LoadStore => Statement::Store {
                width,
                target: StoreTarget::Memory(*address),
                values: vec![register.clone()],
            },
        }))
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
        build::one(Statement::Branch { cond: self.test(code, when), target: target.clone() })
    }

    /// The test that code `code` is `when`.
    fn test(&self, code: u8, when: Truth) -> Expr {
        let test = self.0[usize::from(code & 7)].clone();
        let name = || Expr::Name(Self::name(code));
        let not = |value| Expr::Unary(UnaryOp::LogicalNot, Box::new(value));
        match (when, test) {
            (Truth::True, Some(test)) => test,
            (Truth::True, None) => name(),
            (Truth::False, Some(Expr::Unary(UnaryOp::LogicalNot, negated))) => match *negated {
                Expr::Group(test) => *test,
                negated @ (Expr::Const(_)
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
                | Expr::AtWidth { .. }
                | Expr::Immediate(_)
                | Expr::Float(_)
                | Expr::Pair { .. }
                | Expr::Lane { .. }
                | Expr::Aligned { .. }
                | Expr::Object(_)
                | Expr::LoadList(_)
                | Expr::SizedMemory { .. }
                | Expr::Raw(_)) => not(negated),
            },
            // A test the tree holds as text, as `!(a < b || a > b)`.
            (Truth::False, Some(Expr::Raw(text))) if text.starts_with("!(") => {
                Expr::Raw(text[2..text.len() - 1].to_string())
            }
            (Truth::False, Some(test)) => not(build::group(test)),
            (Truth::False, None) => not(name()),
        }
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
        Rabbitizer(
            MipsOpcode::core_multu
                | MipsOpcode::core_divu
                | MipsOpcode::core_dmultu
                | MipsOpcode::core_ddivu
        ) | Mips32(Mips32Op::Multu | Mips32Op::Maddu | Mips32Op::Msubu)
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
    // In a register of 64 bits, `hi` and `lo` hold a word each, with its
    // sign: the product of `mult` is not split as the one of `dmult` is, and
    // reads as a function of the name the code prints.
    let of_words = mips::mode_of(insn) != mips::Mode::Bits32;
    let line = match (decoded, operands) {
        (
            Rabbitizer(MipsOpcode::core_mult | MipsOpcode::core_multu)
            | Mips32(Mips32Op::Mult | Mips32Op::Multu),
            [left, right],
        ) if of_words => {
            let called = if unsigned { "multu" } else { "mult" };
            to_hi_lo(applied(called, vec![(*left).clone(), (*right).clone()]))
        }
        (
            Mips32(Mips32Op::Madd | Mips32Op::Maddu | Mips32Op::Msub | Mips32Op::Msubu),
            [left, right],
        ) if of_words => {
            let called = hereticus_il::arch::printed_name(insn).to_string();
            to_hi_lo(applied(&called, vec![hi(), lo(), (*left).clone(), (*right).clone()]))
        }
        (Rabbitizer(MipsOpcode::core_dmult | MipsOpcode::core_dmultu), [left, right]) => {
            to_hi_lo(product(left, right))
        }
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
        (Rabbitizer(opcode), [left, right] | [_, left, right])
            if is_divide(opcode) && (operands.len() == 2 || is_zero(operands[0])) =>
        {
            let words = of_words && matches!(opcode, MipsOpcode::core_div | MipsOpcode::core_divu);
            let part = |operand: &Expr| match words {
                true => Expr::AtWidth { width: Width::Bits32, value: Box::new(operand.clone()) },
                false => operand.clone(),
            };
            let of = |op| {
                let value = build::binary(op, part(left), part(right));
                if words { sign_extended(value) } else { value }
            };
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

/// `name(arguments)`, an operation that reads as a function.
fn applied(name: &str, arguments: Vec<Expr>) -> Expr {
    Expr::Apply(Box::new(Expr::Name(name.to_string())), arguments)
}

/// Whether `opcode` divides, and so writes `hi` and `lo`.
fn is_divide(opcode: MipsOpcode) -> bool {
    matches!(
        opcode,
        MipsOpcode::core_div
            | MipsOpcode::core_divu
            | MipsOpcode::core_ddiv
            | MipsOpcode::core_ddivu
    )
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
