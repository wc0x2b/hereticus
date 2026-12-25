//! The rules of the IL view of x86 code.

use hereticus_il::arch::x86::Mode;
use hereticus_il::arch::{Insn, InstructionSet, Opcode};
use hereticus_il::tree::{
    BinaryOp, Constant, Expr, FlagsField, Line, SelectCond, Shift, ShiftSpelling, Statement,
    StoreTarget,
};
use hereticus_il::{Cond, Lifted, Width};

use super::{Reading, Rules};
use crate::{CarryFlag, build, is_memory, loaded};

/// The rules of x86 code, of 32 and 64 bits.
pub(super) struct X86;

impl Rules for X86 {
    fn carry_flag(&self) -> CarryFlag {
        CarryFlag::SetBelow
    }

    /// `inc` and `dec` keep the carry flag of the code before them.
    fn keeps_carry(&self, insn: &Insn) -> bool {
        let text = insn.to_string();
        text.starts_with("inc ") || text.starts_with("dec ")
    }

    fn names_field(&self) -> bool {
        true
    }

    /// The widenings of the accumulator, which name no operand, as `cdqe`
    /// is `rax = movsxd(eax)`; `setCC`, which stores the test of the flags
    /// that it names, as `sete al` is `al = flags.Equal`; and `cmovCC` of
    /// two registers, as `cmove eax, ecx` is `eax = flags.Equal ? ecx :
    /// eax`; and a call of the next instruction, as `call $+0x5`, which
    /// 32-bit code makes to read its own address and so pushes it, as
    /// `store.32 [esp - 0x4] = @0x9569; esp = esp - 0x4`.
    fn own_statement(&self, insn: &Insn, _shown: &[&Expr], _reading: &mut Reading) -> Option<Line> {
        let text = insn.to_string();
        let (name, operands) = text.split_once(' ').unwrap_or((&text, ""));
        let register = |name: &str| build::register(insn, name);
        let widened = |dest: &str, function: &str, source: &str| {
            let value =
                Expr::Apply(Box::new(Expr::Name(function.to_string())), vec![register(source)]);
            build::one(build::assign(&register(dest), value))
        };
        let sign = |dest: &str, source: &str, top: u64| {
            let shift = BinaryOp::Shift(Shift::RightArithmetic, ShiftSpelling::Operator);
            let value = build::binary(shift, register(source), Expr::Const(Constant::hex(top)));
            build::one(build::assign(&register(dest), value))
        };
        let line = match name {
            "cdqe" => widened("rax", "movsxd", "eax"),
            "cwde" => widened("eax", "movsx", "ax"),
            "cdq" => sign("edx", "eax", 0x1f),
            "cqo" => sign("rdx", "rax", 0x3f),
            "call" if operands == format!("$+{:#x}", insn.bytes_len) => {
                let width = match insn.opcode {
                    Opcode::X86(_, Mode::Bits64)
                    | Opcode::Unread(InstructionSet::X86(Mode::Bits64)) => Width::Bits64,
                    _ => Width::Bits32,
                };
                let next = insn.address + insn.bytes_len as u64;
                let value = Expr::Absolute(Constant::hex(next));
                pushed(insn, width, value)
            }
            // `cmove eax, ecx` keeps `eax` where the condition fails, and so
            // writes it either way.
            cmov if let Some(cond) = cmov.strip_prefix("cmov").and_then(condition) => {
                let (dest, source) = operands.split_once(", ")?;
                let (dest, source) = (register(dest), register(source));
                if ![&dest, &source].iter().all(|operand| matches!(operand, Expr::Register(_))) {
                    return None;
                }
                let value = Expr::Select {
                    code: SelectCond::Flags(cond),
                    then: Box::new(source),
                    otherwise: Box::new(dest.clone()),
                };
                build::one(build::assign(&dest, value))
            }
            set => {
                let cond = condition(set.strip_prefix("set")?)?;
                let place @ Expr::Register(_) = register(operands.trim()) else { return None };
                build::one(build::assign(&place, Expr::Flags(FlagsField::FIRST, cond)))
            }
        };
        Some(line)
    }

    /// `push` and `pop` move the stack pointer by the value they move, as
    /// `store.32 [esp - 0x4] = esi; esp = esp - 0x4` and `eax = load.32
    /// [esp]; esp = esp + 0x4`. A value in memory moves as a load or a
    /// store of it.
    fn list_statement(&self, insn: &Insn, tokens: &[&Expr], lifted: &Lifted) -> Option<Line> {
        let name = hereticus_il::arch::printed_name(insn);
        let width = lifted.memory?.width?;
        let [operand] = tokens else { return None };
        match name.as_str() {
            "push" => Some(pushed(insn, width, loaded(width, operand))),
            "pop" => {
                let stack = stack_of(insn, width);
                let popped = Expr::Load {
                    width,
                    signed: hereticus_il::tree::Signedness::Unsigned,
                    address: Box::new(stack.clone()),
                };
                let popped = match (is_memory(operand), operand) {
                    (true, Expr::Memory(address)) => Statement::Store {
                        width,
                        target: StoreTarget::Memory((**address).clone()),
                        values: vec![popped],
                    },
                    (true, _) => {
                        let moved = moved(insn, width, BinaryOp::Add);
                        let text = format!("store.{} {operand} = {popped}; {moved}", width.bits());
                        return Some(Line::Raw(text));
                    }
                    (false, _) => build::assign(operand, popped),
                };
                Some(Line::Statements(vec![popped, moved(insn, width, BinaryOp::Add)]))
            }
            _ => None,
        }
    }
}

/// The stack pointer of code whose pointers are `width` wide.
fn stack_of(insn: &Insn, width: Width) -> Expr {
    build::register(
        insn,
        match width {
            Width::Bits64 => "rsp",
            _ => "esp",
        },
    )
}

/// `stack = stack op bytes`, a move of the stack pointer by one value of
/// `width`.
fn moved(insn: &Insn, width: Width, op: BinaryOp) -> Statement {
    let stack = stack_of(insn, width);
    let bytes = Expr::Const(Constant::hex(u64::from(width.bits() / 8)));
    build::assign(&stack, build::binary(op, stack.clone(), bytes))
}

/// `value` pushed: `store.32 [esp - 0x4] = value; esp = esp - 0x4`.
fn pushed(insn: &Insn, width: Width, value: Expr) -> Line {
    let stack = stack_of(insn, width);
    let bytes = Expr::Const(Constant::hex(u64::from(width.bits() / 8)));
    let store = Statement::Store {
        width,
        target: StoreTarget::Memory(build::binary(BinaryOp::Subtract, stack, bytes)),
        values: vec![value],
    };
    Line::Statements(vec![store, moved(insn, width, BinaryOp::Subtract)])
}

/// The condition of the IL that an x86 suffix names, as `le` of `setle`.
/// A borrow of x86 is no carry of AArch64, so `b`, a borrow, is
/// [`Cond::UnsignedLess`].
pub(crate) fn condition(suffix: &str) -> Option<Cond> {
    Some(match suffix {
        "e" | "z" => Cond::Equal,
        "ne" | "nz" => Cond::NotEqual,
        "b" | "c" | "nae" => Cond::UnsignedLess,
        "ae" | "nb" | "nc" => Cond::UnsignedGreaterOrEqual,
        "be" | "na" => Cond::UnsignedLessOrEqual,
        "a" | "nbe" => Cond::UnsignedGreater,
        "l" | "nge" => Cond::SignedLess,
        "ge" | "nl" => Cond::SignedGreaterOrEqual,
        "le" | "ng" => Cond::SignedLessOrEqual,
        "g" | "nle" => Cond::SignedGreater,
        "s" => Cond::Negative,
        "ns" => Cond::NotNegative,
        "o" => Cond::Overflow,
        "no" => Cond::NoOverflow,
        _ => return None,
    })
}
