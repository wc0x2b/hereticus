//! The rules of the IL view of x86 code.

use hereticus_il::arch::x86::Mode;
use hereticus_il::arch::{Insn, InstructionSet, Opcode};
use hereticus_il::{Cond, Lifted};

use super::{Reading, Rules};
use crate::CarryFlag;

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
    fn own_statement(
        &self,
        insn: &Insn,
        _shown: &[&str],
        _reading: &mut Reading,
    ) -> Option<String> {
        let text = insn.to_string();
        let (name, operands) = text.split_once(' ').unwrap_or((&text, ""));
        let line = match name {
            "cdqe" => "rax = movsxd(eax)".to_string(),
            "cwde" => "eax = movsx(ax)".to_string(),
            "cdq" => "edx = eax >> 0x1f".to_string(),
            "cqo" => "rdx = rax >> 0x3f".to_string(),
            "call" if operands == format!("$+{:#x}", insn.bytes_len) => {
                let (stack, bits) = match insn.opcode {
                    Opcode::X86(_, Mode::Bits64)
                    | Opcode::Unread(InstructionSet::X86(Mode::Bits64)) => ("rsp", 64),
                    _ => ("esp", 32),
                };
                let bytes = bits / 8;
                let next = insn.address + insn.bytes_len as u64;
                format!(
                    "store.{bits} [{stack} - {bytes:#x}] = @{next:#x}; {stack} = {stack} - {bytes:#x}"
                )
            }
            // `cmove eax, ecx` keeps `eax` where the condition fails, and so
            // writes it either way.
            cmov if let Some(cond) = cmov.strip_prefix("cmov").and_then(condition) => {
                let (dest, source) = operands.split_once(", ")?;
                let is_register = |text: &str| {
                    !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric())
                };
                if !is_register(dest) || !is_register(source) {
                    return None;
                }
                format!("{dest} = flags.{cond:?} ? {source} : {dest}")
            }
            set => {
                let cond = condition(set.strip_prefix("set")?)?;
                let place = operands.trim();
                if place.is_empty() || !place.chars().all(|c| c.is_ascii_alphanumeric()) {
                    return None;
                }
                format!("{place} = flags.{cond:?}")
            }
        };
        Some(line)
    }

    /// `push` and `pop` move the stack pointer by the value they move, as
    /// `store.32 [esp - 0x4] = esi; esp = esp - 0x4` and `eax = load.32
    /// [esp]; esp = esp + 0x4`. A value in memory moves as a load or a
    /// store of it.
    fn list_statement(&self, insn: &Insn, tokens: &[&str], lifted: &Lifted) -> Option<String> {
        let name = hereticus_il::arch::printed_name(insn);
        let bits = lifted.memory?.width?.bits();
        let bytes = bits / 8;
        let stack = match bits {
            64 => "rsp",
            _ => "esp",
        };
        let [operand] = tokens else { return None };
        let in_memory = operand.starts_with('[');
        match name.as_str() {
            "push" => {
                let value = match in_memory {
                    true => format!("load.{bits} {operand}"),
                    false => operand.to_string(),
                };
                Some(format!(
                    "store.{bits} [{stack} - {bytes:#x}] = {value}; {stack} = {stack} - {bytes:#x}"
                ))
            }
            "pop" => {
                let popped = format!("load.{bits} [{stack}]");
                let moved = format!("{stack} = {stack} + {bytes:#x}");
                Some(match in_memory {
                    true => format!("store.{bits} {operand} = {popped}; {moved}"),
                    false => format!("{operand} = {popped}; {moved}"),
                })
            }
            _ => None,
        }
    }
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
