//! The rules of the IL view of x86 code.

use hereticus_il::Lifted;
use hereticus_il::arch::Insn;

use super::Rules;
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
