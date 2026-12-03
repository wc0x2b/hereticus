//! The rules of the IL view of PowerPC code.

use hereticus_il::arch::{Insn, powerpc};

use super::{Reading, ResultFlags, Rules};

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

    /// The branches through `ctr` and `lr`, which the IL holds as other
    /// operations: `bctrl` is `call ctr`, `bctr` is `goto ctr`, `bdnz`
    /// counts `ctr` down and branches where it is not zero, and `bcl 20,
    /// 31, $+0x4` reads the address of the next instruction into `lr`.
    fn own_statement(
        &self,
        insn: &Insn,
        _shown: &[&str],
        _reading: &mut Reading,
    ) -> Option<String> {
        let text = insn.to_string();
        let (name, operands) = text.split_once(' ').unwrap_or((&text, ""));
        Some(match (name, operands) {
            ("bctrl", "") => "call ctr".to_string(),
            ("bctr", "") => "goto ctr".to_string(),
            ("bdnz", target) if target.starts_with('$') => {
                format!("ctr = ctr - 1; if (ctr != 0) goto {target}")
            }
            ("bcl", "20, 31, $+0x4") => format!("lr = @{:#x}", insn.address + 4),
            _ => return None,
        })
    }

    /// `lis` puts its constant in the upper half, which the IL holds
    /// shifted.
    fn upper_half_shift(&self, _insn: &Insn) -> Option<u32> {
        Some(0)
    }
}
