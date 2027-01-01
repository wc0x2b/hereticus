//! The registers of each architecture, by the names that the two views
//! print, and where a call finds its arguments and leaves its result.

use super::lines::FlagCond;
use hereticus_arch::{Abi, Arch};
use hereticus_il::Width;
use hereticus_il::arch::{ByteOrder, riscv};

/// How many registers a [`Registers`] can hold.
pub const SLOTS: usize = 40;

/// The most arguments that a convention passes in registers: PowerPC
/// passes eight, in `r3` to `r10`.
pub const MOST_REGISTER_ARGUMENTS: usize = 8;

/// A register that a name reads or writes: bits `shift..shift + width` of
/// one slot, as `ah` is bits 8 to 15 of `rax`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Named {
    /// Part of a slot, or all of it.
    Part(Part),
    /// A register that always reads as zero, as `xzr` and the MIPS `zero`.
    Zero(Width),
    /// The program counter of A32 and T32, which reads as the address of
    /// the instruction plus `ahead` bytes, and which a write to returns.
    ProgramCounter {
        /// How far ahead of the instruction it reads.
        ahead: u64,
    },
}

/// Bits of one slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    /// The slot.
    pub slot: usize,
    /// How wide the part is.
    pub width: Width,
    /// The lowest bit of the part.
    pub shift: u32,
    /// What a write does to the bits of the slot outside the part.
    pub write: Write,
}

/// What a write of part of a register does to the rest of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Write {
    /// Clears it, as a write of `w0` clears the upper half of `x0`, and one
    /// of `eax` that of `rax`.
    Clears,
    /// Keeps it, as a write of `al` keeps the rest of `rax`.
    Keeps,
}

/// Where a call finds its arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arguments {
    /// In the first `count` of these slots, in order.
    InRegisters {
        /// The slots.
        slots: [usize; MOST_REGISTER_ARGUMENTS],
        /// How many of them pass an argument.
        count: usize,
    },
    /// On the stack: argument `n`, from 0, at `n * width` bytes above the
    /// stack pointer at the call, and at `first + n * width` bytes above it
    /// at the entry.
    OnStack {
        /// The distance of the first argument at the entry.
        first: u64,
        /// The bytes of each argument.
        width: u64,
    },
}

/// The family of an architecture, which names its registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Aarch64,
    Arm,
    Thumb,
    Mips,
    X86_64,
    X86,
    PowerPc,
    RiscV,
}

/// What the flags hold after an operation whose line does not say that it
/// writes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuietFlags {
    /// The flags of the add or the subtract, as a compare leaves them.
    Arithmetic(Carry),
    /// A signed compare of the result with zero, whatever the operation, as
    /// a record form of PowerPC leaves in `cr0`: `andi. r8, r10, 7`.
    ComparedWithZero,
    /// Nothing that the check knows.
    Unknown,
}

/// How a shift by a register reads its amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShiftAmount {
    /// Modulo the width of the value, as MIPS and AArch64 read it.
    Wraps,
    /// The low bits of the register up to `mask`, and an amount as wide as
    /// the value or wider shifts all its bits out, as the A32 `lsl r0, r3`
    /// reads the low byte, and the PowerPC `slw` the low 6 bits.
    Saturates {
        /// The bits of the amount that the shift reads.
        mask: u64,
    },
}

/// What the carry flag says after an add, in the terms of a compare, whose
/// carry says that the subtract did not borrow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carry {
    /// It is set where the sum carries out, as on A32 and AArch64, which
    /// reads as a compare that did not borrow.
    OnSum,
    /// It is set where the sum carries out, which x86 reads as a borrow,
    /// so a compare holds it clear.
    Borrow,
}

/// The registers of one architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registers {
    family: Family,
    /// The width of a full register, and so of the address it holds.
    pub pointer: Width,
    /// The width of the addresses that a process uses. It is narrower than
    /// a register in n32 code, whose `addiu sp, 8` sign extends a word.
    pub address: Width,
    /// The order of the bytes of a value in memory.
    pub order: ByteOrder,
    /// Where a call finds its arguments.
    pub arguments: Arguments,
    /// The slot of the result.
    pub result: usize,
    /// The slot of the high half of a result of two registers, as the `r1`
    /// of a `double` that soft-float A32 code gives back in `r0` and `r1`.
    pub result_high: Option<usize>,
    /// The slot of the stack pointer.
    pub stack: usize,
}

impl Registers {
    /// The registers of AArch64.
    pub fn aarch64() -> Self {
        Self {
            family: Family::Aarch64,
            pointer: Width::Bits64,
            address: Width::Bits64,
            order: ByteOrder::Little,
            arguments: Arguments::InRegisters { slots: [0, 1, 2, 3, 4, 5, 6, 7], count: 8 },
            result: 0,
            result_high: None,
            stack: 31,
        }
    }

    /// The registers of `arch`, under `abi`, where this module knows the
    /// names of its registers.
    pub fn of(arch: &dyn Arch, abi: Abi) -> Option<Self> {
        let triple = arch.triple();
        let family = [
            ("aarch64", Family::Aarch64),
            ("thumb", Family::Thumb),
            ("arm", Family::Arm),
            ("mips", Family::Mips),
            ("x86_64", Family::X86_64),
            ("i386", Family::X86),
            ("i586", Family::X86),
            ("i686", Family::X86),
            ("powerpc", Family::PowerPc),
            ("riscv", Family::RiscV),
        ]
        .into_iter()
        .find_map(|(prefix, family)| triple.starts_with(prefix).then_some(family))?;
        let pointer = match arch.register_width() {
            4 => Width::Bits32,
            8 => Width::Bits64,
            _ => return None,
        };
        let convention = arch.calling_convention(abi)?;
        let mut registers = Self {
            family,
            pointer,
            address: if arch.pointer_width() == 4 { Width::Bits32 } else { pointer },
            order: arch.data_order(),
            arguments: Arguments::InRegisters { slots: [0; MOST_REGISTER_ARGUMENTS], count: 0 },
            result: 0,
            result_high: None,
            stack: 0,
        };
        let slot = |name: &str| match registers.named(name) {
            Some(Named::Part(Part { slot, .. })) => Some(slot),
            _ => None,
        };
        let result = slot(convention.result.name)?;
        let stack = slot(stack_name(family, pointer))?;
        let arguments = match convention.stack_arguments {
            Some(on_stack) => Arguments::OnStack {
                first: u64::try_from(on_stack.first).ok()?,
                width: u64::try_from(on_stack.width).ok()?,
            },
            None => {
                let mut slots = [0; MOST_REGISTER_ARGUMENTS];
                let count = convention.arguments.len();
                if count > MOST_REGISTER_ARGUMENTS {
                    return None;
                }
                for (into, named) in slots.iter_mut().zip(convention.arguments) {
                    *into = slot(named.name)?;
                }
                Arguments::InRegisters { slots, count }
            }
        };
        let result_high = match (family, pointer) {
            (Family::Arm | Family::Thumb, _) => slot("r1"),
            (Family::Mips, Width::Bits32) => slot("v1"),
            (Family::X86 | Family::X86_64, _) => slot("edx"),
            (Family::PowerPc, Width::Bits32) => slot("r4"),
            (Family::RiscV, Width::Bits32) => slot("a1"),
            _ => None,
        };
        registers.result = result;
        registers.result_high = result_high;
        registers.stack = stack;
        registers.arguments = arguments;
        Some(registers)
    }

    /// The carry after a test of bits, as `tst` and the x86 `test`. AArch64
    /// clears it. x86 clears its borrow flag, which is a set carry here, as
    /// the flags here keep the carry of AArch64.
    pub fn carry_after_test(&self) -> bool {
        match self.family {
            Family::X86_64 | Family::X86 => true,
            Family::Aarch64
            | Family::Arm
            | Family::Thumb
            | Family::Mips
            | Family::PowerPc
            | Family::RiscV => false,
        }
    }

    /// The condition that says that the last add carried, where an add
    /// writes the carry into the flags. PowerPC keeps it in `xer`.
    pub fn carry_after_add(&self) -> Option<FlagCond> {
        match self.quiet_flags() {
            QuietFlags::Arithmetic(Carry::OnSum) => Some(FlagCond::CarrySet),
            QuietFlags::Arithmetic(Carry::Borrow) => Some(FlagCond::CarryClear),
            QuietFlags::ComparedWithZero | QuietFlags::Unknown => None,
        }
    }

    /// What the flags hold after an operation whose line does not
    /// say that it writes them, as `subs r0, r0, #0` shows as `r0 = r0 -
    /// 0`.
    pub fn quiet_flags(&self) -> QuietFlags {
        match self.family {
            Family::Aarch64 | Family::Arm | Family::Thumb => QuietFlags::Arithmetic(Carry::OnSum),
            Family::X86_64 | Family::X86 => QuietFlags::Arithmetic(Carry::Borrow),
            Family::PowerPc => QuietFlags::ComparedWithZero,
            // MIPS and RISC-V have no flags.
            Family::Mips | Family::RiscV => QuietFlags::Unknown,
        }
    }

    /// The slots of the register arguments that the caller keeps a home
    /// for at the stack pointer of the entry, one pointer each, as 32-bit
    /// MIPS keeps one for `a0` to `a3`.
    pub fn argument_homes(&self) -> Option<&[usize]> {
        match (self.family, self.pointer, &self.arguments) {
            (Family::Mips, Width::Bits32, Arguments::InRegisters { slots, count }) => {
                Some(&slots[..*count])
            }
            _ => None,
        }
    }

    /// How a shift by a register reads its amount, for a value of `bits`.
    pub fn shift_amount(&self, bits: u32) -> ShiftAmount {
        match self.family {
            Family::Arm | Family::Thumb => ShiftAmount::Saturates { mask: 0xff },
            Family::PowerPc => ShiftAmount::Saturates { mask: u64::from(2 * bits - 1) },
            // A shift of 8 or 16 bits reads 5 bits of its amount too.
            Family::X86_64 | Family::X86 => {
                ShiftAmount::Saturates { mask: if bits == 64 { 63 } else { 31 } }
            }
            Family::Aarch64 | Family::Mips | Family::RiscV => ShiftAmount::Wraps,
        }
    }

    /// The register that `name` names.
    pub fn named(&self, name: &str) -> Option<Named> {
        match self.family {
            Family::Aarch64 => aarch64(name),
            Family::Arm => arm(name, 8),
            Family::Thumb => arm(name, 4),
            Family::Mips => mips(name, self.pointer),
            Family::X86_64 | Family::X86 => x86(name, self.pointer),
            Family::PowerPc => powerpc(name, self.pointer),
            Family::RiscV => riscv(name, self.pointer),
        }
    }
}

/// The name of the stack pointer.
fn stack_name(family: Family, pointer: Width) -> &'static str {
    match (family, pointer) {
        (Family::Aarch64 | Family::Arm | Family::Thumb | Family::Mips | Family::RiscV, _) => "sp",
        (Family::X86_64 | Family::X86, Width::Bits64) => "rsp",
        (Family::X86_64 | Family::X86, _) => "esp",
        (Family::PowerPc, _) => "r1",
    }
}

/// A whole register, which a write sets all of.
fn whole(slot: usize, width: Width) -> Option<Named> {
    Some(Named::Part(Part { slot, width, shift: 0, write: Write::Clears }))
}

/// The number that follows `prefix` in `name`, as 12 in `r12`, where it
/// is at most `last` and has no leading zero.
fn numbered(name: &str, prefix: &str, last: usize) -> Option<usize> {
    let digits = name.strip_prefix(prefix)?;
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    digits.parse().ok().filter(|number| *number <= last)
}

fn aarch64(name: &str) -> Option<Named> {
    match name {
        "xzr" => return Some(Named::Zero(Width::Bits64)),
        "wzr" => return Some(Named::Zero(Width::Bits32)),
        "sp" => return whole(31, Width::Bits64),
        "wsp" => return whole(31, Width::Bits32),
        "fp" => return whole(29, Width::Bits64),
        "lr" => return whole(30, Width::Bits64),
        _ => {}
    }
    if let Some(number) = numbered(name, "x", 30) {
        return whole(number, Width::Bits64);
    }
    numbered(name, "w", 30).and_then(|number| whole(number, Width::Bits32))
}

/// A32 and T32. `pc` reads `ahead` bytes past its instruction.
fn arm(name: &str, ahead: u64) -> Option<Named> {
    let number = match name {
        "sb" => 9,
        "sl" => 10,
        "fp" => 11,
        "ip" => 12,
        "sp" => 13,
        "lr" => 14,
        "pc" => return Some(Named::ProgramCounter { ahead }),
        name => numbered(name, "r", 12)?,
    };
    whole(number, Width::Bits32)
}

/// The names of the MIPS registers, by number.
const MIPS_NAMES: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp",
    "ra",
];

/// MIPS32 and MIPS64, whose names for eight registers differ: see
/// [`hereticus_il::arch::mips64::REGISTERS`].
fn mips(name: &str, width: Width) -> Option<Named> {
    let names = match width {
        Width::Bits64 => &hereticus_il::arch::mips64::REGISTERS,
        Width::Bits8 | Width::Bits16 | Width::Bits32 | Width::Bits128 => &MIPS_NAMES,
    };
    let number = match name {
        "zero" => return Some(Named::Zero(width)),
        "s8" | "fp" => 30,
        "hi" => 32,
        "lo" => 33,
        name => names.iter().position(|known| *known == name)?,
    };
    whole(number, width)
}

/// The names of the x86 registers, by number, in their 64-, 32-, 16- and
/// 8-bit forms.
const X86_NAMES: [[&str; 4]; 8] = [
    ["rax", "eax", "ax", "al"],
    ["rcx", "ecx", "cx", "cl"],
    ["rdx", "edx", "dx", "dl"],
    ["rbx", "ebx", "bx", "bl"],
    ["rsp", "esp", "sp", "spl"],
    ["rbp", "ebp", "bp", "bpl"],
    ["rsi", "esi", "si", "sil"],
    ["rdi", "edi", "di", "dil"],
];

/// x86 and x86-64. A write of a 32-bit register clears the upper half of
/// its 64-bit one, and a write of a 16- or 8-bit one keeps the rest.
fn x86(name: &str, pointer: Width) -> Option<Named> {
    let part = |slot, width, shift| {
        let write = match width {
            Width::Bits8 | Width::Bits16 => Write::Keeps,
            Width::Bits32 | Width::Bits64 | Width::Bits128 => Write::Clears,
        };
        Some(Named::Part(Part { slot, width, shift, write }))
    };
    let widths = [Width::Bits64, Width::Bits32, Width::Bits16, Width::Bits8];
    for (slot, names) in X86_NAMES.iter().enumerate() {
        if let Some(form) = names.iter().position(|known| *known == name) {
            if widths[form] > pointer {
                return None;
            }
            return part(slot, widths[form], 0);
        }
    }
    if let Some(slot) = ["ah", "ch", "dh", "bh"].iter().position(|known| *known == name) {
        return part(slot, Width::Bits8, 8);
    }
    if pointer != Width::Bits64 {
        return None;
    }
    // `r8` to `r15`, with the suffixes `d`, `w` and `b` of their halves.
    // A decoder can name the low byte with `l`, as `r12l`.
    let digits = name.strip_prefix('r')?;
    let split = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
    let (number, suffix) = digits.split_at(split);
    let number = numbered(number, "", 15).filter(|number| *number >= 8)?;
    let width = match suffix {
        "" => Width::Bits64,
        "d" => Width::Bits32,
        "w" => Width::Bits16,
        "b" | "l" => Width::Bits8,
        _ => return None,
    };
    part(number, width, 0)
}

fn powerpc(name: &str, pointer: Width) -> Option<Named> {
    let number = match name {
        "lr" => 32,
        "ctr" => 33,
        name => numbered(name, "r", 31)?,
    };
    whole(number, pointer)
}

fn riscv(name: &str, pointer: Width) -> Option<Named> {
    let number = match name {
        "zero" => return Some(Named::Zero(pointer)),
        "fp" => 8,
        name => riscv::REGISTERS.iter().position(|known| *known == name)?,
    };
    whole(number, pointer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(named: Option<Named>) -> Part {
        match named {
            Some(Named::Part(part)) => part,
            other => panic!("no part: {other:?}"),
        }
    }

    #[test]
    fn each_family_names_its_registers() {
        assert_eq!(part(aarch64("w3")).width, Width::Bits32);
        assert_eq!(part(arm("ip", 8)).slot, 12);
        assert_eq!(arm("pc", 4), Some(Named::ProgramCounter { ahead: 4 }));
        let mips = |name| mips(name, Width::Bits32);
        assert_eq!(part(mips("t9")).slot, 25);
        assert_eq!(part(mips("lo")).slot, 33);
        assert_eq!(mips("zero"), Some(Named::Zero(Width::Bits32)));
        assert_eq!(part(powerpc("r31", Width::Bits64)).width, Width::Bits64);
        assert_eq!(part(riscv("s11", Width::Bits64)).slot, 27);
        assert_eq!(part(riscv("a0", Width::Bits32)).width, Width::Bits32);
        assert_eq!(riscv("zero", Width::Bits64), Some(Named::Zero(Width::Bits64)));
        for (name, slot) in [("r9", 9), ("r10", 10), ("r15", 15)] {
            assert_eq!(part(powerpc(name, Width::Bits32)).slot, slot);
        }
    }

    #[test]
    fn a_part_of_an_x86_register_keeps_the_rest_but_a_32_bit_one_clears_it() {
        let ah = part(x86("ah", Width::Bits64));
        assert_eq!((ah.slot, ah.shift, ah.write), (0, 8, Write::Keeps));
        assert_eq!(part(x86("r12d", Width::Bits64)).write, Write::Clears);
        assert_eq!(part(x86("r12w", Width::Bits64)).write, Write::Keeps);
        assert_eq!(part(x86("sil", Width::Bits64)).slot, 6);
        // i686 has no 64-bit registers.
        assert!(x86("rax", Width::Bits32).is_none());
        assert!(x86("r8", Width::Bits32).is_none());
    }

    #[test]
    fn a_name_that_no_family_gives_is_no_register() {
        for name in ["x31", "x01", "w31", "q0", "d15", "sp1"] {
            assert!(aarch64(name).is_none(), "{name}");
        }
        for name in ["r13", "r08", "pc1", "s0"] {
            assert!(arm(name, 8).is_none(), "{name}");
        }
        for name in ["r16", "r7", "r08", "r12q", "xmm0", "eip"] {
            assert!(x86(name, Width::Bits64).is_none(), "{name}");
        }
        for name in ["r32", "r01", "cr0", "f1"] {
            assert!(powerpc(name, Width::Bits32).is_none(), "{name}");
        }
        for name in ["t7", "s12", "a8", "x1", "fa0"] {
            assert!(riscv(name, Width::Bits64).is_none(), "{name}");
        }
        assert!(mips("t10", Width::Bits32).is_none());
        assert!(mips("t4", Width::Bits64).is_none());
        assert_eq!(part(mips("a4", Width::Bits64)).slot, 8);
    }
}
