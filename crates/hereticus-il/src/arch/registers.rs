//! The registers of each instruction set, by the names that its decoder
//! prints.
//!
//! A decoder gives the text of an operand, and [`register_named`] says
//! which [`Register`] a word of it names, so that a tree holds registers
//! and no reader of it has to know the names.

use super::InstructionSet;
use super::mips::{HI, LO, Mode as MipsMode};
use super::mips32::FLOAT_REGISTERS as MIPS32_FLOAT;
use super::mips64::FLOAT_REGISTERS as MIPS64_FLOAT;
use super::powerpc::Mode as PowerPcMode;
use super::riscv::{self, Mode as RiscVMode};
use super::x86::Mode as X86Mode;
use crate::tree::{Expr, Register};
use crate::{Reg, Width};

/// The register that `name`, as `x0`, `ah` or `v3.16b`, names on `set`.
/// `None` for a system register, as `cpsr`, and for a list of registers.
pub fn register_named(set: InstructionSet, name: &str) -> Option<Register> {
    match set {
        InstructionSet::Aarch64 => aarch64(name),
        InstructionSet::Arm | InstructionSet::Thumb => arm(name),
        InstructionSet::Mips(reader) => mips(name, reader.mode()),
        InstructionSet::Mips16(_) => mips(name, MipsMode::Bits32),
        InstructionSet::RiscV(reader) => riscv(name, reader.mode()),
        InstructionSet::X86(mode) => x86(name, mode),
        InstructionSet::PowerPc(reader) => powerpc(name, reader.mode()),
    }
}

/// Turn each [`Expr::Name`] in `tree` that names a register of `set` into
/// that register.
pub(super) fn name_registers(set: InstructionSet, tree: &mut Expr) {
    match tree {
        Expr::Name(name) => {
            if let Some(register) = register_named(set, name) {
                *tree = Expr::Register(register);
            }
        }
        Expr::Const(_)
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
        | Expr::Raw(_) => tree.for_each_part(&mut |part| name_registers(set, part)),
    }
}

/// The number that follows `prefix` in `name`, as 12 in `r12`, where it is
/// at most `last` and starts with no zero.
fn numbered(name: &str, prefix: &str, last: u8) -> Option<u8> {
    let digits = name.strip_prefix(prefix)?;
    let is_number = match digits.as_bytes() {
        [b'0'] => true,
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    digits.parse().ok().filter(|number| is_number && *number <= last)
}

fn aarch64(name: &str) -> Option<Register> {
    use Width::{Bits8, Bits16, Bits32, Bits64, Bits128};
    /// The frame pointer and the link register, which code can name so.
    const FRAME: u8 = 29;
    const LINK: u8 = 30;
    let general = |number, width| Some(Register::new(Reg::General(number), width, name));
    match name {
        "sp" => return Some(Register::new(Reg::Stack, Bits64, name)),
        "wsp" => return Some(Register::new(Reg::Stack, Bits32, name)),
        "xzr" => return Some(Register::zero(Bits64, name)),
        "wzr" => return Some(Register::zero(Bits32, name)),
        "fp" => return general(FRAME, Bits64),
        "lr" => return general(LINK, Bits64),
        _ => {}
    }
    let (first, _) = name.split_at_checked(1)?;
    let width = match first {
        "x" => return general(numbered(name, first, 30)?, Bits64),
        "w" => return general(numbered(name, first, 30)?, Bits32),
        "v" => return arranged(name),
        "b" => Bits8,
        "h" => Bits16,
        "s" => Bits32,
        "d" => Bits64,
        "q" => Bits128,
        _ => return None,
    };
    let number = numbered(name, first, 31)?;
    Some(Register::new(Reg::Vector(number), width, name))
}

/// A vector register of A64 with its arrangement, as `v3.16b`, or with the
/// size of the one lane that the operand reads, as `v3.b` of `v3.b[1]`.
fn arranged(name: &str) -> Option<Register> {
    let (vector, arrangement) = name.split_once('.').unwrap_or((name, "16b"));
    let number = numbered(vector, "v", 31)?;
    let size = match arrangement.chars().next_back()? {
        'b' => 8,
        'h' => 16,
        's' => 32,
        'd' => 64,
        'q' => 128,
        _ => return None,
    };
    let lanes = match &arrangement[..arrangement.len() - 1] {
        "" => 1,
        lanes => numbered(lanes, "", 16)?,
    };
    let width = Width::from_bits(size * u32::from(lanes))?;
    Some(Register::new(Reg::Vector(number), width, name))
}

/// A32 and T32. A `q` register is two `d` registers, and holds the number
/// of the first, as the lift names it.
fn arm(name: &str) -> Option<Register> {
    let general = |number| Some(Register::new(Reg::General(number), Width::Bits32, name));
    match name {
        "sb" => return general(9),
        "sl" => return general(10),
        "fp" => return general(11),
        "ip" => return general(12),
        "lr" => return general(14),
        "sp" => return Some(Register::new(Reg::Stack, Width::Bits32, name)),
        "pc" => return Some(Register::new(Reg::ProgramCounter, Width::Bits32, name)),
        _ => {}
    }
    let (first, _) = name.split_at_checked(1)?;
    let (number, width) = match first {
        "r" => return general(numbered(name, first, 12)?),
        "s" => (numbered(name, first, 31)?, Width::Bits32),
        "d" => (numbered(name, first, 31)?, Width::Bits64),
        "q" => (numbered(name, first, 15)? * 2, Width::Bits128),
        _ => return None,
    };
    Some(Register::new(Reg::Vector(number), width, name))
}

/// MIPS32, MIPS64 and MIPS16e, whose stack pointer is a general register.
/// The names of the general registers, as `t0`, differ by the ABI.
fn mips(name: &str, mode: MipsMode) -> Option<Register> {
    /// The register that both `fp` and `s8` name.
    const FRAME: u8 = 30;
    let (width, float_names) = match mode {
        MipsMode::Bits32 => (Width::Bits32, &MIPS32_FLOAT),
        MipsMode::N32 | MipsMode::N64 => (Width::Bits64, &MIPS64_FLOAT),
    };
    let register = |reg| Some(Register::new(reg, width, name));
    match name {
        "zero" => return Some(Register::zero(width, name)),
        "fp" => return register(Reg::General(FRAME)),
        "hi" => return register(HI),
        "lo" => return register(LO),
        "pc" => return register(Reg::ProgramCounter),
        _ => {}
    }
    let position =
        |names: &[&str]| names.iter().position(|known| *known == name).map(|number| number as u8);
    let general = position(mode.register_names()).map(Reg::General);
    register(general.or_else(|| position(float_names).map(Reg::Vector))?)
}

/// RISC-V, whose registers go by the names of the ABI.
fn riscv(name: &str, mode: RiscVMode) -> Option<Register> {
    /// The register that both `fp` and `s0` name.
    const FRAME: u8 = 8;
    let width = match mode {
        RiscVMode::Bits32 => Width::Bits32,
        RiscVMode::Bits64 => Width::Bits64,
    };
    let register = |reg| Some(Register::new(reg, width, name));
    match name {
        "zero" => return Some(Register::zero(width, name)),
        "sp" => return register(Reg::Stack),
        "fp" => return register(Reg::General(FRAME)),
        "pc" => return register(Reg::ProgramCounter),
        _ => {}
    }
    let position =
        |names: &[&str]| names.iter().position(|known| *known == name).map(|number| number as u8);
    if let Some(number) = position(&riscv::REGISTERS) {
        return register(Reg::General(number));
    }
    let number = position(&riscv::FLOAT_REGISTERS)?;
    Some(Register::new(Reg::Vector(number), Width::Bits64, name))
}

/// The general registers of x86 that have a name of their own, by number,
/// in their 64-, 32-, 16- and 8-bit forms.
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

/// The bytes at bits 8 to 15 of the first four registers, by number.
const X86_HIGH_BYTES: [&str; 4] = ["ah", "ch", "dh", "bh"];

/// The width of each form of [`X86_NAMES`].
const X86_WIDTHS: [Width; 4] = [Width::Bits64, Width::Bits32, Width::Bits16, Width::Bits8];

fn x86(name: &str, mode: X86Mode) -> Option<Register> {
    /// The number of the stack pointer among the general registers.
    const STACK: usize = 4;
    let widest = match mode {
        X86Mode::Bits32 => Width::Bits32,
        X86Mode::Bits64 => Width::Bits64,
    };
    for (number, forms) in X86_NAMES.iter().enumerate() {
        if let Some(form) = forms.iter().position(|known| *known == name) {
            let reg = if number == STACK { Reg::Stack } else { Reg::General(number as u8) };
            let width = Some(X86_WIDTHS[form]).filter(|width| *width <= widest)?;
            return Some(Register::new(reg, width, name));
        }
    }
    if let Some(number) = X86_HIGH_BYTES.iter().position(|known| *known == name) {
        return Some(Register::high_byte(Reg::General(number as u8), name));
    }
    match name {
        "rip" => return Some(Register::new(Reg::ProgramCounter, Width::Bits64, name)),
        "eip" => return Some(Register::new(Reg::ProgramCounter, Width::Bits32, name)),
        _ => {}
    }
    for (prefix, width) in [("xmm", Some(Width::Bits128)), ("ymm", None), ("zmm", None)] {
        if let Some(number) = numbered(name, prefix, 31) {
            return Some(Register::new(Reg::Vector(number), width, name));
        }
    }
    if mode != X86Mode::Bits64 {
        return None;
    }
    // `r8` to `r15`, with the suffixes `d`, `w` and `b` of their parts. A
    // decoder can name the low byte with `l`, as `r12l`.
    let (whole, width) = match name.split_at_checked(name.len().checked_sub(1)?)? {
        (whole, "d") => (whole, Width::Bits32),
        (whole, "w") => (whole, Width::Bits16),
        (whole, "b" | "l") => (whole, Width::Bits8),
        _ => (name, Width::Bits64),
    };
    let number = numbered(whole, "r", 15).filter(|number| *number >= 8)?;
    Some(Register::new(Reg::General(number), width, name))
}

fn powerpc(name: &str, mode: PowerPcMode) -> Option<Register> {
    let pointer = match mode {
        PowerPcMode::Bits32 => Width::Bits32,
        PowerPcMode::Bits64 => Width::Bits64,
    };
    match name {
        "lr" => return Some(Register::new(super::powerpc::LINK, pointer, name)),
        "ctr" => return Some(Register::new(super::powerpc::COUNT, pointer, name)),
        "r1" => return Some(Register::new(Reg::Stack, pointer, name)),
        _ => {}
    }
    if let Some(number) = numbered(name, "r", 31) {
        return Some(Register::new(Reg::General(number), pointer, name));
    }
    if let Some(number) = numbered(name, "f", 31) {
        return Some(Register::new(Reg::Vector(number), Width::Bits64, name));
    }
    // The first 32 registers of VSX hold the floating point registers, and
    // the last 32 the vector registers, which the lift counts from 0 both.
    let number = numbered(name, "vs", 63).map(|number| number % 32);
    let number = number.or_else(|| numbered(name, "v", 31))?;
    Some(Register::new(Reg::Vector(number), Width::Bits128, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::{mips::Mips32, powerpc::PowerPc, riscv::RiscV};
    use rstest::rstest;

    const A64: InstructionSet = InstructionSet::Aarch64;
    const A32: InstructionSet = InstructionSet::Arm;
    const MIPS: InstructionSet = InstructionSet::Mips(Mips32::BIG);
    const N32: InstructionSet = InstructionSet::Mips(Mips32::BIG_N32);
    const RV32: InstructionSet = InstructionSet::RiscV(RiscV::BITS32);
    const RV64: InstructionSet = InstructionSet::RiscV(RiscV::BITS64);
    const X86_64: InstructionSet = InstructionSet::X86(X86Mode::Bits64);
    const X86_32: InstructionSet = InstructionSet::X86(X86Mode::Bits32);
    const PPC: InstructionSet = InstructionSet::PowerPc(PowerPc::BIG);
    const PPC64: InstructionSet = InstructionSet::PowerPc(PowerPc::BIG64);

    #[rstest]
    #[case(A64, "x0", Reg::General(0), 64)]
    #[case(A64, "w30", Reg::General(30), 32)]
    #[case(A64, "wsp", Reg::Stack, 32)]
    #[case(A64, "s31", Reg::Vector(31), 32)]
    #[case(A64, "v3.16b", Reg::Vector(3), 128)]
    #[case(A64, "v3.2s", Reg::Vector(3), 64)]
    #[case(A64, "v3.h", Reg::Vector(3), 16)]
    #[case(A32, "ip", Reg::General(12), 32)]
    #[case(A32, "pc", Reg::ProgramCounter, 32)]
    #[case(A32, "d17", Reg::Vector(17), 64)]
    #[case(A32, "q8", Reg::Vector(16), 128)]
    #[case(MIPS, "sp", Reg::General(29), 32)]
    #[case(MIPS, "s8", Reg::General(30), 32)]
    #[case(MIPS, "lo", LO, 32)]
    #[case(MIPS, "fa0f", Reg::Vector(13), 32)]
    #[case(MIPS, "t0", Reg::General(8), 32)]
    #[case(N32, "t0", Reg::General(12), 64)]
    #[case(N32, "a4", Reg::General(8), 64)]
    #[case(N32, "sp", Reg::General(29), 64)]
    #[case(N32, "f12", Reg::Vector(12), 64)]
    #[case(RV32, "sp", Reg::Stack, 32)]
    #[case(RV64, "s0", Reg::General(8), 64)]
    #[case(RV64, "t6", Reg::General(31), 64)]
    #[case(RV32, "fa0", Reg::Vector(10), 64)]
    #[case(X86_64, "rsp", Reg::Stack, 64)]
    #[case(X86_64, "sil", Reg::General(6), 8)]
    #[case(X86_64, "r12l", Reg::General(12), 8)]
    #[case(X86_64, "r8d", Reg::General(8), 32)]
    #[case(X86_64, "xmm9", Reg::Vector(9), 128)]
    #[case(X86_32, "ebp", Reg::General(5), 32)]
    #[case(PPC, "r1", Reg::Stack, 32)]
    #[case(PPC64, "r31", Reg::General(31), 64)]
    #[case(PPC, "ctr", Reg::General(33), 32)]
    #[case(PPC, "f1", Reg::Vector(1), 64)]
    #[case(PPC64, "vs63", Reg::Vector(31), 128)]
    fn a_name_gives_its_register_and_width(
        #[case] set: InstructionSet,
        #[case] name: &str,
        #[case] reg: Reg,
        #[case] bits: u32,
    ) {
        let register = register_named(set, name).expect("a register");
        assert_eq!(register.reg(), Some(reg));
        assert_eq!(register.width().map(Width::bits), Some(bits));
        assert_eq!(register.to_string(), name);
        assert!(!register.is_high_byte());
    }

    #[test]
    fn a_register_that_reads_as_zero_holds_no_register_of_the_il() {
        for (set, name) in [(A64, "xzr"), (A64, "wzr"), (MIPS, "zero"), (RV64, "zero")] {
            let register = register_named(set, name).expect("a register");
            assert_eq!(register.reg(), None, "{name}");
        }
    }

    #[test]
    fn the_high_byte_of_a_register_is_apart_from_its_low_byte() {
        let high = register_named(X86_64, "ch").expect("a register");
        let low = register_named(X86_64, "cl").expect("a register");
        assert!(high.is_high_byte() && !low.is_high_byte());
        assert_eq!(high.reg(), low.reg());
        assert_ne!(high, low);
        // No [`Width`] holds the 256 bits of a `ymm` register.
        let wide = register_named(X86_64, "ymm3").expect("a register");
        assert_eq!((wide.reg(), wide.width()), (Some(Reg::Vector(3)), None));
    }

    #[rstest]
    #[case(A64, &["x31", "x01", "x", "", "v3.16x", "v3.", "v3.3b", "{v1.16b}", "r0", "tpidr_el0", "é"])]
    #[case(A32, &["r13", "r08", "s32", "q16", "cpsr", "{r4, lr}", "fp!"])]
    #[case(N32, &["ft0", "f32", "t4"])]
    #[case(RV64, &["x5", "a8", "ft12", "fcsr", "v1"])]
    #[case(MIPS, &["a4", "t10", "fcc0", "ra2", "Status"])]
    #[case(X86_64, &["r7", "r16", "r08", "r12q", "st0", "gs", "d", "xmm32"])]
    #[case(X86_32, &["rax", "r8", "r8d", "xmmm"])]
    #[case(PPC, &["r32", "r01", "cr0", "cr0.eq", "vs64"])]
    fn a_name_of_no_register_gives_none(#[case] set: InstructionSet, #[case] names: &[&str]) {
        for name in names {
            assert_eq!(register_named(set, name), None, "{name}");
        }
    }

    #[test]
    fn a_tree_of_names_holds_its_registers() {
        let name = |name: &str| Expr::Name(name.to_string());
        let mut tree = Expr::Apply(
            Box::new(name("compare")),
            vec![Expr::Load {
                width: Width::Bits64,
                signed: crate::tree::Signedness::Unsigned,
                address: Box::new(name("x3")),
            }],
        );
        let text = tree.to_string();
        name_registers(A64, &mut tree);
        assert_eq!(tree.to_string(), text);
        let x3 = register_named(A64, "x3").expect("a register");
        assert!(tree.any(&|part| *part == Expr::Register(x3.clone())));
        assert!(tree.any(&|part| *part == name("compare")), "a word of the IL");

        let mut shifted = Expr::Raw("r1, lsl 2".to_string());
        name_registers(A32, &mut shifted);
        assert_eq!(shifted, Expr::Raw("r1, lsl 2".to_string()), "a part held as text stays");
    }
}
