//! The decoder and the lifter of RISC-V, 32-bit and 64-bit, which read one
//! instruction at a time and know nothing of the binary around it. The
//! rules that find functions in RISC-V code are in `hereticus-recovery`,
//! and the rules the matching reads in `hereticus-arch`.
//!
//! The decoder reads the base set with the M, A, F, D and C extensions, as
//! every Linux distribution builds for, and Zcb, Zba, Zbb, Zbs and Zicond,
//! which the newer application profiles add. A word of another extension,
//! as the vector one, stays unread, but keeps its length.
//!
//! A compressed instruction takes 2 bytes and does what one of 4 bytes
//! does. The assembler picks the form by the registers and the constant, so
//! both read as the long one, and only the length tells them apart.
//!
//! RISC-V has no flags: a branch compares two registers, and `slt` writes
//! the outcome of a compare to a register, as on MIPS.

mod compressed;
mod table;

use crate as il;
use crate::arch::{DecodeError, Decoder, Insn, InsnKind, InstructionSet, Printing};
use compact_str::{CompactString, ToCompactString as _};
use il::tree::{BinaryOp, Constant, Expr};
use smallvec::SmallVec;

pub use table::Op;

/// How many bytes the shortest instruction takes, which a compressed one
/// does.
pub const SHORTEST: usize = 2;

/// How many bytes an instruction that is not compressed takes.
pub const LONGEST: usize = 4;

/// The text of bytes the decoder cannot read.
const UNKNOWN_TEXT: &str = "(unknown)";

/// The number of the return address register, `ra`.
pub const RA: u8 = 1;

/// The number of the stack pointer, `sp`.
pub const SP: u8 = 2;

/// The number of the global pointer, `gp`.
pub const GP: u8 = 3;

/// The number of `t0`, which a call to a routine that saves registers
/// leaves its return address in.
pub const T0: u8 = 5;

/// The names of the general registers by the ABI, by number.
pub const REGISTERS: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

/// The names of the floating point registers by the ABI, by number.
pub const FLOAT_REGISTERS: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
    "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
    "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

/// How wide an address and a general register of RISC-V are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// 32 bits, as the ESP32-C3 runs.
    Bits32,
    /// 64 bits, as Linux distributions run.
    Bits64,
}

/// RISC-V, little endian, in one mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RiscV {
    mode: Mode,
}

/// What [`Insn::opcode`] holds for RISC-V.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decoded {
    /// The operation, by the name of its 32-bit form.
    pub op: Op,
    /// Whether an alias can name it.
    pub form: Form,
}

/// Whether an instruction reads as the alias that the assembler prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// As an alias where one names it: `addi a0, a1, 0` as `mv a0, a1`.
    Alias,
    /// As it is encoded. The lower part of an address can be 0 in one build
    /// and not in another, so an `addi` that adds one is no `mv`.
    Plain,
}

/// An operand that an instruction holds, by the bits it sits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Field {
    /// The general register written.
    Rd,
    /// The first general register read.
    Rs1,
    /// The second general register read.
    Rs2,
    /// The floating point register written.
    Fd,
    /// The first floating point register read.
    Fs1,
    /// The second floating point register read.
    Fs2,
    /// The third floating point register read.
    Fs3,
    /// The rounding mode, which prints where it is not the one the status
    /// register holds.
    Rounding,
    /// The rounding mode of a conversion that never rounds, which prints
    /// where it is not the first.
    ExactRounding,
    /// A constant of 12 bits, with its sign.
    Immediate,
    /// The upper 20 bits of a value.
    Upper,
    /// The upper 20 bits of a distance from the program counter.
    PcUpper,
    /// How far a register is shifted.
    Amount,
    /// How far the low word of a register is shifted.
    WordAmount,
    /// Where a conditional branch goes.
    BranchTarget,
    /// Where `jal` goes.
    JumpTarget,
    /// The place `jalr` goes: a register and a distance from it.
    Callee,
    /// The place in memory that a load reads.
    LoadMemory,
    /// The place in memory that a store writes.
    StoreMemory,
    /// The place in memory of an atomic access, which has no offset.
    Address,
    /// A control and status register.
    Csr,
    /// A constant of 5 bits, in the place of a register.
    SmallConstant,
    /// The accesses before a fence that it orders.
    Predecessor,
    /// The accesses after a fence that it orders.
    Successor,
    /// The zero that an alias, as `seqz`, compares against and does not
    /// print.
    ImpliedZero,
}

/// How an instruction reads: its name and its operands, where an alias
/// names a plain use of a wider instruction, as `mv` does for `addi`.
struct Spelling {
    name: &'static str,
    fields: SmallVec<[Field; 5]>,
}

impl RiscV {
    /// 32-bit RISC-V.
    pub const BITS32: Self = Self { mode: Mode::Bits32 };
    /// 64-bit RISC-V.
    pub const BITS64: Self = Self { mode: Mode::Bits64 };

    /// The decoder of `mode`, which lives as long as the program, as
    /// [`crate::arch::reader_of`] needs.
    pub fn of(mode: Mode) -> &'static Self {
        match mode {
            Mode::Bits32 => &Self::BITS32,
            Mode::Bits64 => &Self::BITS64,
        }
    }

    /// The width of an address and a general register.
    pub fn mode(self) -> Mode {
        self.mode
    }

    /// [`RiscV::mode`], as the IL names a width.
    fn width(self) -> il::Width {
        match self.mode {
            Mode::Bits32 => il::Width::Bits32,
            Mode::Bits64 => il::Width::Bits64,
        }
    }

    /// The word of the 32-bit form of the instruction that `bytes` start
    /// with, and how many bytes the instruction takes. The word is `None`
    /// where `bytes` hold a compressed instruction this does not read.
    fn word(self, bytes: &[u8]) -> Result<(Option<u32>, usize), DecodeError> {
        let half = bytes.first_chunk::<SHORTEST>().ok_or(DecodeError::Truncated)?;
        let half = u16::from_le_bytes(*half);
        if half & 3 != 3 {
            return Ok((compressed::expand(half, self.mode), SHORTEST));
        }
        let word = bytes.first_chunk::<LONGEST>().ok_or(DecodeError::Truncated)?;
        Ok((Some(u32::from_le_bytes(*word)), LONGEST))
    }

    /// The instruction at `offset` of `code`, which starts at `address`,
    /// and its text where `printing` asks for it.
    pub fn read(
        self,
        code: &[u8],
        offset: usize,
        address: u64,
        printing: Printing,
    ) -> Result<(Insn, String), DecodeError> {
        let bytes = code.get(offset..).ok_or(DecodeError::Truncated)?;
        let (word, length) = self.word(bytes)?;
        let bytes = &bytes[..length];
        let insn_address = address + offset as u64;
        let found = word.and_then(|word| Some((word, table::find(word, self.mode)?)));
        let Some((word, op)) = found else {
            let unread = crate::arch::Opcode::Unread(InstructionSet::RiscV(self));
            let insn = Insn::new(insn_address, bytes, InsnKind::Unknown, unread);
            let text = printing.text(|| format!("{UNKNOWN_TEXT} 0x{}", super::hex_word(bytes)));
            return Ok((insn, text));
        };
        let decoded = Decoded { op, form: Form::Alias };
        let kind = classify(op, word, insn_address, self.mode);
        let opcode = crate::arch::Opcode::RiscV(decoded, self);
        let text = printing.text(|| print(decoded, word));
        Ok((Insn::new(insn_address, bytes, kind, opcode), text))
    }
}

/// What the decoder read for `insn`, where it read RISC-V.
pub fn decoded(insn: &Insn) -> Option<Decoded> {
    match insn.opcode {
        crate::arch::Opcode::RiscV(decoded, _) => Some(decoded),
        crate::arch::Opcode::None
        | crate::arch::Opcode::Unread(_)
        | crate::arch::Opcode::Aarch64(_)
        | crate::arch::Opcode::Data
        | crate::arch::Opcode::Arm(_)
        | crate::arch::Opcode::Thumb(_)
        | crate::arch::Opcode::Mips(..)
        | crate::arch::Opcode::Mips16(..)
        | crate::arch::Opcode::X86(..)
        | crate::arch::Opcode::PowerPc(..)
        | crate::arch::Opcode::PowerPcVsx(..) => None,
    }
}

/// The operation of `insn`, where it is a RISC-V instruction.
pub fn op_of(insn: &Insn) -> Option<Op> {
    decoded(insn).map(|decoded| decoded.op)
}

/// The word of `insn`, in its 32-bit form, where it is a RISC-V instruction.
fn word_of(insn: &Insn) -> Option<u32> {
    match insn.opcode {
        crate::arch::Opcode::RiscV(_, reader) => reader.word(insn.bytes()).ok()?.0,
        crate::arch::Opcode::None
        | crate::arch::Opcode::Unread(_)
        | crate::arch::Opcode::Aarch64(_)
        | crate::arch::Opcode::Data
        | crate::arch::Opcode::Arm(_)
        | crate::arch::Opcode::Thumb(_)
        | crate::arch::Opcode::Mips(..)
        | crate::arch::Opcode::Mips16(..)
        | crate::arch::Opcode::X86(..)
        | crate::arch::Opcode::PowerPc(..)
        | crate::arch::Opcode::PowerPcVsx(..) => None,
    }
}

/// The registers and the constant that an instruction holds, by their
/// numbers, for a rule that reads one shape of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parts {
    /// The operation.
    pub op: Op,
    /// The number of the register written, where the operation writes one.
    pub rd: u8,
    /// The number of the first register read.
    pub rs1: u8,
    /// The number of the second register read.
    pub rs2: u8,
    /// The constant of an instruction that holds one: the 12 bits of `addi`
    /// and of a load, the offset of a store, or the whole value that `lui`
    /// and `auipc` form.
    pub constant: i64,
}

/// The parts of `insn`, where it is a RISC-V instruction. A field that the
/// operation does not have holds bits of another.
pub fn parts(insn: &Insn) -> Option<Parts> {
    let op = op_of(insn)?;
    let word = word_of(insn)?;
    let constant = op.fields().iter().find_map(|field| match field {
        Field::Immediate | Field::LoadMemory | Field::Callee => Some(immediate(word)),
        Field::StoreMemory => Some(store_offset(word)),
        Field::Upper | Field::PcUpper => Some(upper(word)),
        Field::Amount | Field::WordAmount => Some(amount(word).into()),
        Field::Rd
        | Field::Rs1
        | Field::Rs2
        | Field::Fd
        | Field::Fs1
        | Field::Fs2
        | Field::Fs3
        | Field::Rounding
        | Field::ExactRounding
        | Field::BranchTarget
        | Field::JumpTarget
        | Field::Address
        | Field::Csr
        | Field::SmallConstant
        | Field::Predecessor
        | Field::Successor
        | Field::ImpliedZero => None,
    });
    Some(Parts {
        op,
        rd: number(word, 7),
        rs1: number(word, 15),
        rs2: number(word, 20),
        constant: constant.unwrap_or(0),
    })
}

/// The number of a register in the five bits of `word` from `low`.
fn number(word: u32, low: u32) -> u8 {
    (word >> low & 0x1f) as u8
}

/// The constant of an instruction with 12 bits of it at the top.
fn immediate(word: u32) -> i64 {
    i64::from(word as i32 >> 20)
}

/// The offset of a store.
fn store_offset(word: u32) -> i64 {
    i64::from((word as i32 >> 25) << 5 | (word >> 7 & 0x1f) as i32)
}

/// The value that the upper 20 bits of `word` stand for, with their sign.
fn upper(word: u32) -> i64 {
    i64::from((word & 0xffff_f000) as i32)
}

/// How far a shift by a constant moves its register.
fn amount(word: u32) -> u8 {
    (word >> 20 & 0x3f) as u8
}

/// How far a conditional branch goes.
fn branch_distance(word: u32) -> i64 {
    let top = (word as i32 >> 31) << 12;
    let low = (word >> 7 & 1) << 11 | (word >> 25 & 0x3f) << 5 | (word >> 8 & 0xf) << 1;
    i64::from(top | low as i32)
}

/// How far `jal` goes.
fn jump_distance(word: u32) -> i64 {
    let top = (word as i32 >> 31) << 20;
    let low = word & 0x000f_f000 | (word >> 20 & 1) << 11 | (word >> 21 & 0x3ff) << 1;
    i64::from(top | low as i32)
}

/// Whether register `number` is one that a call leaves its return address
/// in: `ra`, or `t0` for the routines that save registers.
fn is_link(number: u8) -> bool {
    matches!(number, RA | T0)
}

/// How `op`, of `word` at `address`, moves control.
fn classify(op: Op, word: u32, address: u64, mode: Mode) -> InsnKind {
    let in_mode = |target: u64| match mode {
        Mode::Bits32 => target & 0xffff_ffff,
        Mode::Bits64 => target,
    };
    let target = |distance| Some(in_mode(address.wrapping_add_signed(distance)));
    match op {
        Op::Jal if number(word, 7) == 0 => InsnKind::Jump { target: target(jump_distance(word)) },
        Op::Jal => InsnKind::Call { target: target(jump_distance(word)) },
        Op::Jalr => match (number(word, 7), number(word, 15)) {
            (0, base) if is_link(base) && immediate(word) == 0 => InsnKind::Return,
            (link, _) if is_link(link) => InsnKind::Call { target: None },
            // A stub of the PLT leaves its own address in `t1` for the lazy
            // resolver, and its callee returns to the caller of the stub.
            _ => InsnKind::Jump { target: None },
        },
        Op::Beq | Op::Bne | Op::Blt | Op::Bge | Op::Bltu | Op::Bgeu => {
            InsnKind::Branch { target: target(branch_distance(word)) }
        }
        Op::Mret | Op::Sret => InsnKind::Return,
        _ => InsnKind::Normal,
    }
}

/// How an instruction of `word` reads: the alias that the assembler prints where
/// one names it, as `li a0, 1` for `addi a0, zero, 1`.
fn spelling(Decoded { op, form }: Decoded, word: u32) -> Spelling {
    use Field::*;
    let plain = || Spelling { name: op.name(), fields: SmallVec::from_slice(op.fields()) };
    if form == Form::Plain {
        return plain();
    }
    let (rd, rs1, rs2) = (number(word, 7), number(word, 15), number(word, 20));
    let constant = immediate(word);
    let alias: Option<(&'static str, &[Field])> = match (op, rd, rs1, rs2) {
        (Op::Addi, 0, 0, _) if constant == 0 => Some(("nop", &[])),
        (Op::Addi, _, 0, _) => Some(("li", &[Rd, Immediate])),
        (Op::Addi, ..) if constant == 0 => Some(("mv", &[Rd, Rs1])),
        (Op::Addiw, ..) if constant == 0 => Some(("sext.w", &[Rd, Rs1])),
        (Op::Xori, ..) if constant == -1 => Some(("not", &[Rd, Rs1])),
        (Op::Andi, ..) if constant == 0xff => Some(("zext.b", &[Rd, Rs1])),
        (Op::Sub, _, 0, _) => Some(("neg", &[Rd, Rs2])),
        (Op::Subw, _, 0, _) => Some(("negw", &[Rd, Rs2])),
        (Op::AddUw, _, _, 0) => Some(("zext.w", &[Rd, Rs1])),
        (Op::Sltiu, ..) if constant == 1 => Some(("seqz", &[Rd, Rs1, ImpliedZero])),
        (Op::Sltu, _, 0, _) => Some(("snez", &[Rd, Rs2, ImpliedZero])),
        (Op::Slt, _, _, 0) => Some(("sltz", &[Rd, Rs1, ImpliedZero])),
        (Op::Slt, _, 0, _) => Some(("sgtz", &[Rd, Rs2, ImpliedZero])),
        (Op::Beq, _, _, 0) => Some(("beqz", &[Rs1, BranchTarget])),
        (Op::Bne, _, _, 0) => Some(("bnez", &[Rs1, BranchTarget])),
        (Op::Bge, _, 0, _) => Some(("blez", &[Rs2, BranchTarget])),
        (Op::Bge, _, _, 0) => Some(("bgez", &[Rs1, BranchTarget])),
        (Op::Blt, _, _, 0) => Some(("bltz", &[Rs1, BranchTarget])),
        (Op::Blt, _, 0, _) => Some(("bgtz", &[Rs2, BranchTarget])),
        (Op::Jal, 0, ..) => Some(("j", &[JumpTarget])),
        (Op::Jal, RA, ..) => Some(("jal", &[JumpTarget])),
        (Op::Jalr, 0, RA, _) if constant == 0 => Some(("ret", &[])),
        (Op::Jalr, 0, ..) => Some(("jr", &[Callee])),
        (Op::Jalr, RA, ..) => Some(("jalr", &[Callee])),
        (Op::FsgnjS, ..) if rs1 == rs2 => Some(("fmv.s", &[Fd, Fs1])),
        (Op::FsgnjnS, ..) if rs1 == rs2 => Some(("fneg.s", &[Fd, Fs1])),
        (Op::FsgnjxS, ..) if rs1 == rs2 => Some(("fabs.s", &[Fd, Fs1])),
        (Op::FsgnjD, ..) if rs1 == rs2 => Some(("fmv.d", &[Fd, Fs1])),
        (Op::FsgnjnD, ..) if rs1 == rs2 => Some(("fneg.d", &[Fd, Fs1])),
        (Op::FsgnjxD, ..) if rs1 == rs2 => Some(("fabs.d", &[Fd, Fs1])),
        (Op::Fence, ..) => fence_alias(word),
        (Op::SfenceVma, _, 0, 0) => Some(("sfence.vma", &[])),
        (Op::SfenceVma, _, _, 0) => Some(("sfence.vma", &[Rs1])),
        (Op::Csrrw | Op::Csrrs | Op::Csrrc | Op::Csrrwi | Op::Csrrsi | Op::Csrrci, ..) => {
            csr_alias(op, word)
        }
        _ => None,
    };
    match alias {
        Some((name, fields)) => Spelling { name, fields: SmallVec::from_slice(fields) },
        None => plain(),
    }
}

/// The aliases of `fence`: one that orders everything, and `pause`, which
/// waits in a loop on a lock.
fn fence_alias(word: u32) -> Option<(&'static str, &'static [Field])> {
    const EVERYTHING: u32 = 0x0ff0_000f;
    const PAUSE: u32 = 0x0100_000f;
    match word {
        EVERYTHING => Some(("fence", &[])),
        PAUSE => Some(("pause", &[])),
        _ => None,
    }
}

/// The aliases of an access to a control and status register: one that
/// only reads it, one that only writes it, and the counters and the floating
/// point status by their own names.
fn csr_alias(op: Op, word: u32) -> Option<(&'static str, &'static [Field])> {
    use Field::*;
    const FFLAGS: u32 = 1;
    const FRM: u32 = 2;
    const FCSR: u32 = 3;
    const CYCLE: u32 = 0xc00;
    const TIME: u32 = 0xc01;
    const INSTRET: u32 = 0xc02;
    if word == compressed::UNIMP {
        return Some(("unimp", &[]));
    }
    let (rd, source, csr) = (number(word, 7), number(word, 15), word >> 20);
    Some(match (op, rd, source) {
        (Op::Csrrs, _, 0) => match csr {
            FFLAGS => ("frflags", &[Rd]),
            FRM => ("frrm", &[Rd]),
            FCSR => ("frcsr", &[Rd]),
            CYCLE => ("rdcycle", &[Rd]),
            TIME => ("rdtime", &[Rd]),
            INSTRET => ("rdinstret", &[Rd]),
            _ => ("csrr", &[Rd, Csr]),
        },
        (Op::Csrrw, 0, _) => match csr {
            FFLAGS => ("fsflags", &[Rs1]),
            FRM => ("fsrm", &[Rs1]),
            FCSR => ("fscsr", &[Rs1]),
            _ => ("csrw", &[Csr, Rs1]),
        },
        (Op::Csrrw, ..) => match csr {
            FFLAGS => ("fsflags", &[Rd, Rs1]),
            FRM => ("fsrm", &[Rd, Rs1]),
            FCSR => ("fscsr", &[Rd, Rs1]),
            _ => return None,
        },
        (Op::Csrrwi, 0, _) => match csr {
            FFLAGS => ("fsflagsi", &[SmallConstant]),
            FRM => ("fsrmi", &[SmallConstant]),
            _ => ("csrwi", &[Csr, SmallConstant]),
        },
        (Op::Csrrwi, ..) => match csr {
            FFLAGS => ("fsflagsi", &[Rd, SmallConstant]),
            FRM => ("fsrmi", &[Rd, SmallConstant]),
            _ => return None,
        },
        (Op::Csrrs, 0, _) => ("csrs", &[Csr, Rs1]),
        (Op::Csrrc, 0, _) => ("csrc", &[Csr, Rs1]),
        (Op::Csrrsi, 0, _) => ("csrsi", &[Csr, SmallConstant]),
        (Op::Csrrci, 0, _) => ("csrci", &[Csr, SmallConstant]),
        _ => return None,
    })
}

/// The control and status registers that Linux and its libraries name, by
/// number.
const CSRS: &[(u32, &str)] = &[
    (0x001, "fflags"),
    (0x002, "frm"),
    (0x003, "fcsr"),
    (0x008, "vstart"),
    (0x009, "vxsat"),
    (0x00a, "vxrm"),
    (0x00f, "vcsr"),
    (0x015, "seed"),
    (0x100, "sstatus"),
    (0x104, "sie"),
    (0x105, "stvec"),
    (0x106, "scounteren"),
    (0x10a, "senvcfg"),
    (0x140, "sscratch"),
    (0x141, "sepc"),
    (0x142, "scause"),
    (0x143, "stval"),
    (0x144, "sip"),
    (0x14d, "stimecmp"),
    (0x180, "satp"),
    (0x300, "mstatus"),
    (0x301, "misa"),
    (0x302, "medeleg"),
    (0x303, "mideleg"),
    (0x304, "mie"),
    (0x305, "mtvec"),
    (0x306, "mcounteren"),
    (0x30a, "menvcfg"),
    (0x320, "mcountinhibit"),
    (0x340, "mscratch"),
    (0x341, "mepc"),
    (0x342, "mcause"),
    (0x343, "mtval"),
    (0x344, "mip"),
    (0x3a0, "pmpcfg0"),
    (0x3a1, "pmpcfg1"),
    (0x3a2, "pmpcfg2"),
    (0x3a3, "pmpcfg3"),
    (0x3b0, "pmpaddr0"),
    (0x3b1, "pmpaddr1"),
    (0x3b2, "pmpaddr2"),
    (0x3b3, "pmpaddr3"),
    (0x7a0, "tselect"),
    (0x7a1, "tdata1"),
    (0x7a2, "tdata2"),
    (0x7a3, "tdata3"),
    (0x7b0, "dcsr"),
    (0x7b1, "dpc"),
    (0xb00, "mcycle"),
    (0xb02, "minstret"),
    (0xc00, "cycle"),
    (0xc01, "time"),
    (0xc02, "instret"),
    (0xc20, "vl"),
    (0xc21, "vtype"),
    (0xc22, "vlenb"),
    (0xc80, "cycleh"),
    (0xc81, "timeh"),
    (0xc82, "instreth"),
    (0xf11, "mvendorid"),
    (0xf12, "marchid"),
    (0xf13, "mimpid"),
    (0xf14, "mhartid"),
];

/// The tree of the control and status register that `word` names: its name,
/// or its number.
fn csr_tree(word: u32) -> Expr {
    let csr = word >> 20;
    match CSRS.iter().find(|(number, _)| *number == csr) {
        Some((_, name)) => Expr::Name((*name).to_string()),
        None => Expr::Const(Constant::hex(csr.into())),
    }
}

/// The rounding mode that `word` names, where a reader needs it: not where
/// the status register gives it.
fn rounding(word: u32) -> &'static str {
    ["rne", "rtz", "rdn", "rup", "rmm", "", "", ""][(word >> 12 & 7) as usize]
}

/// The accesses that four bits of a fence name, as `rw`.
fn ordered(bits: u32) -> String {
    let named = [(8, 'i'), (4, 'o'), (2, 'r'), (1, 'w')];
    let text: String =
        named.iter().filter(|(bit, _)| bits & bit != 0).map(|(_, name)| name).collect();
    if text.is_empty() { "0".to_string() } else { text }
}

/// The order that an atomic access keeps, as `.aq`, from its two bits.
fn order_suffix(word: u32) -> &'static str {
    ["", ".rl", ".aq", ".aqrl"][(word >> 25 & 3) as usize]
}

/// Whether `op` is an atomic access, which holds the bits of
/// [`order_suffix`].
fn is_atomic(op: Op) -> bool {
    op.computes() == il::Op::Atomic
}

impl Field {
    /// What this operand of `word` is to the IL.
    fn operand(self, word: u32) -> il::Operand {
        use il::Operand;
        let general = |low| general_operand(number(word, low));
        let float = |low| Operand::Reg(il::Reg::Vector(number(word, low)));
        let place = |offset| Operand::memory(general_register(number(word, 15)), Some(offset));
        match self {
            Self::Rd => general(7),
            Self::Rs1 => general(15),
            Self::Rs2 => general(20),
            Self::Fd => float(7),
            Self::Fs1 => float(15),
            Self::Fs2 => float(20),
            Self::Fs3 => float(27),
            Self::Immediate => Operand::Const(immediate(word) as u64),
            Self::Upper => Operand::Const(upper(word) as u64),
            Self::PcUpper => Operand::Target(Some(upper(word))),
            Self::Amount | Self::WordAmount => Operand::Const(amount(word).into()),
            Self::BranchTarget => Operand::Target(Some(branch_distance(word))),
            Self::JumpTarget => Operand::Target(Some(jump_distance(word))),
            Self::Callee if immediate(word) == 0 => general(15),
            Self::LoadMemory => place(immediate(word)),
            Self::StoreMemory => place(store_offset(word)),
            Self::Address => place(0),
            Self::SmallConstant => Operand::Const(number(word, 15).into()),
            Self::ImpliedZero => Operand::Const(0),
            Self::Callee
            | Self::Csr
            | Self::Rounding
            | Self::ExactRounding
            | Self::Predecessor
            | Self::Successor => Operand::Other,
        }
    }

    /// The tree of this operand of `word`, for the IL view.
    fn tree(self, word: u32) -> Expr {
        let general = |low| Expr::Name(REGISTERS[usize::from(number(word, low))].to_string());
        let float = |low| Expr::Name(FLOAT_REGISTERS[usize::from(number(word, low))].to_string());
        let place = |offset| il::memory_tree(general(15), None, Some(offset));
        let small = |value: u8| Expr::Const(Constant::hex(value.into()));
        match self {
            Self::Rd => general(7),
            Self::Rs1 => general(15),
            Self::Rs2 => general(20),
            Self::Fd => float(7),
            Self::Fs1 => float(15),
            Self::Fs2 => float(20),
            Self::Fs3 => float(27),
            Self::Rounding | Self::ExactRounding => match self.is_shown(word) {
                true => Expr::Name(rounding(word).to_string()),
                false => Expr::Raw(String::new()),
            },
            Self::Immediate => il::signed_hex(immediate(word)),
            Self::Upper => il::signed_hex(upper(word)),
            Self::PcUpper => Expr::Relative(upper(word)),
            Self::Amount | Self::WordAmount => small(amount(word)),
            Self::BranchTarget => Expr::Relative(branch_distance(word)),
            Self::JumpTarget => Expr::Relative(jump_distance(word)),
            Self::Callee => match immediate(word) {
                0 => general(15),
                distance => {
                    let distance = Box::new(il::signed_hex(distance));
                    Expr::Binary(BinaryOp::Add, Box::new(general(15)), distance)
                }
            },
            Self::LoadMemory => place(immediate(word)),
            Self::StoreMemory => place(store_offset(word)),
            Self::Address => place(0),
            Self::Csr => csr_tree(word),
            Self::SmallConstant => small(number(word, 15)),
            Self::Predecessor => Expr::Name(ordered(word >> 24 & 0xf)),
            Self::Successor => Expr::Name(ordered(word >> 20 & 0xf)),
            Self::ImpliedZero => small(0),
        }
    }

    /// Whether this operand of `word` prints: a rounding mode does where
    /// it is not the usual one, and an implied zero never does.
    fn is_shown(self, word: u32) -> bool {
        match self {
            Self::Rounding => !rounding(word).is_empty(),
            Self::ExactRounding => word >> 12 & 7 != 0,
            Self::ImpliedZero => false,
            Self::Rd
            | Self::Rs1
            | Self::Rs2
            | Self::Fd
            | Self::Fs1
            | Self::Fs2
            | Self::Fs3
            | Self::Immediate
            | Self::Upper
            | Self::PcUpper
            | Self::Amount
            | Self::WordAmount
            | Self::BranchTarget
            | Self::JumpTarget
            | Self::Callee
            | Self::LoadMemory
            | Self::StoreMemory
            | Self::Address
            | Self::Csr
            | Self::SmallConstant
            | Self::Predecessor
            | Self::Successor => true,
        }
    }

    /// This operand of `word` as the assembler writes it.
    fn text(self, word: u32) -> CompactString {
        let based = |offset: i64| {
            let base = REGISTERS[usize::from(number(word, 15))];
            compact_str::format_compact!("{}({base})", il::signed_hex(offset))
        };
        match self {
            Self::LoadMemory => based(immediate(word)),
            Self::StoreMemory => based(store_offset(word)),
            Self::Callee if immediate(word) != 0 => based(immediate(word)),
            Self::Address => {
                compact_str::format_compact!("({})", REGISTERS[usize::from(number(word, 15))])
            }
            Self::Upper | Self::PcUpper => compact_str::format_compact!("{:#x}", word >> 12),
            // The mode that the status register gives prints by its name
            // where an instruction that never rounds holds it.
            Self::ExactRounding if rounding(word).is_empty() => "dyn".into(),
            Self::Rd
            | Self::Rs1
            | Self::Rs2
            | Self::Fd
            | Self::Fs1
            | Self::Fs2
            | Self::Fs3
            | Self::Rounding
            | Self::ExactRounding
            | Self::Immediate
            | Self::Amount
            | Self::WordAmount
            | Self::BranchTarget
            | Self::JumpTarget
            | Self::Callee
            | Self::Csr
            | Self::SmallConstant
            | Self::Predecessor
            | Self::Successor
            | Self::ImpliedZero => self.tree(word).to_compact_string(),
        }
    }
}

/// The register `number`, where it is not the one that always reads as zero.
fn general_register(number: u8) -> Option<il::Reg> {
    match number {
        0 => None,
        SP => Some(il::Reg::Stack),
        number => Some(il::Reg::General(number)),
    }
}

/// The operand that names general register `number`.
fn general_operand(number: u8) -> il::Operand {
    general_register(number).map_or(il::Operand::Zero, il::Operand::Reg)
}

/// The value that general register `number` gives a test.
fn general_value(number: u8) -> il::Value {
    general_register(number).map_or(il::Value::Const(0), il::Value::Reg)
}

/// The text of an instruction that was read from `word`.
fn print(decoded: Decoded, word: u32) -> String {
    let Spelling { name, fields } = spelling(decoded, word);
    let suffix = if is_atomic(decoded.op) { order_suffix(word) } else { "" };
    let shown: Vec<CompactString> =
        fields.iter().filter(|field| field.is_shown(word)).map(|field| field.text(word)).collect();
    format!("{name}{suffix} {}", shown.join(", ")).trim_end().to_string()
}

/// What `op`, spelled as `name`, computes.
fn computes(op: Op, name: &str) -> il::Op {
    use il::Op as Il;
    match name {
        "nop" => Il::System,
        "li" | "mv" | "fmv.s" | "fmv.d" => Il::Move,
        "sext.w" | "zext.b" | "zext.w" => Il::Extend,
        "not" => Il::Not,
        "neg" | "negw" => Il::Negate,
        "fneg.s" | "fneg.d" | "fabs.s" | "fabs.d" => Il::FloatSign,
        "j" | "jr" => Il::Jump,
        "ret" => Il::Return,
        _ => op.computes(),
    }
}

/// The access to memory that `op` makes.
fn access_of(op: Op) -> Option<il::MemoryAccess> {
    use il::AccessKind::{Load, LoadStore, Store};
    use il::Extension::{Sign, Zero};
    use il::Width::{Bits8, Bits16, Bits32, Bits64};
    let (kind, width, extension) = match op {
        Op::Lb => (Load, Bits8, Sign),
        Op::Lh => (Load, Bits16, Sign),
        Op::Lw => (Load, Bits32, Sign),
        Op::Lbu => (Load, Bits8, Zero),
        Op::Lhu => (Load, Bits16, Zero),
        Op::Lwu | Op::Flw => (Load, Bits32, Zero),
        Op::Ld | Op::Fld => (Load, Bits64, Zero),
        Op::Sb => (Store, Bits8, Zero),
        Op::Sh => (Store, Bits16, Zero),
        Op::Sw | Op::Fsw => (Store, Bits32, Zero),
        Op::Sd | Op::Fsd => (Store, Bits64, Zero),
        op if is_atomic(op) => match op.name().ends_with(".d") {
            true => (LoadStore, Bits64, Zero),
            false => (LoadStore, Bits32, Sign),
        },
        _ => return None,
    };
    Some(il::MemoryAccess { kind, width: Some(width), extension })
}

/// What `op`, of `word`, tests.
fn test_of(op: Op, word: u32, width: il::Width) -> Option<il::Test> {
    use il::{Cond, Guard, Test, Value};
    let (rs1, rs2) = (number(word, 15), number(word, 20));
    let (left, right) = (general_value(rs1), general_value(rs2));
    let zero = Value::Const(0);
    // A test of zero against a register reads as one of the register
    // against zero.
    let turned = |cond| match (rs1, cond) {
        (0, Cond::SignedLess) => (Cond::SignedGreater, right, zero),
        (0, Cond::SignedGreaterOrEqual) => (Cond::SignedLessOrEqual, right, zero),
        (0, Cond::UnsignedLess) => (Cond::NotEqual, right, zero),
        (0, Cond::UnsignedGreaterOrEqual) => (Cond::Equal, right, zero),
        _ => (cond, left, right),
    };
    let guard = |cond| {
        let (cond, left, right) = turned(cond);
        Some(Test::Guard(Guard { cond, left, right, width }))
    };
    let set = |(cond, left, right)| {
        let dest = general_register(number(word, 7))?;
        Some(Test::SetOnCompare { dest, cond, left, right, width })
    };
    let constant = Value::Const(immediate(word) as u64 & width.mask());
    match op {
        Op::Beq => guard(Cond::Equal),
        Op::Bne => guard(Cond::NotEqual),
        Op::Blt => guard(Cond::SignedLess),
        Op::Bge => guard(Cond::SignedGreaterOrEqual),
        Op::Bltu => guard(Cond::UnsignedLess),
        Op::Bgeu => guard(Cond::UnsignedGreaterOrEqual),
        Op::Slt => set(turned(Cond::SignedLess)),
        Op::Sltu => set(turned(Cond::UnsignedLess)),
        Op::Slti => set((Cond::SignedLess, left, constant)),
        // No value but zero is less than 1.
        Op::Sltiu if immediate(word) == 1 => set((Cond::Equal, left, zero)),
        Op::Sltiu => set((Cond::UnsignedLess, left, constant)),
        _ => None,
    }
}

/// `op`, of `word`, lifted for registers of `width`.
fn lift(decoded: Decoded, word: u32, width: il::Width) -> il::Lifted {
    let op = decoded.op;
    let Spelling { name, fields } = spelling(decoded, word);
    let mut reads = il::RegSet::EMPTY;
    let mut writes = il::RegSet::EMPTY;
    for field in &fields {
        let written = match field {
            Field::Rd | Field::Fd => true,
            Field::Rs1
            | Field::Rs2
            | Field::Fs1
            | Field::Fs2
            | Field::Fs3
            | Field::Rounding
            | Field::ExactRounding
            | Field::Immediate
            | Field::Upper
            | Field::PcUpper
            | Field::Amount
            | Field::WordAmount
            | Field::BranchTarget
            | Field::JumpTarget
            | Field::Callee
            | Field::LoadMemory
            | Field::StoreMemory
            | Field::Address
            | Field::Csr
            | Field::SmallConstant
            | Field::Predecessor
            | Field::Successor
            | Field::ImpliedZero => false,
        };
        match (field, field.operand(word)) {
            (Field::Callee, _) => {
                if let Some(reg) = general_register(number(word, 15)) {
                    reads.insert(reg);
                }
            }
            (_, il::Operand::Reg(reg)) if written => writes.insert(reg),
            (_, il::Operand::Reg(reg) | il::Operand::Memory { base: Some(reg), .. }) => {
                reads.insert(reg);
            }
            _ => {}
        }
    }
    match name {
        // `jal` and `jalr` with one operand write `ra`.
        "jal" | "jalr" if number(word, 7) == RA => writes.insert(il::Reg::General(RA)),
        "ret" => reads.insert(il::Reg::General(RA)),
        _ => {}
    }
    // A jump that leaves its address in another register is one of a stub.
    let op_of_link = match op {
        Op::Jalr if number(word, 7) != 0 && !is_link(number(word, 7)) => Some(il::Op::Jump),
        Op::Jalr if number(word, 7) == 0 && is_link(number(word, 15)) && immediate(word) == 0 => {
            Some(il::Op::Return)
        }
        _ => None,
    };
    il::Lifted {
        op: op_of_link.unwrap_or_else(|| computes(op, name)),
        reads,
        writes,
        memory: access_of(op).map(|access| match access.width == Some(width) {
            // A value as wide as the register has no bits above to fill.
            true => il::MemoryAccess { extension: il::Extension::Zero, ..access },
            false => access,
        }),
        test: test_of(op, word, width),
        operands: fields
            .iter()
            .map(|field| match (field, field.operand(word)) {
                // The constant of `lui` is a pattern of bits, as
                // `0x80000000`, which a register of 32 bits holds whole.
                (Field::Upper, il::Operand::Const(value)) => {
                    il::Operand::Const(value & width.mask())
                }
                (_, operand) => operand,
            })
            .collect(),
    }
}

/// Whether `insn` is one that a trap ends the code with: `ebreak`, or
/// `unimp`, which writes a register that no code can write.
pub fn is_trap(insn: &Insn) -> bool {
    match op_of(insn) {
        Some(Op::Ebreak) => true,
        Some(Op::Csrrw) => word_of(insn) == Some(compressed::UNIMP),
        _ => false,
    }
}

impl Decoder for RiscV {
    /// The name that the assembler prints: an alias names the plain
    /// operation it stands for, and a compressed instruction takes the name
    /// of its long form.
    fn operation_name(&self, insn: &Insn) -> CompactString {
        let (Some(decoded), Some(word)) = (decoded(insn), word_of(insn)) else {
            return UNKNOWN_TEXT.into();
        };
        let name = CompactString::const_new(spelling(decoded, word).name);
        match is_atomic(decoded.op) {
            true => name + order_suffix(word),
            false => name,
        }
    }

    fn decode(&self, code: &[u8], offset: usize, address: u64) -> Result<Insn, DecodeError> {
        self.read(code, offset, address, Printing::Skip).map(|(insn, _)| insn)
    }

    fn triple(&self) -> &'static str {
        match self.mode {
            Mode::Bits32 => "riscv32",
            Mode::Bits64 => "riscv64",
        }
    }

    fn instruction_width(&self) -> usize {
        SHORTEST
    }

    fn pointer_width(&self) -> usize {
        match self.mode {
            Mode::Bits32 => 4,
            Mode::Bits64 => 8,
        }
    }

    fn read_pointer(&self, bytes: &[u8]) -> u64 {
        bytes[..self.pointer_width()]
            .iter()
            .rev()
            .fold(0, |value, &byte| value << 8 | u64::from(byte))
    }

    /// `auipc` forms the upper part of an address, and the `jalr` right
    /// after it adds the rest and goes there. The assembler writes the two
    /// for one call, and the linker keeps both where `jal` does not reach.
    ///
    /// Both hold zero in an unlinked object, where a relocation names the
    /// callee, so such a pair gives no target.
    ///
    /// An `addi` that adds a lower part of 0 to an address stays one: see
    /// [`Form::Plain`].
    fn after_decoding(&self, insns: &mut [Insn]) {
        for index in 1..insns.len() {
            if completes_with_zero(insns, index)
                && let crate::arch::Opcode::RiscV(decoded, _) = &mut insns[index].opcode
            {
                decoded.form = Form::Plain;
                continue;
            }
            let [high, jump] = [&insns[index - 1], &insns[index]];
            let target = match jump.kind {
                InsnKind::Call { target: None } | InsnKind::Jump { target: None } => {
                    far_target(high, jump, self.mode)
                }
                InsnKind::Normal
                | InsnKind::Unknown
                | InsnKind::Jump { .. }
                | InsnKind::Branch { .. }
                | InsnKind::Call { .. }
                | InsnKind::Return => None,
            };
            if target.is_some() {
                insns[index].kind = match insns[index].kind {
                    InsnKind::Call { .. } => InsnKind::Call { target },
                    InsnKind::Normal
                    | InsnKind::Unknown
                    | InsnKind::Jump { .. }
                    | InsnKind::Branch { .. }
                    | InsnKind::Return => InsnKind::Jump { target },
                };
            }
        }
    }

    fn lift(&self, insn: &Insn) -> Option<il::Lifted> {
        Some(lift(decoded(insn)?, word_of(insn)?, self.width()))
    }

    fn lift_named(&self, insn: &Insn) -> Option<il::Named> {
        let (decoded, word) = (decoded(insn)?, word_of(insn)?);
        let trees = spelling(decoded, word).fields.iter().map(|field| field.tree(word)).collect();
        Some(il::Named::of_trees(lift(decoded, word, self.width()), trees, None))
    }
}

/// Whether the instruction at `index` is `addi rd, rs, 0` in 4 bytes, and
/// `rs` holds the upper part of an address. The assembler writes a copy as
/// the 2 bytes of `c.mv`, or as this form where it writes no compressed code.
fn completes_with_zero(insns: &[Insn], index: usize) -> bool {
    /// How far back the `auipc` or `lui` can be.
    const LOOK_BACK: usize = 64;
    let insn = &insns[index];
    if op_of(insn) != Some(Op::Addi) || insn.bytes().len() != LONGEST {
        return false;
    }
    let Some(Parts { rd, rs1, constant: 0, .. }) = parts(insn) else { return false };
    if rs1 == 0 || rd == 0 {
        return false;
    }
    let writes_source = |insn: &&Insn| {
        let writes = |op: Op| op.fields().first() == Some(&Field::Rd);
        parts(insn).is_some_and(|parts| writes(parts.op) && parts.rd == rs1)
    };
    let source = insns[index.saturating_sub(LOOK_BACK)..index].iter().rev().find(writes_source);
    // A copy of a register to itself has no other use.
    rd == rs1 || source.is_some_and(|insn| matches!(op_of(insn), Some(Op::Auipc | Op::Lui)))
}

/// The text of `insn`, or `None` where no RISC-V decoder read it.
pub(super) fn text(insn: &Insn) -> Option<String> {
    Some(print(decoded(insn)?, word_of(insn)?))
}

/// Where the `jalr` of `jump` goes, where `high` is the `auipc` that forms
/// the upper part of its target.
fn far_target(high: &Insn, jump: &Insn, mode: Mode) -> Option<u64> {
    if op_of(high) != Some(Op::Auipc) || op_of(jump) != Some(Op::Jalr) {
        return None;
    }
    let (high_parts, jump_parts) = (parts(high)?, parts(jump)?);
    if high_parts.rd != jump_parts.rs1 {
        return None;
    }
    let distance = high_parts.constant + jump_parts.constant;
    let target = high.address.wrapping_add_signed(distance);
    (distance != 0).then_some(match mode {
        Mode::Bits32 => target & 0xffff_ffff,
        Mode::Bits64 => target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The instruction of `bytes` at 0x1000 and its text, in 64-bit code.
    fn read_one(bytes: &[u8]) -> (Insn, String) {
        RiscV::BITS64.read(bytes, 0, 0x1000, Printing::Text).expect("the bytes must decode")
    }

    fn word(word: u32) -> Insn {
        read_one(&word.to_le_bytes()).0
    }

    fn lift_one(value: u32) -> il::Lifted {
        RiscV::BITS64.lift(&word(value)).expect("the word must lift")
    }

    fn x(number: u8) -> il::Reg {
        il::Reg::General(number)
    }

    /// Encodings and texts from `llvm-mc --triple=riscv64`.
    #[rstest]
    #[case::addi(0x0505_8513, "addi a0, a1, 0x50")]
    #[case::li(0xfff0_0513, "li a0, -0x1")]
    #[case::mv(0x0005_8513, "mv a0, a1")]
    #[case::nop(0x0000_0013, "nop")]
    #[case::ret(0x0000_8067, "ret")]
    #[case::jr(0x0007_8067, "jr a5")]
    #[case::jalr_offset(0x0107_80e7, "jalr 0x10(a5)")]
    #[case::ld(0x0081_3083, "ld ra, 0x8(sp)")]
    #[case::sd(0xfe11_3c23, "sd ra, -0x8(sp)")]
    #[case::lui(0x0001_2537, "lui a0, 0x12")]
    #[case::beqz(0x0005_0463, "beqz a0, $+0x8")]
    #[case::back(0xfe05_1ee3, "bnez a0, $-0x4")]
    #[case::sext(0x0005_051b, "sext.w a0, a0")]
    #[case::amo(0x06b6_252f, "amoadd.w.aqrl a0, a1, (a2)")]
    #[case::fence(0x0230_000f, "fence r, rw")]
    #[case::convert(0xc205_1553, "fcvt.w.d a0, fa0, rtz")]
    #[case::fadd(0x02b5_7553, "fadd.d fa0, fa0, fa1")]
    #[case::csr(0xc010_2573, "rdtime a0")]
    #[case::unimp(0xc000_1073, "unimp")]
    fn a_word_prints_as_the_assembler_writes_it(#[case] value: u32, #[case] text: &str) {
        assert_eq!(read_one(&value.to_le_bytes()).1, text);
    }

    #[rstest]
    #[case::unimp(0x0000, "unimp")]
    #[case::nop(0x0001, "nop")]
    #[case::ret(0x8082, "ret")]
    #[case::push_frame(0x1141, "addi sp, sp, -0x10")]
    #[case::save_ra(0xe406, "sd ra, 0x8(sp)")]
    #[case::load_ra(0x60a2, "ld ra, 0x8(sp)")]
    #[case::mv(0x852e, "mv a0, a1")]
    #[case::trap(0x9002, "ebreak")]
    #[case::reserved(0x8002, "(unknown) 0x8002")]
    fn a_compressed_instruction_reads_as_its_long_form(#[case] half: u16, #[case] text: &str) {
        let (insn, printed) = read_one(&half.to_le_bytes());
        assert_eq!((insn.bytes().len(), printed.as_str()), (SHORTEST, text));
    }

    /// `c.jal` of 32-bit code is `c.addiw` in 64-bit code.
    #[test]
    fn the_mode_decides_what_a_halfword_means() {
        let text = |reader: RiscV| {
            reader.read(&[0x05, 0x25], 0, 0, Printing::Text).expect("the halfword must decode").1
        };
        assert_eq!(text(RiscV::BITS64), "addiw a0, a0, 0x1");
        assert_eq!(text(RiscV::BITS32), "jal $+0x620");
    }

    #[rstest]
    #[case::call(0x0100_00ef, InsnKind::Call { target: Some(0x1010) })]
    #[case::jump(0x0100_006f, InsnKind::Jump { target: Some(0x1010) })]
    #[case::branch(0x0005_0463, InsnKind::Branch { target: Some(0x1008) })]
    #[case::ret(0x0000_8067, InsnKind::Return)]
    #[case::return_of_a_save_routine(0x0002_8067, InsnKind::Return)]
    #[case::through_a_register(0x0007_80e7, InsnKind::Call { target: None })]
    #[case::tail(0x0003_0067, InsnKind::Jump { target: None })]
    #[case::stub(0x000e_0367, InsnKind::Jump { target: None })]
    #[case::work(0x0505_8513, InsnKind::Normal)]
    #[case::vector(0x0205_7057, InsnKind::Unknown)]
    fn control_goes_where_the_word_says(#[case] value: u32, #[case] kind: InsnKind) {
        assert_eq!(word(value).kind, kind);
    }

    /// `auipc` and `jalr` make one call, and neither goes anywhere while a
    /// relocation has still to fill them.
    #[rstest]
    #[case::linked([0x0000_1097, 0x0100_80e7], Some(0x2010))]
    #[case::another_register([0x0000_1317, 0x0100_80e7], None)]
    #[case::unlinked([0x0000_0097, 0x0000_80e7], None)]
    fn a_far_call_names_its_target(#[case] words: [u32; 2], #[case] target: Option<u64>) {
        let [high, jump] = words;
        let reader = RiscV::BITS64;
        let jump = reader.decode(&jump.to_le_bytes(), 0, 0x1004).expect("jalr decodes");
        let mut insns = [word(high), jump];
        reader.after_decoding(&mut insns);
        assert_eq!(insns[1].kind, InsnKind::Call { target });
    }

    /// `auipc a0` and `addi a0, a0, 0`, which reads alone as `mv a0, a0`.
    #[rstest]
    #[case::completes([0x0000_1517, 0x0005_0513], "addi a0, a0, 0x0", il::Op::Add)]
    #[case::into_another([0x0000_1537, 0x0005_0593], "addi a1, a0, 0x0", il::Op::Add)]
    #[case::copy([0x0010_0513, 0x0005_0593], "mv a1, a0", il::Op::Move)]
    #[case::nop([0x0000_1537, 0x0000_0013], "nop", il::Op::System)]
    fn a_lower_part_of_zero_is_no_copy(
        #[case] words: [u32; 2],
        #[case] text: &str,
        #[case] op: il::Op,
    ) {
        let mut insns = words.map(word);
        RiscV::BITS64.after_decoding(&mut insns);
        assert_eq!(insns[1].to_string(), text);
        assert_eq!(RiscV::BITS64.lift(&insns[1]).map(|lifted| lifted.op), Some(op));
    }

    #[test]
    fn bytes_cut_short_are_truncated() {
        for bytes in [&[][..], &[0x13], &[0x13, 0x05, 0x00]] {
            assert_eq!(RiscV::BITS64.decode(bytes, 0, 0), Err(DecodeError::Truncated));
        }
    }

    #[rstest]
    #[case::li(0x0010_0513, il::Op::Move)]
    #[case::mv(0x0005_8513, il::Op::Move)]
    #[case::addi(0x0505_8513, il::Op::Add)]
    #[case::neg(0x40b0_0533, il::Op::Negate)]
    #[case::not(0xfff5_c513, il::Op::Not)]
    #[case::sext(0x0005_051b, il::Op::Extend)]
    #[case::call(0x0100_00ef, il::Op::Call)]
    #[case::jump(0x0100_006f, il::Op::Jump)]
    #[case::stub(0x000e_0367, il::Op::Jump)]
    #[case::ret(0x0000_8067, il::Op::Return)]
    #[case::fneg(0x22a5_1553, il::Op::FloatSign)]
    #[case::fence(0x0ff0_000f, il::Op::System)]
    fn an_operation_is_named_as_on_every_architecture(#[case] value: u32, #[case] op: il::Op) {
        assert_eq!(lift_one(value).op, op);
    }

    #[test]
    fn a_register_that_reads_as_zero_is_no_register() {
        // snez a0, a1, which is `sltu a0, zero, a1`.
        let lifted = lift_one(0x00b0_3533);
        assert_eq!(lifted.reads.iter().collect::<Vec<_>>(), [x(11)]);
        let set = il::Test::SetOnCompare {
            dest: x(10),
            cond: il::Cond::NotEqual,
            left: il::Value::Reg(x(11)),
            right: il::Value::Const(0),
            width: il::Width::Bits64,
        };
        assert_eq!(lifted.test, Some(set));
    }

    #[test]
    fn a_call_writes_the_return_address_and_a_return_reads_it() {
        assert!(lift_one(0x0100_00ef).writes.contains(x(RA)));
        assert!(lift_one(0x0000_8067).reads.contains(x(RA)));
        assert!(!lift_one(0x0100_006f).writes.contains(x(RA)));
    }

    #[test]
    fn a_store_reads_the_value_and_the_base() {
        // sd ra, -8(sp)
        let lifted = lift_one(0xfe11_3c23);
        assert!(lifted.reads.contains(x(RA)) && lifted.reads.contains(il::Reg::Stack));
        assert!(lifted.writes.is_empty());
        let place = il::Operand::memory(Some(il::Reg::Stack), Some(-8));
        assert_eq!(lifted.operands.last(), Some(&place));
    }

    /// A compressed instruction reads as the word it expands to, in either
    /// mode, but for its length.
    #[test]
    fn every_halfword_reads_as_the_word_it_expands_to() {
        for reader in [RiscV::BITS32, RiscV::BITS64] {
            for half in (0..=u16::MAX).filter(|half| half & 3 != 3) {
                let read = |bytes: &[u8]| {
                    reader.read(bytes, 0, 0x1000, Printing::Text).expect("the bytes must decode")
                };
                let (short, text) = read(&half.to_le_bytes());
                assert_eq!(short.bytes().len(), SHORTEST);
                let Some(word) = compressed::expand(half, reader.mode()) else {
                    assert_eq!(short.kind, InsnKind::Unknown, "{half:#06x}");
                    continue;
                };
                let (long, long_text) = read(&word.to_le_bytes());
                assert_eq!((short.kind, text), (long.kind, long_text), "{half:#06x}");
                assert_ne!(short.kind, InsnKind::Unknown, "{half:#06x} expands to no instruction");
            }
        }
    }

    /// Any bytes read without a panic, stay inside the code, and lift where
    /// they decode.
    #[test]
    fn any_bytes_read_lift_and_print() {
        bolero::check!().with_type::<(bool, [u8; 6])>().for_each(|&(is_wide, bytes)| {
            let reader = if is_wide { RiscV::BITS64 } else { RiscV::BITS32 };
            let Ok((insn, text)) = reader.read(&bytes, 0, 0x1000, Printing::Text) else {
                panic!("six bytes hold an instruction");
            };
            assert_eq!(insn.bytes(), &bytes[..insn.bytes().len()]);
            assert_eq!(insn.to_string(), text);
            let is_known = insn.kind != InsnKind::Unknown;
            assert_eq!(reader.lift(&insn).is_some(), is_known, "{text}");
            assert_eq!(parts(&insn).is_some(), is_known, "{text}");
            let Some(named) = reader.lift_named(&insn) else { return };
            assert_eq!(named.lifted.operands.len(), named.names.len(), "{text}");
            if let Some(il::Test::Guard(_)) = named.lifted.test {
                assert!(insn.kind.is_branch(), "{text}");
            }
        });
    }
}
