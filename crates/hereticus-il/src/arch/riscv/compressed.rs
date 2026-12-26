//! The compressed instructions of RISC-V, the C extension, with the byte
//! and halfword accesses of Zcb.
//!
//! Each compressed instruction does what one 32-bit instruction does, and
//! the assembler picks the short form by the registers and the constant.
//! [`expand`] gives the word of the long form, so everything after it reads
//! both forms alike.

use super::Mode;

/// The major opcodes of the long forms, with the two lowest bits set.
const LOAD: u32 = 0x03;
const LOAD_FP: u32 = 0x07;
const OP_IMM: u32 = 0x13;
const OP_IMM_32: u32 = 0x1b;
const STORE: u32 = 0x23;
const STORE_FP: u32 = 0x27;
const OP: u32 = 0x33;
const LUI: u32 = 0x37;
const OP_32: u32 = 0x3b;
const BRANCH: u32 = 0x63;
const JALR: u32 = 0x67;
const JAL: u32 = 0x6f;

/// The word of `unimp`, which writes the read-only `cycle` counter.
pub(super) const UNIMP: u32 = 0xc000_1073;

/// The word of `ebreak`.
pub(super) const EBREAK: u32 = 0x0010_0073;

const ZERO: u32 = 0;
const RA: u32 = 1;
const SP: u32 = 2;

/// The bits `low..low + count` of `half`.
fn bits(half: u16, low: u32, count: u32) -> u32 {
    (u32::from(half) >> low) & ((1 << count) - 1)
}

/// `value`, whose top bit is bit `sign`, widened with that bit.
fn signed(value: u32, sign: u32) -> u32 {
    let shift = 31 - sign;
    (((value << shift) as i32) >> shift) as u32
}

/// The word of an instruction with a 12-bit constant.
fn i_type(opcode: u32, funct3: u32, rd: u32, rs1: u32, imm: u32) -> u32 {
    (imm & 0xfff) << 20 | rs1 << 15 | funct3 << 12 | rd << 7 | opcode
}

/// The word of an instruction of three registers.
fn r_type(opcode: u32, funct3: u32, funct7: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
    funct7 << 25 | rs2 << 20 | rs1 << 15 | funct3 << 12 | rd << 7 | opcode
}

/// The word of a store.
fn s_type(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: u32) -> u32 {
    (imm >> 5 & 0x7f) << 25 | rs2 << 20 | rs1 << 15 | funct3 << 12 | (imm & 0x1f) << 7 | opcode
}

/// The word of a conditional branch.
fn b_type(funct3: u32, rs1: u32, imm: u32) -> u32 {
    (imm >> 12 & 1) << 31
        | (imm >> 5 & 0x3f) << 25
        | rs1 << 15
        | funct3 << 12
        | (imm >> 1 & 0xf) << 8
        | (imm >> 11 & 1) << 7
        | BRANCH
}

/// The word of `jal`.
fn j_type(rd: u32, imm: u32) -> u32 {
    (imm >> 20 & 1) << 31
        | (imm >> 1 & 0x3ff) << 21
        | (imm >> 11 & 1) << 20
        | (imm >> 12 & 0xff) << 12
        | rd << 7
        | JAL
}

/// How a compressed load or store of the first quadrant scales its offset.
fn word_offset(half: u16) -> u32 {
    bits(half, 10, 3) << 3 | bits(half, 6, 1) << 2 | bits(half, 5, 1) << 6
}

/// The offset of a load or a store of 8 bytes: see [`word_offset`].
fn double_offset(half: u16) -> u32 {
    bits(half, 10, 3) << 3 | bits(half, 5, 2) << 6
}

/// The word of the 32-bit instruction that `half` stands for, in `mode`, or
/// `None` where `half` is reserved or of an extension this does not read.
pub(super) fn expand(half: u16, mode: Mode) -> Option<u32> {
    let funct3 = bits(half, 13, 3);
    match half & 3 {
        0 => quadrant_0(half, funct3, mode),
        1 => quadrant_1(half, funct3, mode),
        2 => quadrant_2(half, funct3, mode),
        _ => None,
    }
}

/// The accesses through one of the registers `x8` to `x15`.
fn quadrant_0(half: u16, funct3: u32, mode: Mode) -> Option<u32> {
    let rd = 8 + bits(half, 2, 3);
    let rs1 = 8 + bits(half, 7, 3);
    let wide = mode == Mode::Bits64;
    Some(match funct3 {
        0 if half == 0 => UNIMP,
        0 => {
            let imm = bits(half, 11, 2) << 4
                | bits(half, 7, 4) << 6
                | bits(half, 6, 1) << 2
                | bits(half, 5, 1) << 3;
            if imm == 0 {
                return None;
            }
            i_type(OP_IMM, 0, rd, SP, imm)
        }
        1 => i_type(LOAD_FP, 3, rd, rs1, double_offset(half)),
        2 => i_type(LOAD, 2, rd, rs1, word_offset(half)),
        3 if wide => i_type(LOAD, 3, rd, rs1, double_offset(half)),
        3 => i_type(LOAD_FP, 2, rd, rs1, word_offset(half)),
        4 => {
            // Zcb: bytes and halfwords.
            let byte = bits(half, 5, 1) << 1 | bits(half, 6, 1);
            let halfword = bits(half, 5, 1) << 1;
            let is_signed = bits(half, 6, 1) == 1;
            match (bits(half, 10, 3), is_signed) {
                (0, _) => i_type(LOAD, 4, rd, rs1, byte),
                (1, false) => i_type(LOAD, 5, rd, rs1, halfword),
                (1, true) => i_type(LOAD, 1, rd, rs1, halfword),
                (2, _) => s_type(STORE, 0, rs1, rd, byte),
                (3, false) => s_type(STORE, 1, rs1, rd, halfword),
                _ => return None,
            }
        }
        5 => s_type(STORE_FP, 3, rs1, rd, double_offset(half)),
        6 => s_type(STORE, 2, rs1, rd, word_offset(half)),
        _ if wide => s_type(STORE, 3, rs1, rd, double_offset(half)),
        _ => s_type(STORE_FP, 2, rs1, rd, word_offset(half)),
    })
}

/// The operations with a constant, the arithmetic and the short jumps.
fn quadrant_1(half: u16, funct3: u32, mode: Mode) -> Option<u32> {
    let rd = bits(half, 7, 5);
    let imm = signed(bits(half, 12, 1) << 5 | bits(half, 2, 5), 5);
    Some(match funct3 {
        0 => i_type(OP_IMM, 0, rd, rd, imm),
        1 if mode == Mode::Bits32 => j_type(RA, jump_offset(half)),
        1 if rd == 0 => return None,
        1 => i_type(OP_IMM_32, 0, rd, rd, imm),
        2 => i_type(OP_IMM, 0, rd, ZERO, imm),
        3 if imm == 0 => return None,
        3 if rd == SP => {
            let imm = bits(half, 12, 1) << 9
                | bits(half, 6, 1) << 4
                | bits(half, 5, 1) << 6
                | bits(half, 3, 2) << 7
                | bits(half, 2, 1) << 5;
            i_type(OP_IMM, 0, SP, SP, signed(imm, 9))
        }
        3 => imm << 12 | rd << 7 | LUI,
        4 => return arithmetic(half, mode),
        5 => j_type(ZERO, jump_offset(half)),
        // `c.beqz` and `c.bnez`.
        _ => {
            let rs1 = 8 + bits(half, 7, 3);
            let imm = bits(half, 12, 1) << 8
                | bits(half, 10, 2) << 3
                | bits(half, 5, 2) << 6
                | bits(half, 3, 2) << 1
                | bits(half, 2, 1) << 5;
            b_type(funct3 - 6, rs1, signed(imm, 8))
        }
    })
}

/// The distance that `c.j` and `c.jal` hold.
fn jump_offset(half: u16) -> u32 {
    let imm = bits(half, 12, 1) << 11
        | bits(half, 11, 1) << 4
        | bits(half, 9, 2) << 8
        | bits(half, 8, 1) << 10
        | bits(half, 7, 1) << 6
        | bits(half, 6, 1) << 7
        | bits(half, 3, 3) << 1
        | bits(half, 2, 1) << 5;
    signed(imm, 11)
}

/// The shifts and the operations on the registers `x8` to `x15`.
fn arithmetic(half: u16, mode: Mode) -> Option<u32> {
    let rd = 8 + bits(half, 7, 3);
    let rs2 = 8 + bits(half, 2, 3);
    let imm = bits(half, 12, 1) << 5 | bits(half, 2, 5);
    let wide = mode == Mode::Bits64;
    let shift =
        |arithmetic: u32| (wide || imm < 32).then(|| i_type(OP_IMM, 5, rd, rd, arithmetic | imm));
    let register = |opcode, funct3, funct7| Some(r_type(opcode, funct3, funct7, rd, rd, rs2));
    match bits(half, 10, 2) {
        0 => shift(0),
        1 => shift(0x400),
        2 => Some(i_type(OP_IMM, 7, rd, rd, signed(imm, 5))),
        _ => match (bits(half, 12, 1), bits(half, 5, 2)) {
            (0, 0) => register(OP, 0, 0x20),
            (0, 1) => register(OP, 4, 0),
            (0, 2) => register(OP, 6, 0),
            (0, _) => register(OP, 7, 0),
            (_, 0) if wide => register(OP_32, 0, 0x20),
            (_, 1) if wide => register(OP_32, 0, 0),
            (_, 2) => register(OP, 0, 1),
            (_, 3) => extension(half, rd, mode),
            _ => None,
        },
    }
}

/// The Zcb operations on one register.
fn extension(half: u16, rd: u32, mode: Mode) -> Option<u32> {
    let wide = mode == Mode::Bits64;
    Some(match bits(half, 2, 3) {
        // `zext.b`, `sext.b`, `zext.h`, `sext.h`, `zext.w` and `not`.
        0 => i_type(OP_IMM, 7, rd, rd, 0xff),
        1 => i_type(OP_IMM, 1, rd, rd, 0x604),
        2 => r_type(if wide { OP_32 } else { OP }, 4, 4, rd, rd, 0),
        3 => i_type(OP_IMM, 1, rd, rd, 0x605),
        4 if wide => r_type(OP_32, 0, 4, rd, rd, 0),
        5 => i_type(OP_IMM, 4, rd, rd, 0xfff),
        _ => return None,
    })
}

/// The accesses through the stack pointer, the moves and the jumps through
/// a register.
fn quadrant_2(half: u16, funct3: u32, mode: Mode) -> Option<u32> {
    let rd = bits(half, 7, 5);
    let rs2 = bits(half, 2, 5);
    let wide = mode == Mode::Bits64;
    let load_word = || bits(half, 12, 1) << 5 | bits(half, 4, 3) << 2 | bits(half, 2, 2) << 6;
    let load_double = || bits(half, 12, 1) << 5 | bits(half, 5, 2) << 3 | bits(half, 2, 3) << 6;
    let store_word = || bits(half, 9, 4) << 2 | bits(half, 7, 2) << 6;
    let store_double = || bits(half, 10, 3) << 3 | bits(half, 7, 3) << 6;
    Some(match funct3 {
        0 => {
            let amount = bits(half, 12, 1) << 5 | rs2;
            if !wide && amount > 31 {
                return None;
            }
            i_type(OP_IMM, 1, rd, rd, amount)
        }
        1 => i_type(LOAD_FP, 3, rd, SP, load_double()),
        2 if rd == 0 => return None,
        2 => i_type(LOAD, 2, rd, SP, load_word()),
        3 if !wide => i_type(LOAD_FP, 2, rd, SP, load_word()),
        3 if rd == 0 => return None,
        3 => i_type(LOAD, 3, rd, SP, load_double()),
        4 => match (bits(half, 12, 1), rd, rs2) {
            (0, 0, 0) => return None,
            (0, _, 0) => i_type(JALR, 0, ZERO, rd, 0),
            // `c.mv` adds zero, which the assembler writes as `mv`.
            (0, ..) => i_type(OP_IMM, 0, rd, rs2, 0),
            (_, 0, 0) => EBREAK,
            (_, _, 0) => i_type(JALR, 0, RA, rd, 0),
            _ => r_type(OP, 0, 0, rd, rd, rs2),
        },
        5 => s_type(STORE_FP, 3, SP, rs2, store_double()),
        6 => s_type(STORE, 2, SP, rs2, store_word()),
        _ if wide => s_type(STORE, 3, SP, rs2, store_double()),
        _ => s_type(STORE_FP, 2, SP, rs2, store_word()),
    })
}
