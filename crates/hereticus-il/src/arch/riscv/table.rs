//! The 32-bit instructions of RISC-V: the bits that name each, the operands
//! it holds and what it computes. A compressed instruction is read as the
//! 32-bit one it stands for: see [`super::compressed`].

use std::sync::LazyLock;

use super::{Field, Mode};
use crate as il;

/// The bits that name an instruction: those of `mask` hold `value`.
#[derive(Clone, Copy)]
struct Pattern {
    mask: u32,
    value: u32,
}

const OPCODE: u32 = 0x7f;
const FUNCT3: u32 = 0x7000;

/// An instruction that its major opcode names alone.
const fn major(opcode: u32) -> Pattern {
    Pattern { mask: OPCODE, value: opcode }
}

/// One that `funct3` names too, as those with a 12-bit constant.
const fn by_funct3(opcode: u32, funct3: u32) -> Pattern {
    Pattern { mask: OPCODE | FUNCT3, value: funct3 << 12 | opcode }
}

/// One that `funct3` and `funct7` name, as those of three registers.
const fn by_funct7(opcode: u32, funct3: u32, funct7: u32) -> Pattern {
    Pattern { mask: 0xfe00_707f, value: funct7 << 25 | funct3 << 12 | opcode }
}

/// A shift by a constant, whose top six bits name it.
const fn shift(opcode: u32, funct3: u32, top: u32) -> Pattern {
    Pattern { mask: 0xfc00_707f, value: top << 26 | funct3 << 12 | opcode }
}

/// One on a single register, whose top twelve bits name it.
const fn unary(opcode: u32, funct3: u32, top: u32) -> Pattern {
    Pattern { mask: 0xfff0_707f, value: top << 20 | funct3 << 12 | opcode }
}

/// One of floating point that holds a rounding mode in `funct3`.
const fn rounded(funct7: u32) -> Pattern {
    Pattern { mask: 0xfe00_007f, value: funct7 << 25 | FLOAT }
}

/// A conversion, which `rs2` names too, with a rounding mode.
const fn converted(funct7: u32, rs2: u32) -> Pattern {
    Pattern { mask: 0xfff0_007f, value: funct7 << 25 | rs2 << 20 | FLOAT }
}

/// A multiply with an add, of the format `format`.
const fn fused(opcode: u32, format: u32) -> Pattern {
    Pattern { mask: 0x0600_007f, value: format << 25 | opcode }
}

/// An atomic access of `funct5`, whatever its order bits hold.
const fn atomic(funct5: u32, funct3: u32) -> Pattern {
    Pattern { mask: 0xf800_707f, value: funct5 << 27 | funct3 << 12 | ATOMIC }
}

/// A load-reserved, which names no second register.
const fn reserved(funct3: u32) -> Pattern {
    Pattern { mask: 0xf9f0_707f, value: 2 << 27 | funct3 << 12 | ATOMIC }
}

/// One fixed word.
const fn word(value: u32) -> Pattern {
    Pattern { mask: u32::MAX, value }
}

/// The major opcodes.
const LOAD: u32 = 0x03;
const LOAD_FP: u32 = 0x07;
const OP_IMM: u32 = 0x13;
const AUIPC: u32 = 0x17;
const OP_IMM_32: u32 = 0x1b;
const STORE: u32 = 0x23;
const STORE_FP: u32 = 0x27;
const ATOMIC: u32 = 0x2f;
const OP: u32 = 0x33;
const LUI: u32 = 0x37;
const OP_32: u32 = 0x3b;
const FMADD: u32 = 0x43;
const FMSUB: u32 = 0x47;
const FNMSUB: u32 = 0x4b;
const FNMADD: u32 = 0x4f;
const FLOAT: u32 = 0x53;
const BRANCH: u32 = 0x63;
const JALR: u32 = 0x67;
const JAL: u32 = 0x6f;
const SYSTEM: u32 = 0x73;

/// In which of the two modes an instruction exists.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Modes {
    Both,
    Only(Mode),
}

const BOTH: Modes = Modes::Both;
const RV32: Modes = Modes::Only(Mode::Bits32);
const RV64: Modes = Modes::Only(Mode::Bits64);

/// What the table says of one instruction.
struct Entry {
    op: Op,
    name: &'static str,
    pattern: Pattern,
    modes: Modes,
    fields: &'static [Field],
    computes: il::Op,
}

macro_rules! instructions {
    ($($op:ident $name:literal $pattern:expr, $modes:expr, [$($field:ident)*] $computes:ident;)*) => {
        /// An instruction, by the name of its 32-bit form.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum Op {
            $(#[doc = concat!("`", $name, "`.")] $op,)*
        }

        /// Every instruction, in the order of [`Op`].
        const TABLE: &[Entry] = &[
            $(Entry {
                op: Op::$op,
                name: $name,
                pattern: $pattern,
                modes: $modes,
                fields: &[$(Field::$field),*],
                computes: il::Op::$computes,
            },)*
        ];
    };
}

instructions! {
    Lui "lui" major(LUI), BOTH, [Rd Upper] Address;
    Auipc "auipc" major(AUIPC), BOTH, [Rd PcUpper] Address;
    Jal "jal" major(JAL), BOTH, [Rd JumpTarget] Call;
    Jalr "jalr" by_funct3(JALR, 0), BOTH, [Rd Callee] Call;

    Beq "beq" by_funct3(BRANCH, 0), BOTH, [Rs1 Rs2 BranchTarget] Branch;
    Bne "bne" by_funct3(BRANCH, 1), BOTH, [Rs1 Rs2 BranchTarget] Branch;
    Blt "blt" by_funct3(BRANCH, 4), BOTH, [Rs1 Rs2 BranchTarget] Branch;
    Bge "bge" by_funct3(BRANCH, 5), BOTH, [Rs1 Rs2 BranchTarget] Branch;
    Bltu "bltu" by_funct3(BRANCH, 6), BOTH, [Rs1 Rs2 BranchTarget] Branch;
    Bgeu "bgeu" by_funct3(BRANCH, 7), BOTH, [Rs1 Rs2 BranchTarget] Branch;

    Lb "lb" by_funct3(LOAD, 0), BOTH, [Rd LoadMemory] Load;
    Lh "lh" by_funct3(LOAD, 1), BOTH, [Rd LoadMemory] Load;
    Lw "lw" by_funct3(LOAD, 2), BOTH, [Rd LoadMemory] Load;
    Ld "ld" by_funct3(LOAD, 3), RV64, [Rd LoadMemory] Load;
    Lbu "lbu" by_funct3(LOAD, 4), BOTH, [Rd LoadMemory] Load;
    Lhu "lhu" by_funct3(LOAD, 5), BOTH, [Rd LoadMemory] Load;
    Lwu "lwu" by_funct3(LOAD, 6), RV64, [Rd LoadMemory] Load;
    Sb "sb" by_funct3(STORE, 0), BOTH, [Rs2 StoreMemory] Store;
    Sh "sh" by_funct3(STORE, 1), BOTH, [Rs2 StoreMemory] Store;
    Sw "sw" by_funct3(STORE, 2), BOTH, [Rs2 StoreMemory] Store;
    Sd "sd" by_funct3(STORE, 3), RV64, [Rs2 StoreMemory] Store;

    Addi "addi" by_funct3(OP_IMM, 0), BOTH, [Rd Rs1 Immediate] Add;
    Slti "slti" by_funct3(OP_IMM, 2), BOTH, [Rd Rs1 Immediate] Compare;
    Sltiu "sltiu" by_funct3(OP_IMM, 3), BOTH, [Rd Rs1 Immediate] Compare;
    Xori "xori" by_funct3(OP_IMM, 4), BOTH, [Rd Rs1 Immediate] Xor;
    Ori "ori" by_funct3(OP_IMM, 6), BOTH, [Rd Rs1 Immediate] Or;
    Andi "andi" by_funct3(OP_IMM, 7), BOTH, [Rd Rs1 Immediate] And;
    Slli "slli" shift(OP_IMM, 1, 0x00), BOTH, [Rd Rs1 Amount] ShiftLeft;
    Srli "srli" shift(OP_IMM, 5, 0x00), BOTH, [Rd Rs1 Amount] ShiftRight;
    Srai "srai" shift(OP_IMM, 5, 0x10), BOTH, [Rd Rs1 Amount] ShiftRightArithmetic;
    Add "add" by_funct7(OP, 0, 0x00), BOTH, [Rd Rs1 Rs2] Add;
    Sub "sub" by_funct7(OP, 0, 0x20), BOTH, [Rd Rs1 Rs2] Subtract;
    Sll "sll" by_funct7(OP, 1, 0x00), BOTH, [Rd Rs1 Rs2] ShiftLeft;
    Slt "slt" by_funct7(OP, 2, 0x00), BOTH, [Rd Rs1 Rs2] Compare;
    Sltu "sltu" by_funct7(OP, 3, 0x00), BOTH, [Rd Rs1 Rs2] Compare;
    Xor "xor" by_funct7(OP, 4, 0x00), BOTH, [Rd Rs1 Rs2] Xor;
    Srl "srl" by_funct7(OP, 5, 0x00), BOTH, [Rd Rs1 Rs2] ShiftRight;
    Sra "sra" by_funct7(OP, 5, 0x20), BOTH, [Rd Rs1 Rs2] ShiftRightArithmetic;
    Or "or" by_funct7(OP, 6, 0x00), BOTH, [Rd Rs1 Rs2] Or;
    And "and" by_funct7(OP, 7, 0x00), BOTH, [Rd Rs1 Rs2] And;

    Addiw "addiw" by_funct3(OP_IMM_32, 0), RV64, [Rd Rs1 Immediate] Add;
    Slliw "slliw" by_funct7(OP_IMM_32, 1, 0x00), RV64, [Rd Rs1 WordAmount] ShiftLeft;
    Srliw "srliw" by_funct7(OP_IMM_32, 5, 0x00), RV64, [Rd Rs1 WordAmount] ShiftRight;
    Sraiw "sraiw" by_funct7(OP_IMM_32, 5, 0x20), RV64, [Rd Rs1 WordAmount] ShiftRightArithmetic;
    Addw "addw" by_funct7(OP_32, 0, 0x00), RV64, [Rd Rs1 Rs2] Add;
    Subw "subw" by_funct7(OP_32, 0, 0x20), RV64, [Rd Rs1 Rs2] Subtract;
    Sllw "sllw" by_funct7(OP_32, 1, 0x00), RV64, [Rd Rs1 Rs2] ShiftLeft;
    Srlw "srlw" by_funct7(OP_32, 5, 0x00), RV64, [Rd Rs1 Rs2] ShiftRight;
    Sraw "sraw" by_funct7(OP_32, 5, 0x20), RV64, [Rd Rs1 Rs2] ShiftRightArithmetic;

    Mul "mul" by_funct7(OP, 0, 0x01), BOTH, [Rd Rs1 Rs2] Multiply;
    Mulh "mulh" by_funct7(OP, 1, 0x01), BOTH, [Rd Rs1 Rs2] MultiplyPart;
    Mulhsu "mulhsu" by_funct7(OP, 2, 0x01), BOTH, [Rd Rs1 Rs2] MultiplyPart;
    Mulhu "mulhu" by_funct7(OP, 3, 0x01), BOTH, [Rd Rs1 Rs2] MultiplyPart;
    Div "div" by_funct7(OP, 4, 0x01), BOTH, [Rd Rs1 Rs2] Divide;
    Divu "divu" by_funct7(OP, 5, 0x01), BOTH, [Rd Rs1 Rs2] Divide;
    Rem "rem" by_funct7(OP, 6, 0x01), BOTH, [Rd Rs1 Rs2] Divide;
    Remu "remu" by_funct7(OP, 7, 0x01), BOTH, [Rd Rs1 Rs2] Divide;
    Mulw "mulw" by_funct7(OP_32, 0, 0x01), RV64, [Rd Rs1 Rs2] Multiply;
    Divw "divw" by_funct7(OP_32, 4, 0x01), RV64, [Rd Rs1 Rs2] Divide;
    Divuw "divuw" by_funct7(OP_32, 5, 0x01), RV64, [Rd Rs1 Rs2] Divide;
    Remw "remw" by_funct7(OP_32, 6, 0x01), RV64, [Rd Rs1 Rs2] Divide;
    Remuw "remuw" by_funct7(OP_32, 7, 0x01), RV64, [Rd Rs1 Rs2] Divide;

    LrW "lr.w" reserved(2), BOTH, [Rd Address] Atomic;
    ScW "sc.w" atomic(0x03, 2), BOTH, [Rd Rs2 Address] Atomic;
    AmoswapW "amoswap.w" atomic(0x01, 2), BOTH, [Rd Rs2 Address] Atomic;
    AmoaddW "amoadd.w" atomic(0x00, 2), BOTH, [Rd Rs2 Address] Atomic;
    AmoxorW "amoxor.w" atomic(0x04, 2), BOTH, [Rd Rs2 Address] Atomic;
    AmoandW "amoand.w" atomic(0x0c, 2), BOTH, [Rd Rs2 Address] Atomic;
    AmoorW "amoor.w" atomic(0x08, 2), BOTH, [Rd Rs2 Address] Atomic;
    AmominW "amomin.w" atomic(0x10, 2), BOTH, [Rd Rs2 Address] Atomic;
    AmomaxW "amomax.w" atomic(0x14, 2), BOTH, [Rd Rs2 Address] Atomic;
    AmominuW "amominu.w" atomic(0x18, 2), BOTH, [Rd Rs2 Address] Atomic;
    AmomaxuW "amomaxu.w" atomic(0x1c, 2), BOTH, [Rd Rs2 Address] Atomic;
    LrD "lr.d" reserved(3), RV64, [Rd Address] Atomic;
    ScD "sc.d" atomic(0x03, 3), RV64, [Rd Rs2 Address] Atomic;
    AmoswapD "amoswap.d" atomic(0x01, 3), RV64, [Rd Rs2 Address] Atomic;
    AmoaddD "amoadd.d" atomic(0x00, 3), RV64, [Rd Rs2 Address] Atomic;
    AmoxorD "amoxor.d" atomic(0x04, 3), RV64, [Rd Rs2 Address] Atomic;
    AmoandD "amoand.d" atomic(0x0c, 3), RV64, [Rd Rs2 Address] Atomic;
    AmoorD "amoor.d" atomic(0x08, 3), RV64, [Rd Rs2 Address] Atomic;
    AmominD "amomin.d" atomic(0x10, 3), RV64, [Rd Rs2 Address] Atomic;
    AmomaxD "amomax.d" atomic(0x14, 3), RV64, [Rd Rs2 Address] Atomic;
    AmominuD "amominu.d" atomic(0x18, 3), RV64, [Rd Rs2 Address] Atomic;
    AmomaxuD "amomaxu.d" atomic(0x1c, 3), RV64, [Rd Rs2 Address] Atomic;

    Flw "flw" by_funct3(LOAD_FP, 2), BOTH, [Fd LoadMemory] Load;
    Fld "fld" by_funct3(LOAD_FP, 3), BOTH, [Fd LoadMemory] Load;
    Fsw "fsw" by_funct3(STORE_FP, 2), BOTH, [Fs2 StoreMemory] Store;
    Fsd "fsd" by_funct3(STORE_FP, 3), BOTH, [Fs2 StoreMemory] Store;
    FmaddS "fmadd.s" fused(FMADD, 0), BOTH, [Fd Fs1 Fs2 Fs3 Rounding] FloatMultiplyAdd;
    FmsubS "fmsub.s" fused(FMSUB, 0), BOTH, [Fd Fs1 Fs2 Fs3 Rounding] FloatMultiplyAdd;
    FnmsubS "fnmsub.s" fused(FNMSUB, 0), BOTH, [Fd Fs1 Fs2 Fs3 Rounding] FloatMultiplyAdd;
    FnmaddS "fnmadd.s" fused(FNMADD, 0), BOTH, [Fd Fs1 Fs2 Fs3 Rounding] FloatMultiplyAdd;
    FmaddD "fmadd.d" fused(FMADD, 1), BOTH, [Fd Fs1 Fs2 Fs3 Rounding] FloatMultiplyAdd;
    FmsubD "fmsub.d" fused(FMSUB, 1), BOTH, [Fd Fs1 Fs2 Fs3 Rounding] FloatMultiplyAdd;
    FnmsubD "fnmsub.d" fused(FNMSUB, 1), BOTH, [Fd Fs1 Fs2 Fs3 Rounding] FloatMultiplyAdd;
    FnmaddD "fnmadd.d" fused(FNMADD, 1), BOTH, [Fd Fs1 Fs2 Fs3 Rounding] FloatMultiplyAdd;
    FaddS "fadd.s" rounded(0x00), BOTH, [Fd Fs1 Fs2 Rounding] FloatAdd;
    FsubS "fsub.s" rounded(0x04), BOTH, [Fd Fs1 Fs2 Rounding] FloatSubtract;
    FmulS "fmul.s" rounded(0x08), BOTH, [Fd Fs1 Fs2 Rounding] FloatMultiply;
    FdivS "fdiv.s" rounded(0x0c), BOTH, [Fd Fs1 Fs2 Rounding] FloatDivide;
    FsqrtS "fsqrt.s" converted(0x2c, 0), BOTH, [Fd Fs1 Rounding] FloatSquareRoot;
    FsgnjS "fsgnj.s" by_funct7(FLOAT, 0, 0x10), BOTH, [Fd Fs1 Fs2] Float;
    FsgnjnS "fsgnjn.s" by_funct7(FLOAT, 1, 0x10), BOTH, [Fd Fs1 Fs2] Float;
    FsgnjxS "fsgnjx.s" by_funct7(FLOAT, 2, 0x10), BOTH, [Fd Fs1 Fs2] Float;
    FminS "fmin.s" by_funct7(FLOAT, 0, 0x14), BOTH, [Fd Fs1 Fs2] FloatMinMax;
    FmaxS "fmax.s" by_funct7(FLOAT, 1, 0x14), BOTH, [Fd Fs1 Fs2] FloatMinMax;
    FeqS "feq.s" by_funct7(FLOAT, 2, 0x50), BOTH, [Rd Fs1 Fs2] Float;
    FltS "flt.s" by_funct7(FLOAT, 1, 0x50), BOTH, [Rd Fs1 Fs2] Float;
    FleS "fle.s" by_funct7(FLOAT, 0, 0x50), BOTH, [Rd Fs1 Fs2] Float;
    FclassS "fclass.s" unary(FLOAT, 1, 0xe00), BOTH, [Rd Fs1] Float;
    FmvXW "fmv.x.w" unary(FLOAT, 0, 0xe00), BOTH, [Rd Fs1] Move;
    FmvWX "fmv.w.x" unary(FLOAT, 0, 0xf00), BOTH, [Fd Rs1] Move;
    FcvtWS "fcvt.w.s" converted(0x60, 0), BOTH, [Rd Fs1 Rounding] FloatConvert;
    FcvtWuS "fcvt.wu.s" converted(0x60, 1), BOTH, [Rd Fs1 Rounding] FloatConvert;
    FcvtLS "fcvt.l.s" converted(0x60, 2), RV64, [Rd Fs1 Rounding] FloatConvert;
    FcvtLuS "fcvt.lu.s" converted(0x60, 3), RV64, [Rd Fs1 Rounding] FloatConvert;
    FcvtSW "fcvt.s.w" converted(0x68, 0), BOTH, [Fd Rs1 Rounding] FloatConvert;
    FcvtSWu "fcvt.s.wu" converted(0x68, 1), BOTH, [Fd Rs1 Rounding] FloatConvert;
    FcvtSL "fcvt.s.l" converted(0x68, 2), RV64, [Fd Rs1 Rounding] FloatConvert;
    FcvtSLu "fcvt.s.lu" converted(0x68, 3), RV64, [Fd Rs1 Rounding] FloatConvert;
    FaddD "fadd.d" rounded(0x01), BOTH, [Fd Fs1 Fs2 Rounding] FloatAdd;
    FsubD "fsub.d" rounded(0x05), BOTH, [Fd Fs1 Fs2 Rounding] FloatSubtract;
    FmulD "fmul.d" rounded(0x09), BOTH, [Fd Fs1 Fs2 Rounding] FloatMultiply;
    FdivD "fdiv.d" rounded(0x0d), BOTH, [Fd Fs1 Fs2 Rounding] FloatDivide;
    FsqrtD "fsqrt.d" converted(0x2d, 0), BOTH, [Fd Fs1 Rounding] FloatSquareRoot;
    FsgnjD "fsgnj.d" by_funct7(FLOAT, 0, 0x11), BOTH, [Fd Fs1 Fs2] Float;
    FsgnjnD "fsgnjn.d" by_funct7(FLOAT, 1, 0x11), BOTH, [Fd Fs1 Fs2] Float;
    FsgnjxD "fsgnjx.d" by_funct7(FLOAT, 2, 0x11), BOTH, [Fd Fs1 Fs2] Float;
    FminD "fmin.d" by_funct7(FLOAT, 0, 0x15), BOTH, [Fd Fs1 Fs2] FloatMinMax;
    FmaxD "fmax.d" by_funct7(FLOAT, 1, 0x15), BOTH, [Fd Fs1 Fs2] FloatMinMax;
    FeqD "feq.d" by_funct7(FLOAT, 2, 0x51), BOTH, [Rd Fs1 Fs2] Float;
    FltD "flt.d" by_funct7(FLOAT, 1, 0x51), BOTH, [Rd Fs1 Fs2] Float;
    FleD "fle.d" by_funct7(FLOAT, 0, 0x51), BOTH, [Rd Fs1 Fs2] Float;
    FclassD "fclass.d" unary(FLOAT, 1, 0xe20), BOTH, [Rd Fs1] Float;
    FmvXD "fmv.x.d" unary(FLOAT, 0, 0xe20), RV64, [Rd Fs1] Move;
    FmvDX "fmv.d.x" unary(FLOAT, 0, 0xf20), RV64, [Fd Rs1] Move;
    FcvtSD "fcvt.s.d" converted(0x20, 1), BOTH, [Fd Fs1 Rounding] FloatConvert;
    FcvtDS "fcvt.d.s" converted(0x21, 0), BOTH, [Fd Fs1 ExactRounding] FloatConvert;
    FcvtWD "fcvt.w.d" converted(0x61, 0), BOTH, [Rd Fs1 Rounding] FloatConvert;
    FcvtWuD "fcvt.wu.d" converted(0x61, 1), BOTH, [Rd Fs1 Rounding] FloatConvert;
    FcvtLD "fcvt.l.d" converted(0x61, 2), RV64, [Rd Fs1 Rounding] FloatConvert;
    FcvtLuD "fcvt.lu.d" converted(0x61, 3), RV64, [Rd Fs1 Rounding] FloatConvert;
    FcvtDW "fcvt.d.w" converted(0x69, 0), BOTH, [Fd Rs1 ExactRounding] FloatConvert;
    FcvtDWu "fcvt.d.wu" converted(0x69, 1), BOTH, [Fd Rs1 ExactRounding] FloatConvert;
    FcvtDL "fcvt.d.l" converted(0x69, 2), RV64, [Fd Rs1 Rounding] FloatConvert;
    FcvtDLu "fcvt.d.lu" converted(0x69, 3), RV64, [Fd Rs1 Rounding] FloatConvert;

    // Zba, which forms the address of an element.
    Sh1add "sh1add" by_funct7(OP, 2, 0x10), BOTH, [Rd Rs1 Rs2] Add;
    Sh2add "sh2add" by_funct7(OP, 4, 0x10), BOTH, [Rd Rs1 Rs2] Add;
    Sh3add "sh3add" by_funct7(OP, 6, 0x10), BOTH, [Rd Rs1 Rs2] Add;
    AddUw "add.uw" by_funct7(OP_32, 0, 0x04), RV64, [Rd Rs1 Rs2] Add;
    Sh1addUw "sh1add.uw" by_funct7(OP_32, 2, 0x10), RV64, [Rd Rs1 Rs2] Add;
    Sh2addUw "sh2add.uw" by_funct7(OP_32, 4, 0x10), RV64, [Rd Rs1 Rs2] Add;
    Sh3addUw "sh3add.uw" by_funct7(OP_32, 6, 0x10), RV64, [Rd Rs1 Rs2] Add;
    SlliUw "slli.uw" shift(OP_IMM_32, 1, 0x02), RV64, [Rd Rs1 Amount] ShiftLeft;

    // Zbb, the basic operations on bits.
    Andn "andn" by_funct7(OP, 7, 0x20), BOTH, [Rd Rs1 Rs2] AndNot;
    Orn "orn" by_funct7(OP, 6, 0x20), BOTH, [Rd Rs1 Rs2] OrNot;
    Xnor "xnor" by_funct7(OP, 4, 0x20), BOTH, [Rd Rs1 Rs2] Xor;
    Clz "clz" unary(OP_IMM, 1, 0x600), BOTH, [Rd Rs1] Bits;
    Ctz "ctz" unary(OP_IMM, 1, 0x601), BOTH, [Rd Rs1] Bits;
    Cpop "cpop" unary(OP_IMM, 1, 0x602), BOTH, [Rd Rs1] Bits;
    SextB "sext.b" unary(OP_IMM, 1, 0x604), BOTH, [Rd Rs1] Extend;
    SextH "sext.h" unary(OP_IMM, 1, 0x605), BOTH, [Rd Rs1] Extend;
    Clzw "clzw" unary(OP_IMM_32, 1, 0x600), RV64, [Rd Rs1] Bits;
    Ctzw "ctzw" unary(OP_IMM_32, 1, 0x601), RV64, [Rd Rs1] Bits;
    Cpopw "cpopw" unary(OP_IMM_32, 1, 0x602), RV64, [Rd Rs1] Bits;
    ZextHWide "zext.h" unary(OP_32, 4, 0x080), RV64, [Rd Rs1] Extend;
    ZextH "zext.h" unary(OP, 4, 0x080), RV32, [Rd Rs1] Extend;
    Min "min" by_funct7(OP, 4, 0x05), BOTH, [Rd Rs1 Rs2] Select;
    Minu "minu" by_funct7(OP, 5, 0x05), BOTH, [Rd Rs1 Rs2] Select;
    Max "max" by_funct7(OP, 6, 0x05), BOTH, [Rd Rs1 Rs2] Select;
    Maxu "maxu" by_funct7(OP, 7, 0x05), BOTH, [Rd Rs1 Rs2] Select;
    Rol "rol" by_funct7(OP, 1, 0x30), BOTH, [Rd Rs1 Rs2] BitField;
    Ror "ror" by_funct7(OP, 5, 0x30), BOTH, [Rd Rs1 Rs2] Rotate;
    Rori "rori" shift(OP_IMM, 5, 0x18), BOTH, [Rd Rs1 Amount] Rotate;
    Rolw "rolw" by_funct7(OP_32, 1, 0x30), RV64, [Rd Rs1 Rs2] BitField;
    Rorw "rorw" by_funct7(OP_32, 5, 0x30), RV64, [Rd Rs1 Rs2] BitField;
    Roriw "roriw" by_funct7(OP_IMM_32, 5, 0x30), RV64, [Rd Rs1 WordAmount] BitField;
    OrcB "orc.b" unary(OP_IMM, 5, 0x287), BOTH, [Rd Rs1] Bits;
    Rev8Wide "rev8" unary(OP_IMM, 5, 0x6b8), RV64, [Rd Rs1] Bits;
    Rev8 "rev8" unary(OP_IMM, 5, 0x698), RV32, [Rd Rs1] Bits;

    // Zbs, which works on one bit.
    Bclr "bclr" by_funct7(OP, 1, 0x24), BOTH, [Rd Rs1 Rs2] BitField;
    Bclri "bclri" shift(OP_IMM, 1, 0x12), BOTH, [Rd Rs1 Amount] BitField;
    Bext "bext" by_funct7(OP, 5, 0x24), BOTH, [Rd Rs1 Rs2] BitField;
    Bexti "bexti" shift(OP_IMM, 5, 0x12), BOTH, [Rd Rs1 Amount] BitField;
    Binv "binv" by_funct7(OP, 1, 0x34), BOTH, [Rd Rs1 Rs2] BitField;
    Binvi "binvi" shift(OP_IMM, 1, 0x1a), BOTH, [Rd Rs1 Amount] BitField;
    Bset "bset" by_funct7(OP, 1, 0x14), BOTH, [Rd Rs1 Rs2] BitField;
    Bseti "bseti" shift(OP_IMM, 1, 0x0a), BOTH, [Rd Rs1 Amount] BitField;

    // Zicond, which keeps a value or clears it on a condition.
    CzeroEqz "czero.eqz" by_funct7(OP, 5, 0x07), BOTH, [Rd Rs1 Rs2] Select;
    CzeroNez "czero.nez" by_funct7(OP, 7, 0x07), BOTH, [Rd Rs1 Rs2] Select;

    Fence "fence" Pattern { mask: 0xf00f_ffff, value: 0x0000_000f }, BOTH, [Predecessor Successor] System;
    FenceTso "fence.tso" word(0x8330_000f), BOTH, [] System;
    FenceI "fence.i" word(0x0000_100f), BOTH, [] System;
    Ecall "ecall" word(0x0000_0073), BOTH, [] System;
    Ebreak "ebreak" word(super::compressed::EBREAK), BOTH, [] System;
    Sret "sret" word(0x1020_0073), BOTH, [] Return;
    Mret "mret" word(0x3020_0073), BOTH, [] Return;
    Wfi "wfi" word(0x1050_0073), BOTH, [] System;
    SfenceVma "sfence.vma" Pattern { mask: 0xfe00_7fff, value: 0x1200_0073 }, BOTH,
        [Rs1 Rs2] System;
    Csrrw "csrrw" by_funct3(SYSTEM, 1), BOTH, [Rd Csr Rs1] System;
    Csrrs "csrrs" by_funct3(SYSTEM, 2), BOTH, [Rd Csr Rs1] System;
    Csrrc "csrrc" by_funct3(SYSTEM, 3), BOTH, [Rd Csr Rs1] System;
    Csrrwi "csrrwi" by_funct3(SYSTEM, 5), BOTH, [Rd Csr SmallConstant] System;
    Csrrsi "csrrsi" by_funct3(SYSTEM, 6), BOTH, [Rd Csr SmallConstant] System;
    Csrrci "csrrci" by_funct3(SYSTEM, 7), BOTH, [Rd Csr SmallConstant] System;
}

impl Op {
    fn entry(self) -> &'static Entry {
        &TABLE[self as usize]
    }

    /// The name of the instruction, as `addi`.
    pub fn name(self) -> &'static str {
        self.entry().name
    }

    /// The operands the instruction holds, in the order it prints them.
    pub(super) fn fields(self) -> &'static [Field] {
        self.entry().fields
    }

    /// What the instruction computes, where no operand of it says more.
    pub(super) fn computes(self) -> il::Op {
        self.entry().computes
    }
}

/// The key of [`BUCKETS`]: the major opcode without its two lowest bits,
/// which every word of 4 bytes sets, and `funct3`.
fn bucket_of(word: u32) -> usize {
    ((word >> 2 & 0x1f) << 3 | (word >> 12 & 7)) as usize
}

/// The instructions of each major opcode and `funct3`, so that a word is
/// checked against the few that share both.
static BUCKETS: LazyLock<Vec<Vec<&'static Entry>>> = LazyLock::new(|| {
    (0..32 * 8)
        .map(|bucket: u32| {
            let word = (bucket >> 3) << 2 | (bucket & 7) << 12 | 3;
            let shared = OPCODE | FUNCT3;
            TABLE
                .iter()
                .filter(|entry| {
                    let Pattern { mask, value } = entry.pattern;
                    (value ^ word) & mask & shared == 0
                })
                .collect()
        })
        .collect()
});

/// The instruction that `word` holds in `mode`.
pub(super) fn find(word: u32, mode: Mode) -> Option<Op> {
    if word & 3 != 3 {
        return None;
    }
    BUCKETS[bucket_of(word)]
        .iter()
        .find(|entry| {
            word & entry.pattern.mask == entry.pattern.value
                && (entry.modes == BOTH || entry.modes == Modes::Only(mode))
        })
        .map(|entry| entry.op)
        .filter(|op| op.fits(word, mode))
}

impl Op {
    /// Whether the fields of `word` hold what this instruction allows in
    /// `mode`.
    fn fits(self, word: u32, mode: Mode) -> bool {
        /// The bit of a shift amount that only 64-bit registers use.
        const WIDE_AMOUNT: u32 = 1 << 25;
        /// The rounding modes that no format defines.
        const RESERVED_ROUNDINGS: core::ops::RangeInclusive<u32> = 5..=6;
        self.fields().iter().all(|field| match field {
            Field::Amount => mode == Mode::Bits64 || word & WIDE_AMOUNT == 0,
            Field::Rounding | Field::ExactRounding => {
                !RESERVED_ROUNDINGS.contains(&(word >> 12 & 7))
            }
            Field::Rd
            | Field::Rs1
            | Field::Rs2
            | Field::Fd
            | Field::Fs1
            | Field::Fs2
            | Field::Fs3
            | Field::Immediate
            | Field::Upper
            | Field::PcUpper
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
            | Field::ImpliedZero => true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_in_the_order_of_its_names() {
        for (index, entry) in TABLE.iter().enumerate() {
            assert_eq!(entry.op as usize, index, "{}", entry.name);
            let Pattern { mask, value } = entry.pattern;
            assert_eq!(value & !mask, 0, "{}: a bit the mask leaves out", entry.name);
        }
    }

    /// No word is two instructions of one mode.
    #[test]
    fn no_two_instructions_share_a_word() {
        let meet = |left: &Entry, right: &Entry| {
            let shared = left.pattern.mask & right.pattern.mask;
            let modes = left.modes == BOTH || right.modes == BOTH || left.modes == right.modes;
            modes && (left.pattern.value ^ right.pattern.value) & shared == 0
        };
        for (index, left) in TABLE.iter().enumerate() {
            for right in &TABLE[index + 1..] {
                assert!(!meet(left, right), "{} and {}", left.name, right.name);
            }
        }
    }
}
