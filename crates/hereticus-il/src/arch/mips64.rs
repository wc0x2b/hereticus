//! The words of MIPS64 that neither `rabbitizer` nor
//! [`crate::arch::mips32`] reads: the 64-bit instructions of MIPS64 and its
//! Release 2, the indexed and fused floating-point instructions of MIPS IV,
//! which MIPS64 took over, and the instructions Cavium added for Octeon.
//!
//! The text follows [`crate::arch::mips32`], and names registers as o32
//! does. [`renamed`] and [`renamed_tree`] give them the names of n32 and
//! n64, for these words and for those the other two decoders read.
//!
//! # Octeon
//!
//! Octeon takes the encodings of `lwc2`, `ldc2`, `swc2` and `sdc2` for its
//! branches on one bit: `bbit0`, `bbit032`, `bbit1` and `bbit132`. No
//! compiler emits a load or a store of coprocessor 2 for MIPS64, so each
//! reads as the branch. Loongson takes the same encodings for loads and
//! stores of its own, which read wrong here.

use super::mips32::{Fields, REGISTERS as O32_REGISTERS};
use crate as il;
use il::tree::{BinaryOp, Constant, Expr};

/// The names that n32 and n64 give the general registers. They pass eight
/// arguments in registers, so `t0` to `t3` of o32 are `a4` to `a7`, and
/// `t4` to `t7` are `t0` to `t3`.
pub const REGISTERS: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2",
    "t3", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "s8",
    "ra",
];

/// The names of the floating-point registers, by number, as `objdump`
/// prints them. Each holds a double, so the names of o32, which pair them,
/// do not fit.
pub(super) const FLOAT_REGISTERS: [&str; 32] = [
    "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14",
    "f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27",
    "f28", "f29", "f30", "f31",
];

/// The name that n64 gives the register that o32 names `name`, or `name`
/// itself where the two agree or it is no register.
fn renamed_register(name: &str) -> &str {
    let number = |names: &[&str]| names.iter().position(|&known| known == name);
    match name.as_bytes() {
        [b't', b'0'..=b'7'] => number(&O32_REGISTERS).map_or(name, |number| REGISTERS[number]),
        [b'f', ..] => {
            number(&super::mips32::FLOAT_REGISTERS).map_or(name, |number| FLOAT_REGISTERS[number])
        }
        _ => name,
    }
}

/// `text`, the operands of an instruction, with the names n64 gives the
/// registers in place of those of o32.
pub(crate) fn renamed(text: &str) -> String {
    let is_name = |character: char| character.is_ascii_alphanumeric();
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest.find(|character| !is_name(character)).unwrap_or(rest.len());
        let (name, tail) = rest.split_at(end);
        out.push_str(renamed_register(name));
        let next = tail.find(is_name).unwrap_or(tail.len());
        out.push_str(&tail[..next]);
        rest = &tail[next..];
    }
    out
}

/// `tree`, an operand of a lift, with the names n64 gives the registers.
pub(crate) fn renamed_tree(tree: Expr) -> Expr {
    let boxed = |tree: Box<Expr>| Box::new(renamed_tree(*tree));
    match tree {
        Expr::Name(name) => Expr::Name(renamed_register(&name).to_string()),
        Expr::Memory(address) => Expr::Memory(boxed(address)),
        Expr::Binary(op, left, right) => Expr::Binary(op, boxed(left), boxed(right)),
        other @ (Expr::Const(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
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
    }
}

/// The major opcodes this module reads under.
const SPECIAL: u32 = 0x00;
const COP0: u32 = 0x10;
const COP1: u32 = 0x11;
const COP2: u32 = 0x12;
const COP1X: u32 = 0x13;
const SPECIAL2: u32 = 0x1c;
const SPECIAL3: u32 = 0x1f;
/// The major opcodes of the Octeon branches on one bit.
const BBIT0: u32 = 0x32;
const BBIT032: u32 = 0x36;
const BBIT1: u32 = 0x3a;
const BBIT132: u32 = 0x3e;

/// The format of a floating-point value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Single precision, `.s`.
    Single,
    /// Double precision, `.d`.
    Double,
}

/// An operation this module reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `dext`, `dextm` and `dextu`: extracts a field of bits. The three
    /// split the positions and sizes that one encoding has no room for.
    Dext(FieldForm),
    /// `dins`, `dinsm` and `dinsu`: inserts a field of bits.
    Dins(FieldForm),
    /// `sync` with a type, as the `syncw` of Octeon is `sync 4`. The plain
    /// one has the type 0, which `rabbitizer` reads.
    Sync,
    /// `dsbh`: swaps the bytes of each halfword.
    Dsbh,
    /// `dshd`: swaps the halfwords of a doubleword.
    Dshd,
    /// `drotr`: rotates a doubleword right by a constant.
    Drotr,
    /// `drotr32`: as `drotr`, by 32 more.
    Drotr32,
    /// `drotrv`: rotates a doubleword right by a register.
    Drotrv,
    /// `dclz`: counts the leading zeros of a doubleword.
    Dclz,
    /// `dclo`: counts the leading ones of a doubleword.
    Dclo,
    /// `dmfc0`: reads a doubleword register of coprocessor 0.
    Dmfc0,
    /// `dmtc0`: writes a doubleword register of coprocessor 0.
    Dmtc0,
    /// `dmfc2`: reads a register of coprocessor 2, as the cipher units of
    /// Octeon have.
    Dmfc2,
    /// `dmtc2`: writes a register of coprocessor 2.
    Dmtc2,
    /// `lwxc1` and `ldxc1`: loads a float at a base plus an index.
    LoadIndexed(Format),
    /// `swxc1` and `sdxc1`: stores a float at a base plus an index.
    StoreIndexed(Format),
    /// `prefx`: fetches memory ahead of use, at a base plus an index.
    Prefx,
    /// `madd.fmt`: `fs * ft + fr`.
    FloatMadd(Format),
    /// `msub.fmt`: `fs * ft - fr`.
    FloatMsub(Format),
    /// `nmadd.fmt`: `-(fs * ft + fr)`.
    FloatNmadd(Format),
    /// `nmsub.fmt`: `-(fs * ft - fr)`.
    FloatNmsub(Format),
    /// `movz.fmt`: copies a float where a general register is zero.
    FloatMovz(Format),
    /// `movn.fmt`: copies a float where a general register is not zero.
    FloatMovn(Format),
    /// `movf.fmt`: copies a float where a condition code is false.
    FloatMovf(Format),
    /// `movt.fmt`: copies a float where a condition code is true.
    FloatMovt(Format),
    /// `recip.fmt`: 1 divided by the value.
    Recip(Format),
    /// `rsqrt.fmt`: 1 divided by the square root of the value.
    Rsqrt(Format),
    /// `lwx`, `lwux`, `lhx`, `lhux`, `lbx`, `lbux` and `ldx`: loads at a
    /// base plus an index.
    Lx(IndexedLoad),
    /// Octeon `bbit0` and `bbit032`: branches where one bit is clear.
    BranchBitClear,
    /// Octeon `bbit1` and `bbit132`: branches where one bit is set.
    BranchBitSet,
    /// Octeon `baddu`: adds, and keeps the low byte.
    Baddu,
    /// Octeon `dmul`: multiplies doublewords into a register.
    Dmul,
    /// Octeon `pop`: counts the ones of a word.
    Pop,
    /// Octeon `dpop`: counts the ones of a doubleword.
    Dpop,
    /// Octeon `seq`: sets a register where two are equal.
    Seq,
    /// Octeon `sne`: sets a register where two differ.
    Sne,
    /// Octeon `seqi`: sets a register where another equals a constant.
    Seqi,
    /// Octeon `snei`: sets a register where another is not a constant.
    Snei,
    /// Octeon `cins` and `cins32`: clears a register, and inserts a field.
    Cins,
    /// Octeon `exts` and `exts32`: extracts a field and extends its sign.
    Exts,
    /// Octeon `mtm0` to `mtm2` and `mtp0` to `mtp2`: writes a register of
    /// the wide multiplier.
    MultiplierWrite(MultiplierRegister),
    /// Octeon `vmulu`: multiplies by the wide multiplier.
    Vmulu,
    /// Octeon `vmm0`: multiplies and moves the product to the multiplier.
    Vmm0,
    /// Octeon `v3mulu`: multiplies by the multiplier of 192 bits.
    V3mulu,
    /// Octeon `saa`: adds to a word of memory in one step.
    Saa,
    /// Octeon `saad`: adds to a doubleword of memory in one step.
    Saad,
}

/// Which bits the encoding of a field of a doubleword adds 32 to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldForm {
    /// Neither: `dext` and `dins`.
    Low,
    /// The end of the field: `dextm` and `dinsm`.
    HighEnd,
    /// The start and the end: `dextu` and `dinsu`.
    HighStart,
}

/// An indexed load of a general register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexedLoad {
    /// `lwx`.
    Word,
    /// `lwux`.
    WordUnsigned,
    /// `lhx`.
    Half,
    /// `lhux`.
    HalfUnsigned,
    /// `lbx`.
    Byte,
    /// `lbux`.
    ByteUnsigned,
    /// `ldx`.
    Double,
}

impl IndexedLoad {
    fn of(sa: u32) -> Option<Self> {
        Some(match sa {
            0x00 => Self::Word,
            0x04 => Self::Half,
            0x06 => Self::ByteUnsigned,
            0x08 => Self::Double,
            0x10 => Self::WordUnsigned,
            0x14 => Self::HalfUnsigned,
            0x16 => Self::Byte,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Word => "lwx",
            Self::WordUnsigned => "lwux",
            Self::Half => "lhx",
            Self::HalfUnsigned => "lhux",
            Self::Byte => "lbx",
            Self::ByteUnsigned => "lbux",
            Self::Double => "ldx",
        }
    }

    fn access(self) -> (il::Width, il::Extension) {
        use il::{Extension::*, Width::*};
        match self {
            Self::Word => (Bits32, Sign),
            Self::WordUnsigned => (Bits32, Zero),
            Self::Half => (Bits16, Sign),
            Self::HalfUnsigned => (Bits16, Zero),
            Self::Byte => (Bits8, Sign),
            Self::ByteUnsigned => (Bits8, Zero),
            Self::Double => (Bits64, Zero),
        }
    }
}

/// A register of the wide multiplier of Octeon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultiplierRegister {
    /// `mpl0`, a part of the multiplier.
    Mpl0,
    /// `mpl1`.
    Mpl1,
    /// `mpl2`.
    Mpl2,
    /// `p0`, a part of the product.
    P0,
    /// `p1`.
    P1,
    /// `p2`.
    P2,
}

/// `single` or `double`, as `format` says.
fn by_format(format: Format, single: &'static str, double: &'static str) -> &'static str {
    match format {
        Format::Single => single,
        Format::Double => double,
    }
}

impl Op {
    /// The name `objdump` prints it with, but for the forms that add 32 to a
    /// constant, as `dextu`, `drotr32` and `cins32`: they show the whole constant and
    /// the name of the plain form, which the assembler takes for each.
    pub fn name(self) -> &'static str {
        match self {
            Self::Dext(_) => "dext",
            Self::Dins(_) => "dins",
            Self::Sync => "sync",
            Self::Dsbh => "dsbh",
            Self::Dshd => "dshd",
            Self::Drotr => "drotr",
            Self::Drotr32 => "drotr",
            Self::Drotrv => "drotrv",
            Self::Dclz => "dclz",
            Self::Dclo => "dclo",
            Self::Dmfc0 => "dmfc0",
            Self::Dmtc0 => "dmtc0",
            Self::Dmfc2 => "dmfc2",
            Self::Dmtc2 => "dmtc2",
            Self::LoadIndexed(format) => by_format(format, "lwxc1", "ldxc1"),
            Self::StoreIndexed(format) => by_format(format, "swxc1", "sdxc1"),
            Self::Prefx => "prefx",
            Self::FloatMadd(format) => by_format(format, "madd.s", "madd.d"),
            Self::FloatMsub(format) => by_format(format, "msub.s", "msub.d"),
            Self::FloatNmadd(format) => by_format(format, "nmadd.s", "nmadd.d"),
            Self::FloatNmsub(format) => by_format(format, "nmsub.s", "nmsub.d"),
            Self::FloatMovz(format) => by_format(format, "movz.s", "movz.d"),
            Self::FloatMovn(format) => by_format(format, "movn.s", "movn.d"),
            Self::FloatMovf(format) => by_format(format, "movf.s", "movf.d"),
            Self::FloatMovt(format) => by_format(format, "movt.s", "movt.d"),
            Self::Recip(format) => by_format(format, "recip.s", "recip.d"),
            Self::Rsqrt(format) => by_format(format, "rsqrt.s", "rsqrt.d"),
            Self::Lx(load) => load.name(),
            Self::BranchBitClear => "bbit0",
            Self::BranchBitSet => "bbit1",
            Self::Baddu => "baddu",
            Self::Dmul => "dmul",
            Self::Pop => "pop",
            Self::Dpop => "dpop",
            Self::Seq => "seq",
            Self::Sne => "sne",
            Self::Seqi => "seqi",
            Self::Snei => "snei",
            Self::Cins => "cins",
            Self::Exts => "exts",
            Self::MultiplierWrite(register) => match register {
                MultiplierRegister::Mpl0 => "mtm0",
                MultiplierRegister::Mpl1 => "mtm1",
                MultiplierRegister::Mpl2 => "mtm2",
                MultiplierRegister::P0 => "mtp0",
                MultiplierRegister::P1 => "mtp1",
                MultiplierRegister::P2 => "mtp2",
            },
            Self::Vmulu => "vmulu",
            Self::Vmm0 => "vmm0",
            Self::V3mulu => "v3mulu",
            Self::Saa => "saa",
            Self::Saad => "saad",
        }
    }

    /// The name of the operation. The forms of one operation that only
    /// split a range of constants share a name.
    pub fn operation_name(self) -> compact_str::CompactString {
        match self {
            Self::Dext(_) => "dext".into(),
            Self::Dins(_) => "dins".into(),
            Self::Drotr | Self::Drotr32 => "drotr".into(),
            Self::Sync
            | Self::Dsbh
            | Self::Dshd
            | Self::Drotrv
            | Self::Dclz
            | Self::Dclo
            | Self::Dmfc0
            | Self::Dmtc0
            | Self::Dmfc2
            | Self::Dmtc2
            | Self::LoadIndexed(_)
            | Self::StoreIndexed(_)
            | Self::Prefx
            | Self::FloatMadd(_)
            | Self::FloatMsub(_)
            | Self::FloatNmadd(_)
            | Self::FloatNmsub(_)
            | Self::FloatMovz(_)
            | Self::FloatMovn(_)
            | Self::FloatMovf(_)
            | Self::FloatMovt(_)
            | Self::Recip(_)
            | Self::Rsqrt(_)
            | Self::Lx(_)
            | Self::BranchBitClear
            | Self::BranchBitSet
            | Self::Baddu
            | Self::Dmul
            | Self::Pop
            | Self::Dpop
            | Self::Seq
            | Self::Sne
            | Self::Seqi
            | Self::Snei
            | Self::Cins
            | Self::Exts
            | Self::MultiplierWrite(_)
            | Self::Vmulu
            | Self::Vmm0
            | Self::V3mulu
            | Self::Saa
            | Self::Saad => self.name().replace('.', "_").into(),
        }
    }
}

/// One word this module reads.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Word {
    pub op: Op,
    pub operands: String,
    /// How far a branch goes, from the branch to its target. `None` for a
    /// word that is no branch.
    pub distance: Option<i64>,
}

/// Whether this module reads `word` in place of `rabbitizer`: the branches
/// of Octeon on one bit.
pub(crate) fn replaces(word: u32) -> bool {
    matches!(word >> 26, BBIT0 | BBIT032 | BBIT1 | BBIT132)
}

/// An operand: what the IL holds, and the tree that names it.
type Operand = (il::Operand, Expr);

fn name(text: &str) -> Expr {
    Expr::Name(text.to_string())
}

fn general(number: u32) -> Operand {
    let operand = match number {
        0 => il::Operand::Zero,
        number => il::Operand::Reg(il::Reg::General(number as u8)),
    };
    (operand, name(O32_REGISTERS[number as usize]))
}

/// A floating-point register, which already has the name of n64: o32 has
/// no name that [`renamed`] would change it from.
fn float(number: u32) -> Operand {
    let operand = il::Operand::Reg(il::Reg::Vector(number as u8));
    (operand, name(FLOAT_REGISTERS[number as usize]))
}

fn decimal(value: u32) -> Operand {
    (il::Operand::Const(value.into()), Expr::Const(Constant::decimal(value.into())))
}

fn hex(value: u32) -> Operand {
    (il::Operand::Const(value.into()), Expr::Const(Constant::hex(value.into())))
}

fn signed(value: i64) -> Operand {
    (il::Operand::Const(value as u64), il::signed_hex(value))
}

fn other(text: String) -> Operand {
    (il::Operand::Other, Expr::leaf(&text))
}

/// The access through `base` plus the register `index`.
fn indexed(base: u32, index: u32) -> Operand {
    let (base, index) = (general(base), general(index));
    let register = |operand: &Operand| match operand.0 {
        il::Operand::Reg(reg) => Some(reg),
        il::Operand::Zero
        | il::Operand::Const(_)
        | il::Operand::Shifted { .. }
        | il::Operand::Memory { .. }
        | il::Operand::Target(_)
        | il::Operand::RegisterList(_)
        | il::Operand::Other => None,
    };
    let operand = match (register(&base), register(&index)) {
        (Some(base), Some(index)) => il::Operand::Memory {
            base: Some(base),
            offset: None,
            index: Some((index, 0)),
            update: il::Update::None,
        },
        (base, index) => il::Operand::memory(base.or(index), Some(0)),
    };
    (operand, il::memory_tree(base.1, Some(index.1), None))
}

/// How many of the operands of an instruction, from the first, it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Writes {
    /// The first.
    First,
    /// The first, of which it keeps a part, so that it reads it too.
    FirstInPart,
    /// None.
    Nothing,
}

/// One word, read: what [`decode`] prints and [`lift_named`] lifts.
struct Read {
    op: Op,
    lifted: il::Op,
    writes: Writes,
    operands: Vec<Operand>,
    memory: Option<il::MemoryAccess>,
    test: Option<il::Test>,
    distance: Option<i64>,
}

impl Read {
    fn new(op: Op, lifted: il::Op, writes: Writes, operands: Vec<Operand>) -> Self {
        Self { op, lifted, writes, operands, memory: None, test: None, distance: None }
    }

    fn accessing(self, kind: il::AccessKind, access: (il::Width, il::Extension)) -> Self {
        let (width, extension) = access;
        Self { memory: Some(il::MemoryAccess { kind, width: Some(width), extension }), ..self }
    }
}

/// Read `word`, or `None` for a word this module does not know.
fn read(word: u32) -> Option<Read> {
    let fields = Fields::of(word);
    match fields.opcode {
        SPECIAL => special(&fields),
        SPECIAL2 => special2(&fields),
        SPECIAL3 => special3(&fields),
        COP0 => coprocessor0(&fields),
        COP1 => float_moves(&fields),
        COP1X => float_indexed(&fields),
        COP2 => coprocessor2(&fields),
        _ if replaces(word) => Some(branch_on_bit(&fields)),
        _ => None,
    }
}

/// The rotates of a doubleword, in encodings that a shift leaves zero, and
/// the barriers that have a type.
fn special(fields: &Fields) -> Option<Read> {
    let (rs, rt, rd) = (general(fields.rs), general(fields.rt), general(fields.rd));
    let (op, amount) = match (fields.function, fields.rs, fields.sa) {
        (0x3a, 1, amount) => (Op::Drotr, decimal(amount)),
        (0x3e, 1, amount) => (Op::Drotr32, decimal(amount + 32)),
        (0x16, _, 1) => (Op::Drotrv, rs),
        (0x0f, 0, kind @ 1..) if fields.rt == 0 && fields.rd == 0 => {
            let operands = vec![decimal(kind)];
            return Some(Read::new(Op::Sync, il::Op::System, Writes::Nothing, operands));
        }
        _ => return None,
    };
    Some(Read::new(op, il::Op::Rotate, Writes::First, vec![rd, rt, amount]))
}

/// The counts of a doubleword, and the arithmetic of Octeon.
fn special2(fields: &Fields) -> Option<Read> {
    use il::{Op as IlOp, Width::Bits64};
    let (rs, rt, rd) = (general(fields.rs), general(fields.rt), general(fields.rd));
    let writes = Writes::First;
    let two = |op, lifted, source| Some(Read::new(op, lifted, writes, vec![rd.clone(), source]));
    let three = |op, lifted| {
        (fields.sa == 0)
            .then(|| Read::new(op, lifted, writes, vec![rd.clone(), rs.clone(), rt.clone()]))
    };
    let field = |op, more: u32| {
        let operands = vec![rt.clone(), rs.clone(), decimal(fields.sa + more), decimal(fields.rd)];
        Some(Read::new(op, IlOp::BitField, writes, operands))
    };
    let multiplier = |register| {
        (fields.rt == 0 && fields.rd == 0 && fields.sa == 0).then(|| {
            let op = Op::MultiplierWrite(register);
            Read::new(op, IlOp::System, Writes::Nothing, vec![rs.clone()])
        })
    };
    let sets = |op, cond, dest: &Operand, right: Operand| {
        let value = |operand: &Operand| match operand.0 {
            il::Operand::Reg(reg) => il::Value::Reg(reg),
            il::Operand::Const(value) => il::Value::Const(value),
            il::Operand::Zero
            | il::Operand::Shifted { .. }
            | il::Operand::Memory { .. }
            | il::Operand::Target(_)
            | il::Operand::RegisterList(_)
            | il::Operand::Other => il::Value::Const(0),
        };
        let (left, compared) = (value(&rs), value(&right));
        let operands = vec![dest.clone(), rs.clone(), right];
        let test = match dest.0 {
            il::Operand::Reg(dest) => {
                Some(il::Test::SetOnCompare { dest, cond, left, right: compared, width: Bits64 })
            }
            il::Operand::Zero
            | il::Operand::Const(_)
            | il::Operand::Shifted { .. }
            | il::Operand::Memory { .. }
            | il::Operand::Target(_)
            | il::Operand::RegisterList(_)
            | il::Operand::Other => None,
        };
        Some(Read { test, ..Read::new(op, IlOp::Compare, writes, operands) })
    };
    // The constant of `seqi`, signed, of 10 bits above the function.
    let short = i64::from((fields.immediate as u16 as i16) >> 6);
    let adds_to_memory = |op, width| {
        let place = (
            il::Operand::memory(register_of(fields.rs), Some(0)),
            il::memory_tree(rs.1.clone(), None, None),
        );
        (fields.rd == 0 && fields.sa == 0).then(|| {
            Read::new(op, IlOp::Atomic, Writes::Nothing, vec![rt.clone(), place])
                .accessing(il::AccessKind::LoadStore, (width, il::Extension::Zero))
        })
    };
    match fields.function {
        0x24 if fields.sa == 0 => two(Op::Dclz, IlOp::Bits, rs.clone()),
        0x25 if fields.sa == 0 => two(Op::Dclo, IlOp::Bits, rs.clone()),
        0x03 => three(Op::Dmul, IlOp::Multiply),
        0x08 => multiplier(MultiplierRegister::Mpl0),
        0x0c => multiplier(MultiplierRegister::Mpl1),
        0x0d => multiplier(MultiplierRegister::Mpl2),
        0x09 => multiplier(MultiplierRegister::P0),
        0x0a => multiplier(MultiplierRegister::P1),
        0x0b => multiplier(MultiplierRegister::P2),
        0x0f => three(Op::Vmulu, IlOp::MultiplyPart),
        0x10 => three(Op::Vmm0, IlOp::MultiplyPart),
        0x11 => three(Op::V3mulu, IlOp::MultiplyPart),
        0x18 => adds_to_memory(Op::Saa, il::Width::Bits32),
        0x19 => adds_to_memory(Op::Saad, Bits64),
        0x28 => three(Op::Baddu, IlOp::Bits),
        0x2a if fields.sa == 0 => sets(Op::Seq, il::Cond::Equal, &rd, rt.clone()),
        0x2b if fields.sa == 0 => sets(Op::Sne, il::Cond::NotEqual, &rd, rt.clone()),
        0x2c if fields.rt == 0 && fields.sa == 0 => two(Op::Pop, IlOp::Bits, rs.clone()),
        0x2d if fields.rt == 0 && fields.sa == 0 => two(Op::Dpop, IlOp::Bits, rs.clone()),
        0x2e => sets(Op::Seqi, il::Cond::Equal, &rt, signed(short)),
        0x2f => sets(Op::Snei, il::Cond::NotEqual, &rt, signed(short)),
        0x32 => field(Op::Cins, 0),
        0x33 => field(Op::Cins, 32),
        0x3a => field(Op::Exts, 0),
        0x3b => field(Op::Exts, 32),
        _ => None,
    }
}

/// The register `number` names, or `None` for `zero`.
fn register_of(number: u32) -> Option<il::Reg> {
    (number != 0).then_some(il::Reg::General(number as u8))
}

/// The bit fields and byte swaps of a doubleword, and the indexed loads.
fn special3(fields: &Fields) -> Option<Read> {
    use il::Op as IlOp;
    let (rs, rt, rd) = (general(fields.rs), general(fields.rt), general(fields.rd));
    let extracts = |form| {
        let (position, size) = match form {
            FieldForm::Low => (fields.sa, fields.rd + 1),
            FieldForm::HighEnd => (fields.sa, fields.rd + 33),
            FieldForm::HighStart => (fields.sa + 32, fields.rd + 1),
        };
        let operands = vec![rt.clone(), rs.clone(), decimal(position), decimal(size)];
        (position + size <= 64)
            .then(|| Read::new(Op::Dext(form), IlOp::BitField, Writes::First, operands))
    };
    // `rd` holds the last bit of the field.
    let inserts = |form| {
        let (position, last) = match form {
            FieldForm::Low => (fields.sa, fields.rd),
            FieldForm::HighEnd => (fields.sa, fields.rd + 32),
            FieldForm::HighStart => (fields.sa + 32, fields.rd + 32),
        };
        let size = (last + 1).checked_sub(position).filter(|&size| size > 0)?;
        let operands = vec![rt.clone(), rs.clone(), decimal(position), decimal(size)];
        Some(Read::new(Op::Dins(form), IlOp::BitField, Writes::FirstInPart, operands))
    };
    match fields.function {
        0x01 => extracts(FieldForm::HighEnd),
        0x02 => extracts(FieldForm::HighStart),
        0x03 => extracts(FieldForm::Low),
        0x05 => inserts(FieldForm::HighEnd),
        0x06 => inserts(FieldForm::HighStart),
        0x07 => inserts(FieldForm::Low),
        0x0a => {
            let load = IndexedLoad::of(fields.sa)?;
            let operands = vec![rd, indexed(fields.rs, fields.rt)];
            let read = Read::new(Op::Lx(load), IlOp::Load, Writes::First, operands);
            Some(read.accessing(il::AccessKind::Load, load.access()))
        }
        0x24 if fields.rs == 0 => {
            let op = match fields.sa {
                0x02 => Op::Dsbh,
                0x05 => Op::Dshd,
                _ => return None,
            };
            Some(Read::new(op, IlOp::Bits, Writes::First, vec![rd, rt]))
        }
        _ => None,
    }
}

/// `rs` of `dmfc0` and `dmtc0`, and of `dmfc2` and `dmtc2`.
const DMFC: u32 = 0x01;
const DMTC: u32 = 0x05;

/// The moves of a doubleword register of coprocessor 0 with a select,
/// which `rabbitizer` reads only for select 0.
fn coprocessor0(fields: &Fields) -> Option<Read> {
    let op = match fields.rs {
        DMFC => Op::Dmfc0,
        DMTC => Op::Dmtc0,
        _ => return None,
    };
    let (select, clear) = (fields.function & 0x7, fields.function & 0x38 | fields.sa);
    let operands = vec![general(fields.rt), other(format!("c0r{}", fields.rd)), decimal(select)];
    let writes = if op == Op::Dmfc0 { Writes::First } else { Writes::Nothing };
    (clear == 0).then(|| Read::new(op, il::Op::System, writes, operands))
}

/// The moves of a register of coprocessor 2, which a constant of 16 bits
/// names on Octeon.
fn coprocessor2(fields: &Fields) -> Option<Read> {
    let (op, writes) = match fields.rs {
        DMFC => (Op::Dmfc2, Writes::First),
        DMTC => (Op::Dmtc2, Writes::Nothing),
        _ => return None,
    };
    let operands = vec![general(fields.rt), hex(fields.immediate)];
    Some(Read::new(op, il::Op::System, writes, operands))
}

/// The moves of a float on a condition, and the reciprocals, which MIPS IV
/// added to coprocessor 1.
fn float_moves(fields: &Fields) -> Option<Read> {
    let format = match fields.rs {
        0x10 => Format::Single,
        0x11 => Format::Double,
        _ => return None,
    };
    let (dest, source) = (float(fields.sa), float(fields.rd));
    let select = |op, condition| {
        let operands = vec![dest.clone(), source.clone(), condition];
        Some(Read::new(op, il::Op::Select, Writes::FirstInPart, operands))
    };
    let of_one = |op| {
        let operands = vec![dest.clone(), source.clone()];
        (fields.rt == 0).then(|| Read::new(op, il::Op::Float, Writes::First, operands))
    };
    match fields.function {
        0x11 if fields.rt & 2 == 0 => {
            let op = match fields.rt & 1 {
                0 => Op::FloatMovf(format),
                _ => Op::FloatMovt(format),
            };
            select(op, other(format!("fcc{}", fields.rt >> 2)))
        }
        0x12 => select(Op::FloatMovz(format), general(fields.rt)),
        0x13 => select(Op::FloatMovn(format), general(fields.rt)),
        0x15 => of_one(Op::Recip(format)),
        0x16 => of_one(Op::Rsqrt(format)),
        _ => None,
    }
}

/// The indexed accesses and the fused multiplies of coprocessor 1.
fn float_indexed(fields: &Fields) -> Option<Read> {
    use il::Op as IlOp;
    let place = indexed(fields.rs, fields.rt);
    let accesses = |op, lifted, writes, register, kind, format| {
        let width = match format {
            Format::Single => il::Width::Bits32,
            Format::Double => il::Width::Bits64,
        };
        Read::new(op, lifted, writes, vec![register, place.clone()])
            .accessing(kind, (width, il::Extension::Zero))
    };
    let load = |format| {
        let (op, kind) = (Op::LoadIndexed(format), il::AccessKind::Load);
        (fields.rd == 0)
            .then(|| accesses(op, IlOp::Load, Writes::First, float(fields.sa), kind, format))
    };
    let store = |format| {
        let (op, kind) = (Op::StoreIndexed(format), il::AccessKind::Store);
        (fields.sa == 0)
            .then(|| accesses(op, IlOp::Store, Writes::Nothing, float(fields.rd), kind, format))
    };
    // `fd, fr, fs, ft`, as `objdump` prints them.
    let fused = |op| {
        let operands = vec![float(fields.sa), float(fields.rs), float(fields.rd), float(fields.rt)];
        Some(Read::new(op, IlOp::FloatMultiplyAdd, Writes::First, operands))
    };
    match fields.function {
        0x00 => load(Format::Single),
        0x01 => load(Format::Double),
        0x08 => store(Format::Single),
        0x09 => store(Format::Double),
        0x0f if fields.sa == 0 => {
            let operands = vec![hex(fields.rd), place];
            Some(Read::new(Op::Prefx, IlOp::System, Writes::Nothing, operands))
        }
        0x20 => fused(Op::FloatMadd(Format::Single)),
        0x21 => fused(Op::FloatMadd(Format::Double)),
        0x28 => fused(Op::FloatMsub(Format::Single)),
        0x29 => fused(Op::FloatMsub(Format::Double)),
        0x30 => fused(Op::FloatNmadd(Format::Single)),
        0x31 => fused(Op::FloatNmadd(Format::Double)),
        0x38 => fused(Op::FloatNmsub(Format::Single)),
        0x39 => fused(Op::FloatNmsub(Format::Double)),
        _ => None,
    }
}

/// `bbit0 rs, bit, target` and its kin.
fn branch_on_bit(fields: &Fields) -> Read {
    let (op, cond) = match fields.opcode {
        BBIT0 | BBIT032 => (Op::BranchBitClear, il::Cond::BitsClear),
        _ => (Op::BranchBitSet, il::Cond::BitsSet),
    };
    let more = if matches!(fields.opcode, BBIT032 | BBIT132) { 32 } else { 0 };
    let bit = fields.rt + more;
    let distance = fields.branch_distance();
    let left = register_of(fields.rs).map_or(il::Value::Const(0), il::Value::Reg);
    let guard =
        il::Guard { cond, left, right: il::Value::Const(1 << bit), width: il::Width::Bits64 };
    let operands = vec![
        general(fields.rs),
        decimal(bit),
        (il::Operand::Target(None), Expr::Relative(distance)),
    ];
    Read {
        test: Some(il::Test::Guard(guard)),
        distance: Some(distance),
        ..Read::new(op, il::Op::Branch, Writes::Nothing, operands)
    }
}

/// Read a word of MIPS64 that the other decoders refuse, or that
/// [`replaces`] what they read. `None` for a word this module does not
/// know, which leaves it unreadable.
pub(crate) fn decode(word: u32) -> Option<Word> {
    let read = read(word)?;
    let operands: Vec<String> =
        read.operands.iter().map(|(_, tree)| printed(read.op, tree)).collect();
    Some(Word { op: read.op, operands: operands.join(", "), distance: read.distance })
}

/// An operand as the assembler writes it: an indexed access as
/// `index(base)`, and any other as its tree prints.
fn printed(op: Op, tree: &Expr) -> String {
    match tree {
        Expr::Memory(address) => match address.as_ref() {
            Expr::Binary(BinaryOp::Add, base, index) => format!("{index}({base})"),
            base if matches!(op, Op::Saa | Op::Saad) => format!("({base})"),
            base @ (Expr::Const(_)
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
            | Expr::Raw(_)) => format!("0x0({base})"),
        },
        tree @ (Expr::Const(_)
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
        | Expr::Raw(_)) => tree.to_string(),
    }
}

/// Lift a word [`decode`] reads.
pub(crate) fn lift(word: u32) -> Option<il::Lifted> {
    lift_named(word).map(|named| named.lifted)
}

/// [`lift`], with the name of each operand as [`decode`] writes it.
pub(crate) fn lift_named(word: u32) -> Option<il::Named> {
    let Read { lifted, writes, operands, memory, test, .. } = read(word)?;
    let (operands, trees): (il::Operands, il::Trees) = operands.into_iter().unzip();
    let registers = |operand: &il::Operand| -> Vec<il::Reg> {
        match operand {
            il::Operand::Reg(reg) => vec![*reg],
            il::Operand::Memory { base, index, .. } => {
                base.iter().copied().chain(index.map(|(index, _)| index)).collect()
            }
            il::Operand::Zero
            | il::Operand::Const(_)
            | il::Operand::Shifted { .. }
            | il::Operand::Target(_)
            | il::Operand::RegisterList(_)
            | il::Operand::Other => Vec::new(),
        }
    };
    let unread = usize::from(writes == Writes::First);
    let reads = operands.iter().skip(unread).flat_map(registers).collect();
    let written = match writes {
        Writes::First | Writes::FirstInPart => operands.first().map(registers),
        Writes::Nothing => None,
    };
    let writes = written.into_iter().flatten().collect();
    let lifted = il::Lifted { op: lifted, reads, writes, memory, test, operands };
    Some(il::Named::of_trees(lifted, trees, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::mips::Mips32;
    use crate::arch::{Decoder as _, Insn, InsnKind};

    fn decoded(word: u32) -> Insn {
        Mips32::BIG_N64.decode(&word.to_be_bytes(), 0, 0x1_0000).expect("four bytes decode")
    }

    /// Each word as LLVM 22 reads it, for `mips64r2` and for `octeon+`, in
    /// the names this decoder gives the registers.
    #[test]
    fn the_words_of_mips64_read_as_the_assembler_writes_them() {
        for (word, text) in [
            (0x7c43_f803, "dext v1, v0, 0, 32"),
            (0x7c42_83c2, "dext v0, v0, 47, 17"),
            (0x7fc1_16c1, "dext at, s8, 27, 35"),
            (0x7d28_f806, "dins a4, a5, 32, 32"),
            (0x7f3c_bd45, "dins gp, t9, 21, 35"),
            (0x7c02_10a4, "dsbh v0, v0"),
            (0x7c02_1164, "dshd v0, v0"),
            (0x0022_113a, "drotr v0, v0, 4"),
            (0x0022_113e, "drotr v0, v0, 36"),
            (0x0062_1056, "drotrv v0, v0, v1"),
            (0x7042_1024, "dclz v0, v0"),
            (0x7c43_120a, "ldx v0, v1(v0)"),
            (0x0000_010f, "sync 4"),
            (0x4c43_0001, "ldxc1 f0, v1(v0)"),
            (0x704f_2028, "baddu a0, v0, t3"),
            (0x701f_79b3, "cins ra, zero, 38, 15"),
            (0x70a2_203b, "exts v0, a1, 32, 4"),
            (0x7140_a02a, "seq s4, a6, zero"),
            (0x7083_58ee, "seqi v1, a0, 0x163"),
            (0x71ea_7003, "dmul t2, t3, a6"),
            (0x7000_802d, "dpop s0, zero"),
            (0x7119_0018, "saa t9, (a4)"),
            (0x483b_e594, "dmfc2 k1, 0xe594"),
            (0xc8b0_94f5, "bbit0 a1, 16, $-0x1ac28"),
            (0xfadb_d5df, "bbit1 s6, 59, $-0xa880"),
        ] {
            assert_eq!(decoded(word).to_string(), text, "{word:#010x}");
        }
    }

    /// `bbit132 s6, 27` branches where bit 59 is set, and has a delay slot.
    #[test]
    fn a_branch_on_a_bit_guards_its_target() {
        let insn = decoded(0xfadb_d5df);
        assert_eq!(insn.kind, InsnKind::Branch { target: Some(0x1_0000 - 0xa880) });
        assert_eq!(Mips32::BIG_N64.delay_slots(&insn), 1);
        let lifted = Mips32::BIG_N64.lift(&insn).expect("lifts");
        let Some(il::Test::Guard(guard)) = lifted.test else { panic!("{:?}", lifted.test) };
        assert_eq!((guard.cond, guard.right), (il::Cond::BitsSet, il::Value::Const(1 << 59)));
        assert_eq!(guard.width, il::Width::Bits64);
    }

    /// An insert keeps the rest of its destination, and an extract does not.
    #[test]
    fn an_insert_reads_its_destination() {
        let reads = |word: u32| lift(word).expect("lifts").reads;
        let (v0, v1) = (il::Reg::General(2), il::Reg::General(3));
        assert!(reads(0x7c62_f807).contains(v0), "dins v0, v1, 0, 32");
        assert!(!reads(0x7c62_f803).contains(v0), "dext v0, v1, 0, 32");
        assert!(reads(0x7c62_f803).contains(v1));
    }

    /// Only MIPS64 code holds these words: MIPS32 reads none of them as
    /// this module does, so its text keeps the names of o32.
    #[test]
    fn mips32_reads_no_doubleword() {
        for word in [0x7c43_f803_u32, 0x6442_0001, 0xdc44_0000, 0xc8b0_94f5, 0x704f_2028] {
            let insn = Mips32::BIG.decode(&word.to_be_bytes(), 0, 0).expect("four bytes decode");
            let wide = decoded(word);
            assert_ne!(insn.to_string(), wide.to_string(), "{word:#010x}");
        }
        let add = 0x0109_4021_u32; // addu $8, $8, $9
        let insn = Mips32::BIG.decode(&add.to_be_bytes(), 0, 0).expect("four bytes decode");
        assert_eq!(insn.to_string(), "addu t0, t0, t1");
        assert_eq!(decoded(add).to_string(), "addu a4, a4, a5");
    }

    /// Any word reads with no panic, and a lift names each operand.
    #[test]
    fn any_word_reads_and_lifts_alike() {
        bolero::check!().with_type::<u32>().for_each(|&word| {
            let Some(read) = decode(word) else { return };
            let named = lift_named(word).expect("what reads lifts");
            assert_eq!(named.names.len(), named.lifted.operands.len(), "{:?}", read.op);
            assert!(!read.op.name().is_empty());
        });
    }
}
