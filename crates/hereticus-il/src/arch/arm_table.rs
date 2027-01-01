//! The A32 and T32 instructions that `yaxpeax-arm` 0.4 does not read, or
//! reads wrong, and that compute nothing the IL names more closely: the
//! bits that name each, and the operands it holds.
//!
//! `examples/objdump_check.rs` found them against `llvm-objdump`. In T32,
//! `mrc` read as `ldc`, `ssat` lost one from its limit, `ssub8` read as
//! `ssub16`, `crc32b` as `qadd`, and `smladx` as `smlad`. In A32, `svc`,
//! `mrc`, `dmb` and the arithmetic on bytes and halfwords did not read.

use std::sync::LazyLock;

use yaxpeax_arm::armv7::{ConditionCode, Reg, ShiftStyle};

use super::Printing;
use super::arm32::{ARM_REGISTERS, Decoded, Encoding, condition_name, condition_of, shifted};
use crate::tree::{Expr, UnaryOp};
use crate::{self as il, Op, Operand};

/// One operand of a word, by where its bits are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    /// A general register.
    Register(u32),
    /// A register that the instruction writes. `pc` in `mrc` is the flags.
    Written(u32),
    /// A register that the instruction adds to, so that it reads it too.
    AddedTo(u32),
    /// A register of a coprocessor.
    Control(u32),
    /// The number of the coprocessor.
    Coprocessor,
    /// A constant of `width` bits, plus `more`.
    Constant { shift: u32, width: u32, more: u32 },
    /// The constant in bits 19:8 and 3:0 of an exception call in A32.
    SplitConstant,
    /// An 8-bit constant rotated right by twice the 4 bits above it.
    RotatedConstant,
    /// The register at `register`, shifted by the constant of `amount`: right
    /// where the bit at `right` is set, else left.
    Shifted { register: u32, amount: Encoding, right: u32 },
    /// The fields of `cpsr` or `spsr` that `msr` writes.
    Status,
    /// What a barrier waits for.
    Barrier,
    /// `[rn, 0x10]`: a base, and the low 12 bits, added where bit 23 is set.
    Offset12,
    /// `[rn, -0x10]`: a base, and the low 8 bits, subtracted.
    Below8,
    /// `[rn, rm, lsl 2]` of A32, or of T32.
    Index(Encoding),
    /// The masks and the mode that `cps` changes.
    Processor,
}

/// An instruction: the bits that name it, and what it does.
#[derive(Clone, Copy, Debug)]
struct Row {
    name: &'static str,
    mask: u32,
    bits: u32,
    op: Op,
    operands: &'static [Field],
}

const fn row(name: &'static str, mask: u32, bits: u32, op: Op, operands: &'static [Field]) -> Row {
    Row { name, mask, bits, op, operands }
}

const fn constant(shift: u32, width: u32) -> Field {
    Field::Constant { shift, width, more: 0 }
}

/// The transfers between registers and a coprocessor. T32 encodes them as
/// A32 does, with the condition that means always.
const COPROCESSOR: &[Row] = {
    use Field::{Control, Coprocessor, Register, Written};
    const TO: &[Field] =
        &[Coprocessor, constant(21, 3), Register(12), Control(16), Control(0), constant(5, 3)];
    const FROM: &[Field] =
        &[Coprocessor, constant(21, 3), Written(12), Control(16), Control(0), constant(5, 3)];
    const PAIR_TO: &[Field] =
        &[Coprocessor, constant(4, 4), Register(12), Register(16), Control(0)];
    const PAIR_FROM: &[Field] =
        &[Coprocessor, constant(4, 4), Written(12), Written(16), Control(0)];
    const WORK: &[Field] =
        &[Coprocessor, constant(20, 4), Control(12), Control(16), Control(0), constant(5, 3)];
    &[
        row("mcr", 0x0f10_0010, 0x0e00_0010, Op::System, TO),
        row("mrc", 0x0f10_0010, 0x0e10_0010, Op::System, FROM),
        row("mcrr", 0x0ff0_0000, 0x0c40_0000, Op::System, PAIR_TO),
        row("mrrc", 0x0ff0_0000, 0x0c50_0000, Op::System, PAIR_FROM),
        row("cdp", 0x0f00_0010, 0x0e00_0000, Op::System, WORK),
    ]
};

/// The same transfers with no condition.
const COPROCESSOR_2: [&str; 5] = ["mcr2", "mrc2", "mcrr2", "mrrc2", "cdp2"];

/// The A32 words that hold a condition.
const A32: &[Row] = {
    use Field::{AddedTo, Register, RotatedConstant, Shifted, SplitConstant, Status, Written};
    const THREE: &[Field] = &[Written(12), Register(16), Register(0)];
    const SATURATE: &[Field] = &[Written(12), Register(0), Register(16)];
    const LEFT: Field = Shifted { register: 0, amount: Encoding::A32, right: 6 };
    const PRODUCT: &[Field] = &[Written(16), Register(0), Register(8)];
    const SUM: &[Field] = &[Written(16), Register(0), Register(8), Register(12)];
    const LONG: &[Field] = &[AddedTo(12), AddedTo(16), Register(0), Register(8)];
    const LIMIT: Field = Field::Constant { shift: 16, width: 5, more: 1 };
    const LIMIT_16: Field = Field::Constant { shift: 16, width: 4, more: 1 };
    &[
        row("svc", 0x0f00_0000, 0x0f00_0000, Op::System, &[constant(0, 24)]),
        row("hlt", 0x0ff0_00f0, 0x0100_0070, Op::System, &[SplitConstant]),
        row("hvc", 0x0ff0_00f0, 0x0140_0070, Op::System, &[SplitConstant]),
        row("sel", 0x0ff0_0ff0, 0x0680_0fb0, Op::Select, THREE),
        row("pkhbt", 0x0ff0_0070, 0x0680_0010, Op::Other, &[Written(12), Register(16), LEFT]),
        row("pkhtb", 0x0ff0_0070, 0x0680_0050, Op::Other, &[Written(12), Register(16), LEFT]),
        row("ssat", 0x0fe0_0030, 0x06a0_0010, Op::Other, &[Written(12), LIMIT, LEFT]),
        row("usat", 0x0fe0_0030, 0x06e0_0010, Op::Other, &[Written(12), constant(16, 5), LEFT]),
        row("ssat16", 0x0ff0_0ff0, 0x06a0_0f30, Op::Other, &[Written(12), LIMIT_16, Register(0)]),
        row(
            "usat16",
            0x0ff0_0ff0,
            0x06e0_0f30,
            Op::Other,
            &[Written(12), constant(16, 4), Register(0)],
        ),
        row("qadd", 0x0ff0_0ff0, 0x0100_0050, Op::Other, SATURATE),
        row("qsub", 0x0ff0_0ff0, 0x0120_0050, Op::Other, SATURATE),
        row("qdadd", 0x0ff0_0ff0, 0x0140_0050, Op::Other, SATURATE),
        row("qdsub", 0x0ff0_0ff0, 0x0160_0050, Op::Other, SATURATE),
        row("smuad", 0x0ff0_f0f0, 0x0700_f010, Op::MultiplyPart, PRODUCT),
        row("smuadx", 0x0ff0_f0f0, 0x0700_f030, Op::MultiplyPart, PRODUCT),
        row("smusd", 0x0ff0_f0f0, 0x0700_f050, Op::MultiplyPart, PRODUCT),
        row("smusdx", 0x0ff0_f0f0, 0x0700_f070, Op::MultiplyPart, PRODUCT),
        row("smlad", 0x0ff0_00f0, 0x0700_0010, Op::MultiplyPart, SUM),
        row("smladx", 0x0ff0_00f0, 0x0700_0030, Op::MultiplyPart, SUM),
        row("smlsd", 0x0ff0_00f0, 0x0700_0050, Op::MultiplyPart, SUM),
        row("smlsdx", 0x0ff0_00f0, 0x0700_0070, Op::MultiplyPart, SUM),
        row("smlald", 0x0ff0_00f0, 0x0740_0010, Op::MultiplyPart, LONG),
        row("smlaldx", 0x0ff0_00f0, 0x0740_0030, Op::MultiplyPart, LONG),
        row("smlsld", 0x0ff0_00f0, 0x0740_0050, Op::MultiplyPart, LONG),
        row("smlsldx", 0x0ff0_00f0, 0x0740_0070, Op::MultiplyPart, LONG),
        row("usad8", 0x0ff0_f0f0, 0x0780_f010, Op::MultiplyPart, PRODUCT),
        row("usada8", 0x0ff0_00f0, 0x0780_0010, Op::MultiplyPart, SUM),
        row("crc32b", 0x0ff0_0ff0, 0x0100_0040, Op::Other, THREE),
        row("crc32h", 0x0ff0_0ff0, 0x0120_0040, Op::Other, THREE),
        row("crc32w", 0x0ff0_0ff0, 0x0140_0040, Op::Other, THREE),
        row("crc32cb", 0x0ff0_0ff0, 0x0100_0240, Op::Other, THREE),
        row("crc32ch", 0x0ff0_0ff0, 0x0120_0240, Op::Other, THREE),
        row("crc32cw", 0x0ff0_0ff0, 0x0140_0240, Op::Other, THREE),
        row("msr", 0x0ff0_f000, 0x0320_f000, Op::System, &[Status, RotatedConstant]),
        row("msr", 0x0ff0_f000, 0x0360_f000, Op::System, &[Status, RotatedConstant]),
    ]
};

/// The A32 words that hold no condition.
const A32_ALWAYS: &[Row] = {
    use Field::{Barrier, Index, Offset12, Processor};
    const BY: Field = Index(Encoding::A32);
    &[
        row("clrex", 0xffff_ffff, 0xf57f_f01f, Op::System, &[]),
        row("dsb", 0xffff_fff0, 0xf57f_f040, Op::System, &[Barrier]),
        row("dmb", 0xffff_fff0, 0xf57f_f050, Op::System, &[Barrier]),
        row("isb", 0xffff_fff0, 0xf57f_f060, Op::System, &[Barrier]),
        row("pli", 0xff70_f000, 0xf450_f000, Op::System, &[Offset12]),
        row("pldw", 0xff70_f000, 0xf510_f000, Op::System, &[Offset12]),
        row("pld", 0xff70_f000, 0xf550_f000, Op::System, &[Offset12]),
        row("pli", 0xff70_f010, 0xf650_f000, Op::System, &[BY]),
        row("pldw", 0xff70_f010, 0xf710_f000, Op::System, &[BY]),
        row("pld", 0xff70_f010, 0xf750_f000, Op::System, &[BY]),
        row("cps", 0xffff_ffe0, 0xf102_0000, Op::System, &[Processor]),
        row("cpsie", 0xfffd_fe20, 0xf108_0000, Op::System, &[Processor]),
        row("cpsid", 0xfffd_fe20, 0xf10c_0000, Op::System, &[Processor]),
    ]
};

/// The T32 words, with the first halfword on top.
const T32: &[Row] = {
    use Field::{AddedTo, Barrier, Below8, Index, Offset12, Register, Shifted, Written};
    const THREE: &[Field] = &[Written(8), Register(16), Register(0)];
    const SATURATE: &[Field] = &[Written(8), Register(0), Register(16)];
    const PACK: &[Field] =
        &[Written(8), Register(16), Shifted { register: 0, amount: Encoding::T32, right: 5 }];
    const SUM: &[Field] = &[Written(8), Register(16), Register(0), Register(12)];
    const LONG: &[Field] = &[AddedTo(12), AddedTo(8), Register(16), Register(0)];
    const LIMIT: Field = Field::Constant { shift: 0, width: 5, more: 1 };
    const LIMIT_16: Field = Field::Constant { shift: 0, width: 4, more: 1 };
    const LIMITED: Field = Shifted { register: 16, amount: Encoding::T32, right: 21 };
    const BY: Field = Index(Encoding::T32);
    &[
        row("pkhbt", 0xfff0_8030, 0xeac0_0000, Op::Other, PACK),
        row("pkhtb", 0xfff0_8030, 0xeac0_0020, Op::Other, PACK),
        row("ssat16", 0xfff0_f0f0, 0xf320_0000, Op::Other, &[Written(8), LIMIT_16, Register(16)]),
        row(
            "usat16",
            0xfff0_f0f0,
            0xf3a0_0000,
            Op::Other,
            &[Written(8), constant(0, 4), Register(16)],
        ),
        row("ssat", 0xffd0_8020, 0xf300_0000, Op::Other, &[Written(8), LIMIT, LIMITED]),
        row("usat", 0xffd0_8020, 0xf380_0000, Op::Other, &[Written(8), constant(0, 5), LIMITED]),
        row("dsb", 0xffff_fff0, 0xf3bf_8f40, Op::System, &[Barrier]),
        row("dmb", 0xffff_fff0, 0xf3bf_8f50, Op::System, &[Barrier]),
        row("isb", 0xffff_fff0, 0xf3bf_8f60, Op::System, &[Barrier]),
        row("qadd", 0xfff0_f0f0, 0xfa80_f080, Op::Other, SATURATE),
        row("qdadd", 0xfff0_f0f0, 0xfa80_f090, Op::Other, SATURATE),
        row("qsub", 0xfff0_f0f0, 0xfa80_f0a0, Op::Other, SATURATE),
        row("qdsub", 0xfff0_f0f0, 0xfa80_f0b0, Op::Other, SATURATE),
        row("sel", 0xfff0_f0f0, 0xfaa0_f080, Op::Select, THREE),
        row("crc32b", 0xfff0_f0f0, 0xfac0_f080, Op::Other, THREE),
        row("crc32h", 0xfff0_f0f0, 0xfac0_f090, Op::Other, THREE),
        row("crc32w", 0xfff0_f0f0, 0xfac0_f0a0, Op::Other, THREE),
        row("crc32cb", 0xfff0_f0f0, 0xfad0_f080, Op::Other, THREE),
        row("crc32ch", 0xfff0_f0f0, 0xfad0_f090, Op::Other, THREE),
        row("crc32cw", 0xfff0_f0f0, 0xfad0_f0a0, Op::Other, THREE),
        // With `pc` in place of the value it adds, each has another name.
        row("smuad", 0xfff0_f0f0, 0xfb20_f000, Op::MultiplyPart, THREE),
        row("smuadx", 0xfff0_f0f0, 0xfb20_f010, Op::MultiplyPart, THREE),
        row("smusd", 0xfff0_f0f0, 0xfb40_f000, Op::MultiplyPart, THREE),
        row("smusdx", 0xfff0_f0f0, 0xfb40_f010, Op::MultiplyPart, THREE),
        row("smmul", 0xfff0_f0f0, 0xfb50_f000, Op::MultiplyPart, THREE),
        row("smmulr", 0xfff0_f0f0, 0xfb50_f010, Op::MultiplyPart, THREE),
        row("usad8", 0xfff0_f0f0, 0xfb70_f000, Op::MultiplyPart, THREE),
        row("smlad", 0xfff0_00f0, 0xfb20_0000, Op::MultiplyPart, SUM),
        row("smladx", 0xfff0_00f0, 0xfb20_0010, Op::MultiplyPart, SUM),
        row("smlsd", 0xfff0_00f0, 0xfb40_0000, Op::MultiplyPart, SUM),
        row("smlsdx", 0xfff0_00f0, 0xfb40_0010, Op::MultiplyPart, SUM),
        row("smmla", 0xfff0_00f0, 0xfb50_0000, Op::MultiplyPart, SUM),
        row("smmlar", 0xfff0_00f0, 0xfb50_0010, Op::MultiplyPart, SUM),
        row("smmls", 0xfff0_00f0, 0xfb60_0000, Op::MultiplyPart, SUM),
        row("smmlsr", 0xfff0_00f0, 0xfb60_0010, Op::MultiplyPart, SUM),
        row("usada8", 0xfff0_00f0, 0xfb70_0000, Op::MultiplyPart, SUM),
        row("smlald", 0xfff0_00f0, 0xfbc0_00c0, Op::MultiplyPart, LONG),
        row("smlaldx", 0xfff0_00f0, 0xfbc0_00d0, Op::MultiplyPart, LONG),
        row("smlsld", 0xfff0_00f0, 0xfbd0_00c0, Op::MultiplyPart, LONG),
        row("smlsldx", 0xfff0_00f0, 0xfbd0_00d0, Op::MultiplyPart, LONG),
        // A base of `pc` has one form, whose offset bit 23 adds.
        row("pld", 0xff7f_f000, 0xf81f_f000, Op::System, &[Offset12]),
        row("pli", 0xff7f_f000, 0xf91f_f000, Op::System, &[Offset12]),
        row("pld", 0xfff0_f000, 0xf890_f000, Op::System, &[Offset12]),
        row("pldw", 0xfff0_f000, 0xf8b0_f000, Op::System, &[Offset12]),
        row("pli", 0xfff0_f000, 0xf990_f000, Op::System, &[Offset12]),
        row("pld", 0xfff0_ff00, 0xf810_fc00, Op::System, &[Below8]),
        row("pldw", 0xfff0_ff00, 0xf830_fc00, Op::System, &[Below8]),
        row("pli", 0xfff0_ff00, 0xf910_fc00, Op::System, &[Below8]),
        row("pld", 0xfff0_ffc0, 0xf810_f000, Op::System, &[BY]),
        row("pldw", 0xfff0_ffc0, 0xf830_f000, Op::System, &[BY]),
        row("pli", 0xfff0_ffc0, 0xf910_f000, Op::System, &[BY]),
    ]
};

/// The arithmetic on the halfwords or the bytes of a register: what it does
/// with a sum that does not fit, then which parts it adds or subtracts.
const PARALLEL: [[&str; 6]; 6] = [
    ["sadd16", "sasx", "ssax", "ssub16", "sadd8", "ssub8"],
    ["qadd16", "qasx", "qsax", "qsub16", "qadd8", "qsub8"],
    ["shadd16", "shasx", "shsax", "shsub16", "shadd8", "shsub8"],
    ["uadd16", "uasx", "usax", "usub16", "uadd8", "usub8"],
    ["uqadd16", "uqasx", "uqsax", "uqsub16", "uqadd8", "uqsub8"],
    ["uhadd16", "uhasx", "uhsax", "uhsub16", "uhadd8", "uhsub8"],
];

/// The rows of `encoding` for [`PARALLEL`].
fn parallel(encoding: Encoding) -> impl Iterator<Item = Row> {
    use Field::{Register, Written};
    let kinds = PARALLEL.iter().enumerate();
    kinds.flat_map(move |(kind, names)| {
        names.iter().enumerate().map(move |(parts, &name)| match encoding {
            Encoding::A32 => {
                let kind = [1, 2, 3, 5, 6, 7][kind];
                let parts = [0, 1, 2, 3, 4, 7][parts];
                let bits = 0x0600_0f10 | kind << 20 | parts << 5;
                row(name, 0x0ff0_0ff0, bits, Op::Other, &[Written(12), Register(16), Register(0)])
            }
            Encoding::T32 => {
                let kind = [0, 1, 2, 4, 5, 6][kind];
                let parts = [1, 2, 6, 5, 0, 4][parts];
                let bits = 0xfa80_f000 | parts << 20 | kind << 4;
                row(name, 0xfff0_f0f0, bits, Op::Other, &[Written(8), Register(16), Register(0)])
            }
        })
    })
}

/// The bits of a word that choose its rows in a [`Table`].
const KEY_SHIFT: u32 = 20;
const KEYS: u32 = 0x100;

/// The rows that a word can match, by its bits 27:20. Most words match none,
/// and a decode asks for each word.
type Table = Vec<Vec<Row>>;

fn table(rows: impl Iterator<Item = Row>) -> Table {
    let rows: Vec<Row> = rows.collect();
    let holds = |row: &Row, key: u32| (key << KEY_SHIFT ^ row.bits) & row.mask & 0x0ff0_0000 == 0;
    (0..KEYS).map(|key| rows.iter().filter(|row| holds(row, key)).copied().collect()).collect()
}

/// The coprocessor transfers with no condition, as `mrc2`.
fn coprocessor_2() -> impl Iterator<Item = Row> {
    COPROCESSOR.iter().zip(COPROCESSOR_2).map(|(transfer, name)| Row {
        name,
        mask: transfer.mask | 0xf000_0000,
        bits: transfer.bits | 0xf000_0000,
        ..*transfer
    })
}

static A32_TABLE: LazyLock<Table> =
    LazyLock::new(|| table(A32.iter().chain(COPROCESSOR).copied().chain(parallel(Encoding::A32))));

static A32_ALWAYS_TABLE: LazyLock<Table> =
    LazyLock::new(|| table(A32_ALWAYS.iter().copied().chain(coprocessor_2())));

static T32_TABLE: LazyLock<Table> = LazyLock::new(|| {
    // `1110` on top is the condition that means always.
    let transfers = COPROCESSOR.iter().map(|transfer| Row {
        mask: transfer.mask | 0xf000_0000,
        bits: transfer.bits | 0xe000_0000,
        ..*transfer
    });
    table(
        T32.iter().copied().chain(transfers).chain(coprocessor_2()).chain(parallel(Encoding::T32)),
    )
});

/// A word that a row of this module reads.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TableWord {
    row: Row,
    word: u32,
    condition: ConditionCode,
}

impl TableWord {
    /// `word`, with the first halfword of T32 on top, where a row reads it.
    pub(crate) fn of(word: u32, encoding: Encoding) -> Option<Self> {
        let (table, condition) = match encoding {
            Encoding::T32 => (&*T32_TABLE, ConditionCode::AL),
            Encoding::A32 => match condition_of(word) {
                Some(condition) => (&*A32_TABLE, condition),
                None => (&*A32_ALWAYS_TABLE, ConditionCode::AL),
            },
        };
        let rows = &table[(word >> KEY_SHIFT & (KEYS - 1)) as usize];
        let row = *rows.iter().find(|row| word & row.mask == row.bits)?;
        let read = Self { row, word, condition };
        // Coprocessors 10 and 11 are VFP and NEON.
        let is_vector =
            row.operands.first() == Some(&Field::Coprocessor) && matches!(read.bits(8, 4), 10 | 11);
        // An `msr` that writes no field of `cpsr` is a hint, as `nop`.
        let is_hint = row.operands.first() == Some(&Field::Status)
            && read.bits(16, 4) == 0
            && read.bits(22, 1) == 0;
        (!is_vector && !is_hint).then_some(read)
    }

    fn bits(self, shift: u32, width: u32) -> u32 {
        self.word >> shift & ((1 << width) - 1)
    }

    pub(crate) fn decoded(self) -> Decoded {
        Decoded::Table { name: self.row.name, condition: self.condition }
    }

    /// The name and the operands, as the decoder prints them.
    pub(crate) fn text(self) -> (String, String) {
        let operands: Vec<String> =
            self.row.operands.iter().map(|field| self.operand(*field).text).collect();
        (format!("{}{}", self.row.name, condition_name(self.condition)), operands.join(", "))
    }

    /// The IL form, with the name of each operand where `printing` asks for
    /// them.
    pub(crate) fn named(self, printing: Printing) -> il::Named {
        let trees = match printing {
            Printing::Skip => il::Trees::new(),
            Printing::Text => self.trees(),
        };
        il::Named::of_trees(self.lift(), trees, None)
    }

    /// The tree of each operand of [`TableWord::lift`].
    fn trees(self) -> il::Trees {
        self.row.operands.iter().map(|field| self.operand(*field).tree).collect()
    }

    fn lift(self) -> il::Lifted {
        let mut lifted = il::Lifted { op: self.row.op, ..il::Lifted::default() };
        for field in self.row.operands {
            let operand = self.operand(*field);
            operand.reads.iter().for_each(|reg| lifted.reads.insert(reg));
            operand.writes.iter().for_each(|reg| lifted.writes.insert(reg));
            lifted.operands.push(operand.value);
        }
        if self.condition != ConditionCode::AL {
            lifted.reads.insert(il::Reg::Flags);
        }
        lifted
    }

    fn operand(self, field: Field) -> Read {
        let constant = |value: u32| {
            let tree = Expr::Const(il::tree::Constant::hex(value.into()));
            Read::new(format!("{value:#x}"), tree, Operand::Const(value.into()))
        };
        match field {
            Field::Register(shift) => {
                let register = self.bits(shift, 4);
                Read::register(register).reading(register)
            }
            Field::Written(shift) => match self.bits(shift, 4) {
                15 if self.row.op == Op::System => {
                    let mut read = Read::named("apsr_nzcv".to_string());
                    read.writes.insert(il::Reg::Flags);
                    read
                }
                register => Read::register(register).writing(register),
            },
            Field::AddedTo(shift) => {
                let register = self.bits(shift, 4);
                Read::register(register).reading(register).writing(register)
            }
            Field::Control(shift) => Read::named(format!("c{}", self.bits(shift, 4))),
            Field::Coprocessor => Read::named(format!("p{}", self.bits(8, 4))),
            Field::Constant { shift, width, more } => constant(self.bits(shift, width) + more),
            Field::SplitConstant => constant(self.bits(8, 12) << 4 | self.bits(0, 4)),
            Field::RotatedConstant => constant(self.bits(0, 8).rotate_right(self.bits(8, 4) * 2)),
            Field::Shifted { register, amount, right } => {
                let register = self.bits(register, 4);
                let style =
                    if self.bits(right, 1) == 1 { ShiftStyle::ASR } else { ShiftStyle::LSL };
                // A shift right by 0 encodes one by 32.
                let amount = match (style, self.shift_amount(amount)) {
                    (ShiftStyle::ASR, 0) => 32,
                    (_, amount) => amount,
                };
                Read::shifted(register, style, amount)
            }
            Field::Status => self.status(),
            Field::Barrier => {
                let name = match self.bits(0, 4) {
                    0b0001 => "oshld",
                    0b0010 => "oshst",
                    0b0011 => "osh",
                    0b0101 => "nshld",
                    0b0110 => "nshst",
                    0b0111 => "nsh",
                    0b1001 => "ishld",
                    0b1010 => "ishst",
                    0b1011 => "ish",
                    0b1101 => "ld",
                    0b1110 => "st",
                    0b1111 => "sy",
                    option => return constant(option),
                };
                // `isb` waits for everything, whatever it holds.
                let name = if self.row.name == "isb" && name != "sy" { None } else { Some(name) };
                name.map_or_else(|| constant(self.bits(0, 4)), |name| Read::named(name.into()))
            }
            Field::Offset12 => {
                let offset = i64::from(self.bits(0, 12));
                // T32 has bit 23 set in the forms that add.
                self.at_offset(if self.bits(23, 1) == 1 { offset } else { -offset })
            }
            Field::Below8 => self.at_offset(-i64::from(self.bits(0, 8))),
            Field::Index(encoding) => self.at_index(encoding),
            Field::Processor => self.processor(),
        }
    }

    fn shift_amount(self, encoding: Encoding) -> u32 {
        match encoding {
            Encoding::A32 => self.bits(7, 5),
            Encoding::T32 => self.bits(12, 3) << 2 | self.bits(6, 2),
        }
    }

    /// `cpsr_fc`, as the fields from the top: flags, status, extension and
    /// control. The flags of `cpsr` alone are the `apsr`.
    fn status(self) -> Read {
        let saved = self.bits(22, 1) == 1;
        let fields = self.bits(16, 4);
        let named: String = (0..4)
            .rev()
            .filter(|bit| fields >> bit & 1 == 1)
            .map(|bit| b"cxsf"[bit] as char)
            .collect();
        let mut read = Read::named(match (saved, fields) {
            (true, 0) => "spsr".to_string(),
            (true, _) => format!("spsr_{named}"),
            (false, 0b0100) => "apsr_g".to_string(),
            (false, 0b1000) => "apsr_nzcvq".to_string(),
            (false, 0b1100) => "apsr_nzcvqg".to_string(),
            (false, _) => format!("cpsr_{named}"),
        });
        if !saved && fields & 0b1000 != 0 {
            read.writes.insert(il::Reg::Flags);
        }
        read
    }

    /// `[rn, offset]`.
    fn at_offset(self, offset: i64) -> Read {
        let base = self.bits(16, 4);
        let name = ARM_REGISTERS[base as usize];
        let text = match offset {
            0 => format!("[{name}]"),
            _ if offset < 0 => format!("[{name}, -{:#x}]", offset.unsigned_abs()),
            _ => format!("[{name}, {offset:#x}]"),
        };
        let tree = il::memory_tree(register_tree(base), None, Some(offset));
        Read::new(text, tree, Operand::memory(Some(general(base)), Some(offset))).reading(base)
    }

    /// `[rn, rm, lsl 2]`.
    fn at_index(self, encoding: Encoding) -> Read {
        let (base, index) = (self.bits(16, 4), self.bits(0, 4));
        // T32 only adds, and only shifts left.
        let (style, amount, subtracts) = match encoding {
            Encoding::A32 => {
                let style = [ShiftStyle::LSL, ShiftStyle::LSR, ShiftStyle::ASR, ShiftStyle::ROR]
                    [self.bits(5, 2) as usize];
                let amount = match (style, self.bits(7, 5)) {
                    (ShiftStyle::LSR | ShiftStyle::ASR, 0) => 32,
                    (_, amount) => amount,
                };
                (style, amount, self.bits(23, 1) == 0)
            }
            Encoding::T32 => (ShiftStyle::LSL, self.bits(4, 2), false),
        };
        let by = match (style, amount) {
            (ShiftStyle::ROR, 0) => {
                let tree =
                    Expr::Apply(Box::new(Expr::Name("rrx".into())), vec![register_tree(index)]);
                let text = format!("{}, rrx", ARM_REGISTERS[index as usize]);
                Read::new(text, tree, Operand::Other)
            }
            _ => Read::shifted(index, style, amount),
        };
        let (sign, tree) = match subtracts {
            true => ("-", Expr::Unary(UnaryOp::Negate, Box::new(by.tree))),
            false => ("", by.tree),
        };
        let text = format!("[{}, {sign}{}]", ARM_REGISTERS[base as usize], by.text);
        let value = Operand::Memory {
            base: Some(general(base)),
            offset: None,
            index: Some((general(index), if style == ShiftStyle::LSL { amount as u8 } else { 0 })),
            update: il::Update::None,
        };
        let tree = il::memory_tree(register_tree(base), Some(tree), None);
        Read::new(text, tree, value).reading(base).reading(index)
    }

    /// `if, 0x13`: the interrupts that `cps` masks, and the mode it enters.
    fn processor(self) -> Read {
        let masks: String = [(8, 'a'), (7, 'i'), (6, 'f')]
            .into_iter()
            .filter(|&(bit, _)| self.bits(bit, 1) == 1)
            .map(|(_, name)| name)
            .collect();
        let mode = (self.bits(17, 1) == 1).then(|| format!("{:#x}", self.bits(0, 5)));
        let parts: Vec<String> =
            (!masks.is_empty()).then_some(masks).into_iter().chain(mode).collect();
        Read::named(parts.join(", "))
    }
}

/// An operand as a [`TableWord`] holds it.
struct Read {
    text: String,
    tree: Expr,
    value: Operand,
    reads: il::RegSet,
    writes: il::RegSet,
}

impl Read {
    fn new(text: String, tree: Expr, value: Operand) -> Self {
        Self { text, tree, value, reads: il::RegSet::EMPTY, writes: il::RegSet::EMPTY }
    }

    /// An operand that the IL only names.
    fn named(name: String) -> Self {
        Self::new(name.clone(), Expr::Name(name), Operand::Other)
    }

    fn register(number: u32) -> Self {
        let name = ARM_REGISTERS[number as usize].to_string();
        Self::new(name, register_tree(number), Operand::Reg(general(number)))
    }

    fn shifted(register: u32, style: ShiftStyle, amount: u32) -> Self {
        let plain = Self::register(register).reading(register);
        if amount == 0 {
            return plain;
        }
        let text = format!("{}, {style} {amount}", plain.text);
        let amount_tree = Expr::Const(il::tree::Constant::decimal(amount.into()));
        let tree = Expr::Group(Box::new(Expr::Binary(
            super::arm32::shift_operator(style),
            Box::new(plain.tree),
            Box::new(amount_tree),
        )));
        let value = shifted(Reg::from_u8(register as u8), style, amount as u8);
        Self { text, tree, value, ..plain }
    }

    fn reading(mut self, register: u32) -> Self {
        general_read(register).into_iter().for_each(|reg| self.reads.insert(reg));
        self
    }

    fn writing(mut self, register: u32) -> Self {
        general_read(register).into_iter().for_each(|reg| self.writes.insert(reg));
        self
    }
}

/// The register `number` that the IL tracks: the program counter is not one.
fn general_read(number: u32) -> Option<il::Reg> {
    super::arm32::il_reg(Reg::from_u8(number as u8))
}

fn general(number: u32) -> il::Reg {
    super::arm32::operand_general(number)
}

fn register_tree(number: u32) -> Expr {
    super::arm32::register_tree(Reg::from_u8(number as u8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::arm32::Arm32;
    use crate::arch::thumb::Thumb2;
    use crate::arch::{Decoder, Insn, InsnKind};

    fn a32(word: u32) -> (Insn, String) {
        Arm32.read(&word.to_le_bytes(), 0, 0x1000, Printing::Text).expect("four bytes")
    }

    /// A wide T32 word, its first halfword on top.
    fn t32(word: u32) -> (Insn, String) {
        let code = word.rotate_left(16).to_le_bytes();
        Thumb2.read(&code, 0, 0x1000, Printing::Text).expect("four bytes")
    }

    /// Words from `llvm-mc --triple=armv8a`.
    #[test]
    fn a32_words_read_as_encoded() {
        for (word, expected) in [
            (0xef00_0000, "svc 0x0"),
            (0xee1d_0f70, "mrc p15, 0x0, r0, c13, c0, 0x3"),
            (0xee07_0fba, "mcr p15, 0x0, r0, c7, c10, 0x5"),
            (0xee17_ff7a, "mrc p15, 0x0, apsr_nzcv, c7, c10, 0x3"),
            (0xec51_0f1e, "mrrc p15, 0x1, r0, r1, c14"),
            (0xf57f_f05b, "dmb ish"),
            (0xf57f_f04f, "dsb sy"),
            (0xf57f_f06f, "isb sy"),
            (0xf57f_f01f, "clrex "),
            (0xf10c_0080, "cpsid i"),
            (0xf102_0013, "cps 0x13"),
            (0xf5d1_f040, "pld [r1, 0x40]"),
            (0xf551_f040, "pld [r1, -0x40]"),
            (0xf7d1_f102, "pld [r1, r2, lsl 2]"),
            (0xf4d1_f040, "pli [r1, 0x40]"),
            (0xe6a7_0011, "ssat r0, 0x8, r1"),
            (0xe6e8_0251, "usat r0, 0x8, r1, asr 4"),
            (0xe682_1813, "pkhbt r1, r2, r3, lsl 16"),
            (0xe682_1053, "pkhtb r1, r2, r3, asr 32"),
            (0x1651_0ff2, "usub8ne r0, r1, r2"),
            (0xe681_0fb2, "sel r0, r1, r2"),
            (0xe102_0051, "qadd r0, r1, r2"),
            (0xe700_3231, "smladx r0, r1, r2, r3"),
            (0xe101_0042, "crc32b r0, r1, r2"),
            (0xe321_f0d3, "msr cpsr_c, 0xd3"),
            (0xe328_f4ff, "msr apsr_nzcvq, 0xff000000"),
        ] {
            assert_eq!(a32(word).1, expected, "{word:#010x}");
        }
    }

    /// Words from `llvm-mc --triple=thumbv8a`.
    #[test]
    fn t32_words_read_as_encoded() {
        for (word, expected) in [
            (0xee1d_0f70, "mrc p15, 0x0, r0, c13, c0, 0x3"),
            (0xee07_0fba, "mcr p15, 0x0, r0, c7, c10, 0x5"),
            (0xf3bf_8f5b, "dmb ish"),
            (0xf301_0007, "ssat r0, 0x8, r1"),
            (0xf3a1_1008, "usat r0, 0x8, r1, asr 4"),
            (0xfac1_f042, "usub8 r0, r1, r2"),
            (0xfac1_f002, "ssub8 r0, r1, r2"),
            (0xfad1_f002, "ssub16 r0, r1, r2"),
            (0xfb21_3012, "smladx r0, r1, r2, r3"),
            (0xfb51_f002, "smmul r0, r1, r2"),
            (0xfac1_f082, "crc32b r0, r1, r2"),
            (0xfa82_f081, "qadd r0, r1, r2"),
            (0xeac2_4103, "pkhbt r1, r2, r3, lsl 16"),
            (0xf891_f040, "pld [r1, 0x40]"),
            (0xf8b1_f040, "pldw [r1, 0x40]"),
            (0xf811_fc40, "pld [r1, -0x40]"),
            (0xf991_f040, "pli [r1, 0x40]"),
        ] {
            assert_eq!(t32(word).1, expected, "{word:#010x}");
        }
    }

    /// The hints share the bits of an `msr` that writes no field, and VFP
    /// those of coprocessors 10 and 11.
    #[test]
    fn leaves_hints_and_vfp_to_the_others() {
        assert_eq!(a32(0xe320_f000).1, "nop ");
        assert_eq!(a32(0xee00_0a10).1, "vmov s0, r0");
        assert_eq!(t32(0xee00_0a10).1, "vmov s0, r0");
    }

    #[test]
    fn a_vector_word_reads_as_no_coprocessor_work() {
        // vseleq.f32 s0, s0, s0
        assert_eq!(a32(0xfe00_0a00).0.kind, InsnKind::Unknown);
    }

    fn registers(numbers: &[u8]) -> il::RegSet {
        numbers.iter().map(|&number| il::Reg::General(number)).collect()
    }

    /// A transfer writes its register or reads it, by its direction, and one
    /// to `pc` writes the flags.
    #[test]
    fn a_transfer_moves_its_register() {
        let lifted = |word| Arm32.lift(&a32(word).0).expect("lifts");
        let read = lifted(0xee1d_0f70);
        assert_eq!(
            (read.op, read.reads, read.writes),
            (Op::System, registers(&[]), registers(&[0]))
        );
        let write = lifted(0xee07_0fba);
        assert_eq!((write.reads, write.writes), (registers(&[0]), registers(&[])));
        let flags = [il::Reg::Flags].into_iter().collect();
        assert_eq!(lifted(0xee17_ff7a).writes, flags);
    }

    #[test]
    fn a_long_sum_reads_what_it_adds_to() {
        // smlald r0, r1, r2, r3
        let lifted = Thumb2.lift(&t32(0xfbc2_01c3).0).expect("lifts");
        assert_eq!(lifted.reads, registers(&[0, 1, 2, 3]));
        assert_eq!(lifted.writes, registers(&[0, 1]));
    }

    #[test]
    fn a_condition_reads_the_flags() {
        // usub8ne r0, r1, r2
        let lifted = Arm32.lift(&a32(0x1651_0ff2).0).expect("lifts");
        assert!(lifted.reads.contains(il::Reg::Flags));
    }
}
