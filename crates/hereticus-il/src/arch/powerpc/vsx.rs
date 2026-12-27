//! The VSX instructions that `yaxpeax-power` does not read: the moves
//! between a general register and a VSX register, the work of primary
//! opcode 60, which reads and writes VSX registers alone, and the loads and
//! stores of VSX registers, with `lfiwax`, `lfiwzx` and `stfiwx` of the
//! floating point registers.
//!
//! An unread line makes the high IL forget what each register holds, so
//! one `mfvsrd r5, vs1` before a call of `fprintf`, as in `g_write` of Lua
//! for 64-bit PowerPC, left a place on the stack with no name after it,
//! and one `lfiwax f0, 0, r28` in `luaO_pushvfstring` lost the stack of
//! the whole function.

use crate as il;
use compact_str::{CompactString, format_compact};

/// The name of the work of primary opcode 60, which shows as its word.
pub const VSX_TEXT: &str = "(vsx)";

/// The primary opcode of the moves.
const PRIMARY_MOVE: u32 = 31;
/// The primary opcode of the work on VSX registers alone.
const PRIMARY_WORK: u32 = 60;
/// The primary opcode of `lxsd` and `lxssp`.
const PRIMARY_LOAD_SCALAR: u32 = 57;
/// The primary opcode of `lxv`, `stxv`, `stxsd` and `stxssp`.
const PRIMARY_DQ: u32 = 61;

/// A VSX instruction, as [`decode`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vsx {
    /// A move between a general register and a VSX register.
    Move {
        /// Which move it is.
        kind: MoveKind,
        /// The number of the general register.
        general: u8,
        /// The number of the VSX register, from 0 to 63.
        vector: u8,
    },
    /// Work on VSX registers alone, as `xsadddp` or `xscmpudp`.
    Work,
    /// A load or a store of a VSX register, or of a floating point
    /// register as an integer word.
    Access {
        /// Which access it is.
        form: AccessForm,
        /// The number of the VSX register, from 0 to 63.
        vector: u8,
        /// The general register the address starts from, where 0 reads as
        /// the value 0.
        base: u8,
        /// What the access adds to the base.
        added: Added,
    },
}

/// What an [`Vsx::Access`] adds to its base to form the address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    /// A general register, as `lxvd2x vs0, r3, r4` adds `r4`.
    Register(u8),
    /// A constant, as `lxv vs0, 0x10(r1)` adds 0x10.
    Offset(i16),
}

/// The loads and stores that [`Vsx::Access`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessForm {
    /// Loads a word into the first doubleword, with zeros above it.
    Lxsiwzx,
    /// Loads a word into the first doubleword, with its sign above it.
    Lxsiwax,
    /// Loads a doubleword into each doubleword.
    Lxvdsx,
    /// Loads a doubleword into the first doubleword.
    Lxsdx,
    /// Loads 16 bytes.
    Lxvx,
    /// Loads four words.
    Lxvw4x,
    /// Loads eight halfwords.
    Lxvh8x,
    /// Loads two doublewords.
    Lxvd2x,
    /// Loads 16 bytes in their order in memory.
    Lxvb16x,
    /// Loads a byte, with zeros above it.
    Lxsibzx,
    /// Loads a halfword, with zeros above it.
    Lxsihzx,
    /// Stores the low word of the first doubleword.
    Stxsiwx,
    /// Stores 16 bytes.
    Stxvx,
    /// Stores the first doubleword.
    Stxsdx,
    /// Stores four words.
    Stxvw4x,
    /// Stores eight halfwords.
    Stxvh8x,
    /// Stores two doublewords.
    Stxvd2x,
    /// Stores 16 bytes in their order in memory.
    Stxvb16x,
    /// Stores the low byte of the first doubleword.
    Stxsibx,
    /// Stores the low halfword of the first doubleword.
    Stxsihx,
    /// Loads a word into a floating point register, with its sign above it.
    Lfiwax,
    /// Loads a word into a floating point register, with zeros above it.
    Lfiwzx,
    /// Stores the low word of a floating point register.
    Stfiwx,
    /// Loads 16 bytes from a constant offset.
    Lxv,
    /// Stores 16 bytes at a constant offset.
    Stxv,
    /// Loads a doubleword from a constant offset.
    Lxsd,
    /// Loads a single float from a constant offset, as a double.
    Lxssp,
    /// Stores the first doubleword at a constant offset.
    Stxsd,
    /// Stores the first doubleword at a constant offset, as a single float.
    Stxssp,
}

impl AccessForm {
    /// The access of the indexed form that the extended opcode `extended`
    /// of primary opcode 31 names, as the Power ISA 3.0 gives them.
    fn indexed(extended: u32) -> Option<Self> {
        Some(match extended {
            12 => Self::Lxsiwzx,
            76 => Self::Lxsiwax,
            332 => Self::Lxvdsx,
            588 => Self::Lxsdx,
            268 => Self::Lxvx,
            780 => Self::Lxvw4x,
            812 => Self::Lxvh8x,
            844 => Self::Lxvd2x,
            876 => Self::Lxvb16x,
            781 => Self::Lxsibzx,
            813 => Self::Lxsihzx,
            140 => Self::Stxsiwx,
            396 => Self::Stxvx,
            716 => Self::Stxsdx,
            908 => Self::Stxvw4x,
            940 => Self::Stxvh8x,
            972 => Self::Stxvd2x,
            1004 => Self::Stxvb16x,
            909 => Self::Stxsibx,
            941 => Self::Stxsihx,
            855 => Self::Lfiwax,
            887 => Self::Lfiwzx,
            983 => Self::Stfiwx,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Lxsiwzx => "lxsiwzx",
            Self::Lxsiwax => "lxsiwax",
            Self::Lxvdsx => "lxvdsx",
            Self::Lxsdx => "lxsdx",
            Self::Lxvx => "lxvx",
            Self::Lxvw4x => "lxvw4x",
            Self::Lxvh8x => "lxvh8x",
            Self::Lxvd2x => "lxvd2x",
            Self::Lxvb16x => "lxvb16x",
            Self::Lxsibzx => "lxsibzx",
            Self::Lxsihzx => "lxsihzx",
            Self::Stxsiwx => "stxsiwx",
            Self::Stxvx => "stxvx",
            Self::Stxsdx => "stxsdx",
            Self::Stxvw4x => "stxvw4x",
            Self::Stxvh8x => "stxvh8x",
            Self::Stxvd2x => "stxvd2x",
            Self::Stxvb16x => "stxvb16x",
            Self::Stxsibx => "stxsibx",
            Self::Stxsihx => "stxsihx",
            Self::Lfiwax => "lfiwax",
            Self::Lfiwzx => "lfiwzx",
            Self::Stfiwx => "stfiwx",
            Self::Lxv => "lxv",
            Self::Stxv => "stxv",
            Self::Lxsd => "lxsd",
            Self::Lxssp => "lxssp",
            Self::Stxsd => "stxsd",
            Self::Stxssp => "stxssp",
        }
    }

    /// Whether it loads or stores, how wide each access is, and how a
    /// load fills the register above a narrow value.
    fn access(self) -> (il::AccessKind, il::Width, il::Extension) {
        use il::AccessKind::{Load, Store};
        use il::Extension::{Sign, Zero};
        use il::Width::{Bits8, Bits16, Bits32, Bits64, Bits128};
        match self {
            Self::Lxsibzx => (Load, Bits8, Zero),
            Self::Lxsihzx => (Load, Bits16, Zero),
            Self::Lxsiwzx | Self::Lfiwzx | Self::Lxssp => (Load, Bits32, Zero),
            Self::Lxsiwax | Self::Lfiwax => (Load, Bits32, Sign),
            Self::Lxvdsx | Self::Lxsdx | Self::Lxsd => (Load, Bits64, Zero),
            Self::Lxvx | Self::Lxvw4x | Self::Lxvh8x | Self::Lxvd2x | Self::Lxvb16x | Self::Lxv => {
                (Load, Bits128, Zero)
            }
            Self::Stxsibx => (Store, Bits8, Zero),
            Self::Stxsihx => (Store, Bits16, Zero),
            Self::Stxsiwx | Self::Stfiwx | Self::Stxssp => (Store, Bits32, Zero),
            Self::Stxsdx | Self::Stxsd => (Store, Bits64, Zero),
            Self::Stxvx
            | Self::Stxvw4x
            | Self::Stxvh8x
            | Self::Stxvd2x
            | Self::Stxvb16x
            | Self::Stxv => (Store, Bits128, Zero),
        }
    }

    /// Whether it names a floating point register, as `f0`, where the
    /// other forms name a VSX register.
    fn names_float(self) -> bool {
        match self {
            Self::Lfiwax | Self::Lfiwzx | Self::Stfiwx => true,
            Self::Lxsiwzx
            | Self::Lxsiwax
            | Self::Lxvdsx
            | Self::Lxsdx
            | Self::Lxvx
            | Self::Lxvw4x
            | Self::Lxvh8x
            | Self::Lxvd2x
            | Self::Lxvb16x
            | Self::Lxsibzx
            | Self::Lxsihzx
            | Self::Stxsiwx
            | Self::Stxvx
            | Self::Stxsdx
            | Self::Stxvw4x
            | Self::Stxvh8x
            | Self::Stxvd2x
            | Self::Stxvb16x
            | Self::Stxsibx
            | Self::Stxsihx
            | Self::Lxv
            | Self::Stxv
            | Self::Lxsd
            | Self::Lxssp
            | Self::Stxsd
            | Self::Stxssp => false,
        }
    }
}

/// Which move a [`Vsx::Move`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveKind {
    /// The first doubleword of the VSX register into the general register.
    Mfvsrd,
    /// The low word of the first doubleword, with zeros above it.
    Mfvsrwz,
    /// The second doubleword.
    Mfvsrld,
    /// The general register into the first doubleword.
    Mtvsrd,
    /// The low word of the general register, with its sign above it.
    Mtvsrwa,
    /// The low word of the general register, with zeros above it.
    Mtvsrwz,
    /// The low word of the general register into each word.
    Mtvsrws,
}

impl MoveKind {
    /// The kind of move that the extended opcode `extended` of primary
    /// opcode 31 names, as the Power ISA 3.0 gives them.
    fn of(extended: u32) -> Option<Self> {
        Some(match extended {
            51 => Self::Mfvsrd,
            115 => Self::Mfvsrwz,
            307 => Self::Mfvsrld,
            179 => Self::Mtvsrd,
            211 => Self::Mtvsrwa,
            243 => Self::Mtvsrwz,
            403 => Self::Mtvsrws,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Mfvsrd => "mfvsrd",
            Self::Mfvsrwz => "mfvsrwz",
            Self::Mfvsrld => "mfvsrld",
            Self::Mtvsrd => "mtvsrd",
            Self::Mtvsrwa => "mtvsrwa",
            Self::Mtvsrwz => "mtvsrwz",
            Self::Mtvsrws => "mtvsrws",
        }
    }

    /// Which way the move goes.
    fn direction(self) -> Direction {
        match self {
            Self::Mfvsrd | Self::Mfvsrwz | Self::Mfvsrld => Direction::ToGeneral,
            Self::Mtvsrd | Self::Mtvsrwa | Self::Mtvsrwz | Self::Mtvsrws => Direction::ToVector,
        }
    }
}

/// Which way a move goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    ToGeneral,
    ToVector,
}

/// The VSX instruction that `word` holds, or `None` where it holds none
/// that this module reads.
pub fn decode(word: u32) -> Option<Vsx> {
    match word >> 26 {
        PRIMARY_MOVE if AccessForm::indexed((word >> 1) & 0x3ff).is_some() => indexed(word),
        PRIMARY_MOVE => {
            let kind = MoveKind::of((word >> 1) & 0x3ff)?;
            // The VSX register takes its high bit from the last bit.
            let vector = ((word & 1) << 5 | (word >> 21) & 0x1f) as u8;
            let general = ((word >> 16) & 0x1f) as u8;
            // The field of a second general register is zero in each move.
            ((word >> 11) & 0x1f == 0).then_some(Vsx::Move { kind, general, vector })
        }
        PRIMARY_WORK => Some(Vsx::Work),
        PRIMARY_LOAD_SCALAR | PRIMARY_DQ => displaced(word),
        _ => None,
    }
}

/// The indexed load or store in `word` of primary opcode 31, where it
/// holds one.
fn indexed(word: u32) -> Option<Vsx> {
    let form = AccessForm::indexed((word >> 1) & 0x3ff)?;
    let register = ((word >> 21) & 0x1f) as u8;
    // A VSX register takes its high bit from the last bit, which the forms
    // of the floating point registers leave zero.
    let vector = match form.names_float() {
        true if word & 1 != 0 => return None,
        true => register,
        false => ((word & 1) as u8) << 5 | register,
    };
    let base = ((word >> 16) & 0x1f) as u8;
    let index = ((word >> 11) & 0x1f) as u8;
    Some(Vsx::Access { form, vector, base, added: Added::Register(index) })
}

/// The load or store with a constant offset in `word` of primary opcode 57
/// or 61, where it holds one. `lxv` and `stxv` hold a multiple of 16 in
/// their offset, and take the high bit of their VSX register from bit 3.
/// The others hold a multiple of 4, and name one of the vector registers,
/// VSX registers 32 to 63.
fn displaced(word: u32) -> Option<Vsx> {
    let register = ((word >> 21) & 0x1f) as u8;
    let base = ((word >> 16) & 0x1f) as u8;
    let primary = word >> 26;
    let quad = match (primary, word & 0x7) {
        (PRIMARY_DQ, 1) => Some(AccessForm::Lxv),
        (PRIMARY_DQ, 5) => Some(AccessForm::Stxv),
        _ => None,
    };
    if let Some(form) = quad {
        let vector = ((word >> 3) & 1) as u8 * 32 + register;
        let offset = (word & 0xfff0) as u16 as i16;
        return Some(Vsx::Access { form, vector, base, added: Added::Offset(offset) });
    }
    let form = match (primary, word & 0x3) {
        (PRIMARY_LOAD_SCALAR, 2) => AccessForm::Lxsd,
        (PRIMARY_LOAD_SCALAR, 3) => AccessForm::Lxssp,
        (PRIMARY_DQ, 2) => AccessForm::Stxsd,
        (PRIMARY_DQ, 3) => AccessForm::Stxssp,
        _ => return None,
    };
    let offset = (word & 0xfffc) as u16 as i16;
    Some(Vsx::Access { form, vector: 32 + register, base, added: Added::Offset(offset) })
}

impl Vsx {
    /// The name of the operation, as `mfvsrd`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Move { kind, .. } => kind.name(),
            Self::Work => VSX_TEXT,
            Self::Access { form, .. } => form.name(),
        }
    }

    /// The text of the instruction in `word`, as `mfvsrd r5, vs1`. Work
    /// shows its word, so that an edit to it still shows.
    pub fn text(self, word: u32) -> CompactString {
        match self {
            Self::Move { kind, general, vector } => match kind.direction() {
                Direction::ToGeneral => format_compact!("{} r{general}, vs{vector}", kind.name()),
                Direction::ToVector => format_compact!("{} vs{vector}, r{general}", kind.name()),
            },
            Self::Work => format_compact!("{VSX_TEXT} {word:#010x}"),
            Self::Access { form, vector, base, added } => {
                // The decoder prints a floating point register as `fr0`.
                let register = match form.names_float() {
                    true => format_compact!("fr{vector}"),
                    false => format_compact!("vs{vector}"),
                };
                // A base of `r0` reads as the value 0.
                let base = match base {
                    0 => CompactString::from("0"),
                    number => format_compact!("r{number}"),
                };
                match added {
                    Added::Register(index) => {
                        format_compact!("{} {register}, {base}, r{index}", form.name())
                    }
                    Added::Offset(offset) => {
                        let sign = if offset < 0 { "-" } else { "" };
                        let size = offset.unsigned_abs();
                        format_compact!("{} {register}, {sign}{size:#x}({base})", form.name())
                    }
                }
            }
        }
    }

    /// Whether a view shows the instruction as the code prints it: each
    /// one but a move of a whole doubleword, which the IL holds as a move.
    pub fn reads_as_printed(self) -> bool {
        !matches!(
            self,
            Self::Move { kind: MoveKind::Mfvsrd | MoveKind::Mtvsrd, .. } | Self::Access { .. }
        )
    }

    /// What the instruction does, as the IL holds it.
    ///
    /// The VSX registers 0 to 31 hold the floating point registers in their
    /// first doubleword, and 32 to 63 the vector registers, so each is the
    /// IL register of that number from 0 to 31. Work can write the
    /// condition register, as `xscmpudp cr7, f1, f2` does, and its forms
    /// put their registers in other fields, so it reads and writes each
    /// vector register and writes the flags.
    pub fn lift(self) -> il::Lifted {
        match self {
            Self::Move { kind, general, vector } => {
                let general = il::Reg::General(general);
                let vector = il::Reg::Vector(vector % 32);
                let (dest, source) = match kind.direction() {
                    Direction::ToGeneral => (general, vector),
                    Direction::ToVector => (vector, general),
                };
                il::Lifted {
                    op: il::Op::Move,
                    reads: il::RegSet::from_iter([source]),
                    writes: il::RegSet::from_iter([dest]),
                    operands: [il::Operand::Reg(dest), il::Operand::Reg(source)]
                        .into_iter()
                        .collect(),
                    ..il::Lifted::default()
                }
            }
            Self::Work => {
                let vectors = (0..32).map(il::Reg::Vector);
                il::Lifted {
                    op: il::Op::Vector,
                    reads: vectors.clone().collect(),
                    writes: vectors.chain([il::Reg::Flags]).collect(),
                    ..il::Lifted::default()
                }
            }
            Self::Access { form, vector, base, added } => {
                let (kind, width, extension) = form.access();
                let vector = il::Reg::Vector(vector % 32);
                let base = (base != 0).then(|| super::general(base));
                let (index, offset) = match added {
                    Added::Register(index) => (Some(super::general(index)), None),
                    Added::Offset(offset) => (None, Some(i64::from(offset))),
                };
                let address = il::Operand::Memory {
                    base,
                    offset,
                    index: index.map(|index| (index, 0)),
                    update: il::Update::None,
                };
                let mut reads: il::RegSet = base.into_iter().chain(index).collect();
                let mut writes = il::RegSet::EMPTY;
                let op = match kind {
                    il::AccessKind::Load => {
                        writes.insert(vector);
                        il::Op::Load
                    }
                    // No form both loads and stores.
                    il::AccessKind::Store | il::AccessKind::LoadStore => {
                        reads.insert(vector);
                        il::Op::Store
                    }
                };
                il::Lifted {
                    op,
                    reads,
                    writes,
                    memory: Some(il::MemoryAccess { kind, width: Some(width), extension }),
                    operands: [il::Operand::Reg(vector), address].into_iter().collect(),
                    ..il::Lifted::default()
                }
            }
        }
    }

    /// The operands as trees, in the order of [`Vsx::lift`].
    pub fn trees(self) -> il::Trees {
        let name = |text: String| il::tree::Expr::Name(text);
        match self {
            Self::Move { kind, general, vector } => {
                let (general, vector) = (name(format!("r{general}")), name(format!("vs{vector}")));
                match kind.direction() {
                    Direction::ToGeneral => [general, vector].into_iter().collect(),
                    Direction::ToVector => [vector, general].into_iter().collect(),
                }
            }
            Self::Work => il::Trees::new(),
            Self::Access { form, vector, base, added } => {
                let register = match form.names_float() {
                    true => name(format!("f{vector}")),
                    false => name(format!("vs{vector}")),
                };
                let base = match base {
                    0 => il::tree::Expr::Const(il::tree::Constant::decimal(0)),
                    number => name(format!("r{number}")),
                };
                let address = match added {
                    Added::Register(index) => {
                        il::memory_tree(base, Some(name(format!("r{index}"))), None)
                    }
                    Added::Offset(offset) => il::memory_tree(base, None, Some(offset.into())),
                };
                [register, address].into_iter().collect()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Encodings from `llvm-mc --triple=powerpc64le -mcpu=pwr9
    /// --show-encoding`, which spells the moves of the floating point
    /// registers as `mffprd` and `mtfprd`.
    #[rstest]
    #[case::mfvsrd(0x7c25_0066, "mfvsrd r5, vs1")]
    #[case::mfvsrd_high(0x7c25_0067, "mfvsrd r5, vs33")]
    #[case::mfvsrwz(0x7c25_00e6, "mfvsrwz r5, vs1")]
    #[case::mfvsrld(0x7c25_0266, "mfvsrld r5, vs1")]
    #[case::mtvsrd(0x7c25_0166, "mtvsrd vs1, r5")]
    #[case::mtvsrwa(0x7c25_01a6, "mtvsrwa vs1, r5")]
    #[case::mtvsrwz(0x7c25_01e6, "mtvsrwz vs1, r5")]
    #[case::mtvsrws(0x7c25_0326, "mtvsrws vs1, r5")]
    #[case::xsadddp(0xf022_1900, "(vsx) 0xf0221900")]
    #[case::stxvd2x(0x7c03_2798, "stxvd2x vs0, r3, r4")]
    #[case::stxvd2x_high(0x7c49_5799, "stxvd2x vs34, r9, r10")]
    #[case::lxvd2x(0x7c20_2698, "lxvd2x vs1, 0, r4")]
    #[case::lxvw4x(0x7ca6_3e18, "lxvw4x vs5, r6, r7")]
    #[case::lxsiwzx(0x7c03_2018, "lxsiwzx vs0, r3, r4")]
    #[case::stxsiwx(0x7c03_2118, "stxsiwx vs0, r3, r4")]
    #[case::lfiwax(0x7c00_e6ae, "lfiwax fr0, 0, r28")]
    #[case::lfiwzx(0x7c64_2eee, "lfiwzx fr3, r4, r5")]
    #[case::stxv(0xf401_0025, "stxv vs0, 0x20(r1)")]
    #[case::lxv(0xf423_fff9, "lxv vs33, -0x10(r3)")]
    #[case::lxsd(0xe441_000a, "lxsd vs34, 0x8(r1)")]
    #[case::stxsd(0xf441_000a, "stxsd vs34, 0x8(r1)")]
    #[case::stxssp(0xf7e1_ffff, "stxssp vs63, -0x4(r1)")]
    fn reads_each_vsx_instruction(#[case] word: u32, #[case] text: &str) {
        let vsx = decode(word).expect("a VSX instruction");
        assert_eq!(vsx.text(word), text);
    }

    #[rstest]
    #[case::add(0x7c63_2214)]
    #[case::other_extended_opcode(0x7c25_0068)]
    #[case::second_general_register(0x7c25_2066)]
    #[case::load(0xe8_61_00_08)]
    fn reads_no_other_word(#[case] word: u32) {
        assert_eq!(decode(word), None);
    }

    #[test]
    fn a_move_reads_and_writes_its_registers() {
        let from = decode(0x7c25_0066).expect("mfvsrd").lift();
        assert_eq!(from.op, il::Op::Move);
        assert_eq!(from.writes, il::RegSet::from_iter([il::Reg::General(5)]));
        assert_eq!(from.reads, il::RegSet::from_iter([il::Reg::Vector(1)]));
        let to = decode(0x7c25_0166).expect("mtvsrd").lift();
        assert_eq!(to.writes, il::RegSet::from_iter([il::Reg::Vector(1)]));
        assert_eq!(to.reads, il::RegSet::from_iter([il::Reg::General(5)]));
        let names: Vec<String> =
            decode(0x7c25_0166).expect("mtvsrd").trees().iter().map(ToString::to_string).collect();
        assert_eq!(names, ["vs1", "r5"]);
    }

    /// Work writes no general register and no memory, so what each general
    /// register holds stays known past it.
    #[test]
    fn work_writes_vector_registers_and_flags_alone() {
        let lifted = Vsx::Work.lift();
        assert!(lifted.writes.contains(il::Reg::Flags));
        assert!(lifted.writes.contains(il::Reg::Vector(31)));
        assert!(!lifted.writes.contains(il::Reg::General(1)));
        assert!(!lifted.reads.contains(il::Reg::General(1)));
        assert_eq!(lifted.memory, None);
    }

    /// A load writes its register and reads the registers of its address,
    /// and a store reads both, so what each general register holds stays
    /// known past it. Encodings from `llvm-mc --triple=powerpc64le
    /// -mcpu=pwr9 --show-encoding`.
    #[test]
    fn an_access_reads_its_address_and_moves_its_register() {
        let load = decode(0x7c00_e6ae).expect("lfiwax f0, 0, r28").lift();
        assert_eq!(load.op, il::Op::Load);
        assert_eq!(load.reads, il::RegSet::from_iter([il::Reg::General(28)]));
        assert_eq!(load.writes, il::RegSet::from_iter([il::Reg::Vector(0)]));
        let access = load.memory.expect("a load");
        assert_eq!(
            (access.width, access.extension),
            (Some(il::Width::Bits32), il::Extension::Sign)
        );
        let store = decode(0x7c49_5799).expect("stxvd2x vs34, r9, r10").lift();
        assert_eq!(store.op, il::Op::Store);
        let read = [il::Reg::General(9), il::Reg::General(10), il::Reg::Vector(2)];
        assert_eq!(store.reads, il::RegSet::from_iter(read));
        assert_eq!(store.writes, il::RegSet::EMPTY);
        // `stxv vs0, 0x20(r1)` stores into the frame.
        let frame = decode(0xf401_0025).expect("stxv").lift();
        assert_eq!(frame.reads, il::RegSet::from_iter([il::Reg::Stack, il::Reg::Vector(0)]));
        let names: Vec<String> =
            decode(0xf401_0025).expect("stxv").trees().iter().map(ToString::to_string).collect();
        assert_eq!(names, ["vs0", "[r1 + 0x20]"]);
        // A floating point form with the bit of a high VSX register set is
        // no instruction.
        assert_eq!(decode(0x7c00_e6af), None);
    }

    #[test]
    fn only_a_move_of_a_doubleword_reads_as_the_il() {
        assert!(!decode(0x7c25_0066).expect("mfvsrd").reads_as_printed());
        assert!(!decode(0x7c25_0166).expect("mtvsrd").reads_as_printed());
        assert!(decode(0x7c25_00e6).expect("mfvsrwz").reads_as_printed());
        assert!(Vsx::Work.reads_as_printed());
    }
}
