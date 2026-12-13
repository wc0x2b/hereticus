//! The VSX instructions that `yaxpeax-power` does not read: the moves
//! between a general register and a VSX register, and the work of primary
//! opcode 60, which reads and writes VSX registers alone.
//!
//! An unread line makes the high IL forget what each register holds, so
//! one `mfvsrd r5, vs1` before a call of `fprintf`, as in `g_write` of Lua
//! for 64-bit PowerPC, left a place on the stack with no name after it.
//! The loads and stores of VSX registers stay unread.

use crate as il;
use compact_str::{CompactString, format_compact};

/// The name of the work of primary opcode 60, which shows as its word.
pub const VSX_TEXT: &str = "(vsx)";

/// The primary opcode of the moves.
const PRIMARY_MOVE: u32 = 31;
/// The primary opcode of the work on VSX registers alone.
const PRIMARY_WORK: u32 = 60;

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
        PRIMARY_MOVE => {
            let kind = MoveKind::of((word >> 1) & 0x3ff)?;
            // The VSX register takes its high bit from the last bit.
            let vector = ((word & 1) << 5 | (word >> 21) & 0x1f) as u8;
            let general = ((word >> 16) & 0x1f) as u8;
            // The field of a second general register is zero in each move.
            ((word >> 11) & 0x1f == 0).then_some(Vsx::Move { kind, general, vector })
        }
        PRIMARY_WORK => Some(Vsx::Work),
        _ => None,
    }
}

impl Vsx {
    /// The name of the operation, as `mfvsrd`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Move { kind, .. } => kind.name(),
            Self::Work => VSX_TEXT,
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
        }
    }

    /// Whether a view shows the instruction as the code prints it: each
    /// one but a move of a whole doubleword, which the IL holds as a move.
    pub fn reads_as_printed(self) -> bool {
        !matches!(self, Self::Move { kind: MoveKind::Mfvsrd | MoveKind::Mtvsrd, .. })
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

    #[test]
    fn only_a_move_of_a_doubleword_reads_as_the_il() {
        assert!(!decode(0x7c25_0066).expect("mfvsrd").reads_as_printed());
        assert!(!decode(0x7c25_0166).expect("mtvsrd").reads_as_printed());
        assert!(decode(0x7c25_00e6).expect("mfvsrwz").reads_as_printed());
        assert!(Vsx::Work.reads_as_printed());
    }
}
