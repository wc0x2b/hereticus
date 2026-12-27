//! Where each symbol is.

use super::names::Names;
use super::tokens::{INDEX_BYTES, Tokens};
use super::{ALIGNMENTS, LEAST_ALIGNMENT};
use crate::words::Words;
use crate::{Position, Width};

const ADDRESSES: &str = "kallsyms_addresses";
const OFFSETS: &str = "kallsyms_offsets";
const BASE: &str = "kallsyms_relative_base";

/// The bytes of an offset, on each architecture.
const OFFSET_BYTES: usize = 4;

/// The most words that a wrong place of a 32-bit table is before the right
/// one: a table of 32 bits is aligned to 16 bytes at the most.
const MOST_WORDS_BEFORE: usize = 4;

/// One in this many symbols, at the least, is at an address of its own.
/// Zero fill, or a table of one value, is not.
const MOST_AT_ONE_ADDRESS: usize = 8;

/// The position of each symbol, and the arrays that gave them.
#[derive(Clone, Debug)]
pub(super) struct Positions {
    pub values: Vec<Position>,
    pub parts: Vec<(&'static str, usize)>,
}

/// How the offsets of a table are counted. The build sorts the symbols by
/// address, so the addresses rise in the right reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    /// From the base.
    FromBase,
    /// An offset below zero is one less than the distance down to the base,
    /// and another is an address, as each variable of a CPU has:
    /// `CONFIG_KALLSYMS_ABSOLUTE_PERCPU`.
    BelowZeroFromBase,
    /// From the entry itself.
    FromEntry,
}

/// Where the arrays of one reading of the image are.
#[derive(Clone, Copy, Debug)]
struct Place {
    offsets: usize,
    base: Option<usize>,
}

/// The places that the arrays of a table can be at, from those that are
/// known. The alignment and the count of the names leave one place for each
/// alignment, so an array with zeros after it is not read from its middle.
#[derive(Clone, Copy, Debug)]
struct Grid {
    /// The start of the token index, which is aligned as each array is.
    index: usize,
    /// The word that holds the count of the names.
    count_at: usize,
    count: usize,
    pointer: usize,
}

impl Grid {
    /// The last place at or before `at` that is aligned to `alignment`.
    fn align_down(self, at: usize, alignment: usize) -> Option<usize> {
        let past = match at.checked_sub(self.index) {
            Some(after) => after % alignment,
            None => (alignment - (self.index - at) % alignment) % alignment,
        };
        at.checked_sub(past)
    }

    /// The start of an array of `len` bytes that ends before `end`.
    fn before(self, end: usize, len: usize, alignment: usize) -> Option<usize> {
        self.align_down(end.checked_sub(len)?, alignment)
    }

    /// Where the array after the token index starts.
    fn after(self) -> usize {
        self.index + INDEX_BYTES
    }

    /// The places of offsets, and of the base after them where `encoding`
    /// has one: before the count of the names, or after the token index.
    fn offsets(self, encoding: Encoding) -> impl Iterator<Item = Place> {
        let len = self.count * OFFSET_BYTES;
        let least = match encoding {
            Encoding::FromBase | Encoding::BelowZeroFromBase => self.pointer,
            Encoding::FromEntry => OFFSET_BYTES,
        };
        let first = alignments_from(least).filter_map(move |alignment| {
            let end = self.align_down(self.count_at, alignment)?;
            let base = match encoding {
                Encoding::FromBase | Encoding::BelowZeroFromBase => {
                    Some(self.before(end, self.pointer, alignment)?)
                }
                Encoding::FromEntry => None,
            };
            Some(Place { offsets: self.before(base.unwrap_or(end), len, alignment)?, base })
        });
        // Linux 6.4 put them last, long after the alignment became that of
        // a pointer on each architecture.
        let base = self.after() + len.next_multiple_of(self.pointer);
        let last = Place {
            offsets: self.after(),
            base: match encoding {
                Encoding::FromBase | Encoding::BelowZeroFromBase => Some(base),
                Encoding::FromEntry => None,
            },
        };
        first.chain([last])
    }

    /// The places of a table of addresses.
    fn addresses(self) -> impl Iterator<Item = usize> {
        alignments_from(self.pointer)
            .filter_map(move |alignment| {
                let end = self.align_down(self.count_at, alignment)?;
                self.before(end, self.count * self.pointer, alignment)
            })
            .chain([self.after()])
    }
}

/// Each alignment of at least `least` bytes, the least first.
fn alignments_from(least: usize) -> impl Iterator<Item = usize> {
    ALIGNMENTS.into_iter().filter(move |&alignment| alignment >= least)
}

impl Positions {
    /// The positions of `names`, before the count of the names or after the
    /// token index.
    pub fn around(words: Words<'_>, tokens: &Tokens<'_>, names: &Names<'_>) -> Option<Self> {
        let grid = Grid {
            index: tokens.index,
            count_at: names.count_at,
            count: names.count,
            pointer: words.layout.width.bytes(),
        };
        let offsets = |encoding: Encoding| {
            grid.offsets(encoding)
                .find_map(|place| Self::of_offsets(words, place, names.count, encoding))
        };
        let addresses =
            || grid.addresses().find_map(|at| Self::of_addresses(words, at, names.count));
        // Addresses of 32 bits rise as offsets from their entries too, so
        // that reading comes last. Two names of one address make offsets
        // from their entries go down, so those do not pass for addresses.
        offsets(Encoding::FromBase)
            .or_else(|| offsets(Encoding::BelowZeroFromBase))
            .or_else(addresses)
            .or_else(|| offsets(Encoding::FromEntry))
    }

    fn of_offsets(
        words: Words<'_>,
        place: Place,
        count: usize,
        encoding: Encoding,
    ) -> Option<Self> {
        words.image.get(place.offsets..place.offsets + count * OFFSET_BYTES)?;
        // Most places fail at the first few offsets, so nothing is copied.
        let raw = (0..count)
            .filter_map(|index| words.word(place.offsets + index * OFFSET_BYTES))
            .map(u32::cast_signed);
        if !encoding.fits(raw.clone()) {
            return None;
        }
        let base = match place.base {
            Some(at) => Some(words.pointer(at)?),
            None => None,
        };
        let highest = raw.clone().map(|offset| encoding.distance(offset)).max()?;
        if let Some(base) = base
            && !is_base(base, highest, words.layout.width)
        {
            return None;
        }
        let from_base = |distance: u64| match base {
            Some(base) if base != 0 => Position::Address(base + distance),
            _ => Position::AfterText(distance),
        };
        let values = raw
            .enumerate()
            .map(|(index, offset)| match encoding {
                Encoding::FromEntry => {
                    let entry = (place.offsets + index * OFFSET_BYTES) as u64;
                    Position::InImage(entry.wrapping_add_signed(offset.into()))
                }
                Encoding::BelowZeroFromBase if offset >= 0 => {
                    Position::Address(encoding.distance(offset))
                }
                Encoding::FromBase | Encoding::BelowZeroFromBase => {
                    from_base(encoding.distance(offset))
                }
            })
            .collect();
        let parts = core::iter::once((OFFSETS, place.offsets))
            .chain(place.base.map(|at| (BASE, at)))
            .collect();
        Some(Self { values, parts })
    }

    fn of_addresses(words: Words<'_>, at: usize, count: usize) -> Option<Self> {
        let width = words.layout.width;
        words.image.get(at..at + count * width.bytes())?;
        let addresses = (0..count).filter_map(|index| words.pointer(at + index * width.bytes()));
        rise(addresses.clone().map(i128::from)).then(|| Self {
            values: addresses.map(Position::Address).collect(),
            parts: vec![(ADDRESSES, at)],
        })
    }
}

impl Encoding {
    /// Whether the symbols of `raw` rise in this encoding.
    fn fits<Raw: Iterator<Item = i32> + Clone>(self, raw: Raw) -> bool {
        match self {
            // A table of 32-bit addresses, read from a few words before it,
            // rises too. The first symbols of a kernel are near its base,
            // but the first address is most of the way from zero to the last.
            Self::FromBase => {
                let distances = raw.map(i32::cast_unsigned);
                let near = distances.clone().nth(MOST_WORDS_BEFORE);
                rise(distances.clone().map(i128::from))
                    && near.zip(distances.last()).is_some_and(|(near, last)| near < last / 2)
            }
            Self::BelowZeroFromBase => {
                // Each address of a variable of a CPU is below the kernel.
                let place = |offset: i32| match offset {
                    0.. => i128::from(offset),
                    _ => (1 << 64) + i128::from(!offset),
                };
                raw.clone().any(|offset| offset < 0) && rise(raw.map(place))
            }
            Self::FromEntry => rise(
                raw.enumerate()
                    .map(|(index, offset)| i128::from(offset) + (index * OFFSET_BYTES) as i128),
            ),
        }
    }

    /// The distance or the address that `offset` stands for. One that is
    /// counted from its entry has no distance from a base.
    fn distance(self, offset: i32) -> u64 {
        match (self, offset) {
            (Self::FromEntry, _) => 0,
            (Self::BelowZeroFromBase, ..0) => u64::from((!offset).cast_unsigned()),
            _ => u64::from(offset.cast_unsigned()),
        }
    }
}

/// Whether `base` can be the lowest address of a kernel that ends `highest`
/// bytes after it. Code starts at an even address of its section, and zero
/// is what a kernel that relocates itself holds.
fn is_base(base: u64, highest: u64, width: Width) -> bool {
    let top = match width {
        Width::Bits32 => u64::from(u32::MAX),
        Width::Bits64 => u64::MAX,
    };
    base.is_multiple_of(LEAST_ALIGNMENT as u64)
        && base.checked_add(highest).is_some_and(|end| end <= top)
}

/// Whether `values` never go down, and are not mostly one value.
fn rise<Values: Iterator<Item = i128> + Clone>(values: Values) -> bool {
    let steps = || values.clone().zip(values.clone().skip(1));
    steps().all(|(before, next)| next >= before)
        && steps().filter(|(before, next)| next > before).count() * MOST_AT_ONE_ADDRESS
            >= values.clone().count()
}
