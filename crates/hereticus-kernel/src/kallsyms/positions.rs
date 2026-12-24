//! Where each symbol is.

use super::names::Names;
use super::tokens::{INDEX_BYTES, Tokens};
use super::{ALIGNMENT, MOST_PADDING};
use crate::words::Words;
use crate::{Position, Width};

const ADDRESSES: &str = "kallsyms_addresses";
const OFFSETS: &str = "kallsyms_offsets";
const BASE: &str = "kallsyms_relative_base";

/// The bytes of an offset, on each architecture.
const OFFSET_BYTES: usize = 4;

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
    base: usize,
}

impl Positions {
    /// The positions of `names`, before the count of the names or after the
    /// token index.
    pub fn around(words: Words<'_>, tokens: &Tokens<'_>, names: &Names<'_>) -> Option<Self> {
        let count = names.count;
        let after = tokens.index + INDEX_BYTES;
        // The build aligns each array to a pointer. Half a pointer off, two
        // halves of zeros and an address can pass for another address.
        let is_aligned =
            |at: &usize| at.abs_diff(tokens.index).is_multiple_of(words.layout.width.bytes());
        let offsets = |encoding: Encoding| {
            Self::of_offsets_before(words, names.count_at, count, encoding, is_aligned)
                .or_else(|| Self::of_offsets_after(words, after, count, encoding))
        };
        let addresses = || {
            let len = count.checked_mul(words.layout.width.bytes())?;
            let before = paddings().filter_map(|pad| names.count_at.checked_sub(pad + len));
            before
                .chain(paddings().map(|pad| after + pad))
                .filter(is_aligned)
                .find_map(|at| Self::of_addresses(words, at, count))
        };
        // Addresses of 32 bits rise as offsets from their entries too, so
        // that reading comes last. Two names of one address make offsets
        // from their entries go down, so those do not pass for addresses.
        offsets(Encoding::FromBase)
            .or_else(|| offsets(Encoding::BelowZeroFromBase))
            .or_else(addresses)
            .or_else(|| offsets(Encoding::FromEntry))
    }

    /// Offsets, then the base where the encoding has one, then the count of
    /// the names.
    fn of_offsets_before(
        words: Words<'_>,
        count_at: usize,
        count: usize,
        encoding: Encoding,
        is_aligned: impl Fn(&usize) -> bool,
    ) -> Option<Self> {
        let base_len = match encoding {
            Encoding::FromBase | Encoding::BelowZeroFromBase => words.layout.width.bytes(),
            Encoding::FromEntry => 0,
        };
        let len = count.checked_mul(OFFSET_BYTES)?;
        paddings()
            .filter_map(|pad| count_at.checked_sub(pad + base_len))
            .filter(|base| encoding == Encoding::FromEntry || is_aligned(base))
            .flat_map(|base| {
                paddings().filter_map(move |pad| {
                    Some(Place { offsets: base.checked_sub(pad + len)?, base })
                })
            })
            .find_map(|place| Self::of_offsets(words, place, count, encoding))
    }

    /// Offsets, then the base where the encoding has one.
    fn of_offsets_after(
        words: Words<'_>,
        after: usize,
        count: usize,
        encoding: Encoding,
    ) -> Option<Self> {
        let len = count.checked_mul(OFFSET_BYTES)?;
        paddings().map(|pad| after + pad).find_map(|offsets| {
            // The base is aligned as the offsets before it are.
            let end = offsets + len;
            let to_pointer = match words.layout.width {
                Width::Bits32 => 0,
                Width::Bits64 => (end - after) % Width::Bits64.bytes(),
            };
            Self::of_offsets(words, Place { offsets, base: end + to_pointer }, count, encoding)
        })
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
        let base = match encoding {
            Encoding::FromBase | Encoding::BelowZeroFromBase => Some(words.pointer(place.base)?),
            Encoding::FromEntry => None,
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
            .chain(base.map(|_| (BASE, place.base)))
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
    /// Whether the symbols of `raw` rise in this encoding, from the base
    /// where it has one: that is the lowest address of a symbol, so the
    /// first symbol that is counted from it is at it.
    fn fits(self, raw: impl Iterator<Item = i32> + Clone) -> bool {
        match self {
            // A table of 32-bit addresses after a zero word rises too, but
            // its second value is far from zero.
            Self::FromBase => {
                let distances = raw.map(i32::cast_unsigned);
                let is_near = |highest| {
                    distances.clone().find(|&next| next > 0).is_some_and(|next| next < highest / 2)
                };
                distances.clone().next() == Some(0)
                    && rise(distances.clone().map(i128::from))
                    && distances.clone().last().is_some_and(is_near)
            }
            Self::BelowZeroFromBase => {
                // Each address of a variable of a CPU is below the kernel.
                let place = |offset: i32| match offset {
                    0.. => i128::from(offset),
                    _ => (1 << 64) + i128::from(!offset),
                };
                raw.clone().find(|&offset| offset < 0) == Some(-1) && rise(raw.map(place))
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
    base.is_multiple_of(ALIGNMENT as u64) && base.checked_add(highest).is_some_and(|end| end <= top)
}

/// Whether `values` never go down, and are not mostly one value.
fn rise(values: impl Iterator<Item = i128> + Clone) -> bool {
    let steps = || values.clone().zip(values.clone().skip(1));
    steps().all(|(before, next)| next >= before)
        && steps().filter(|(before, next)| next > before).count() * MOST_AT_ONE_ADDRESS
            >= values.clone().count()
}

/// Each distance that alignment can put between two arrays, the least first.
fn paddings() -> impl Iterator<Item = usize> {
    (0..MOST_PADDING).step_by(ALIGNMENT)
}
