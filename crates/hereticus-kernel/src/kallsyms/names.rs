//! The names, their number and the markers into them.

use super::tokens::Tokens;
use super::{ALIGNMENTS, LEAST_ALIGNMENT, MOST_ALIGNMENT};
use crate::Width;
use crate::words::Words;

pub(super) const COUNT: &str = "kallsyms_num_syms";
pub(super) const NAMES: &str = "kallsyms_names";
pub(super) const MARKERS: &str = "kallsyms_markers";

/// A marker stands for this many symbols.
const SYMBOLS_IN_A_BLOCK: usize = 256;

/// The least and the most bytes of the names of one block. A name takes a
/// length and one token at the least. The longest, of 511 characters, takes
/// 513 bytes, but no block is full of those.
const BLOCK_BYTES: core::ops::RangeInclusive<u64> = 512..=65536;

/// The fewest markers that show a table: the smallest kernel has more than a
/// thousand symbols, and a shorter run is common by chance.
const FEWEST_MARKERS: usize = 4;

/// How far before the token table the markers can start. Linux 6.2 and 6.3
/// put three bytes for each symbol between them.
const MARKER_REACH: usize = 8 << 20;

/// The most runs of markers to try for one token table, which bounds the
/// work where data looks like markers all over.
const MOST_MARKER_RUNS: usize = 16;

/// The most places to read the names from for one run of markers. The count
/// before the names must fit the markers, which few places do by chance.
const MOST_NAME_STARTS: usize = 16;

/// The array of names, checked against the count and each marker.
#[derive(Clone, Debug)]
pub(super) struct Names<'i> {
    pub count_at: usize,
    pub start: usize,
    pub markers: usize,
    pub count: usize,
    bytes: &'i [u8],
}

/// An array that can be the markers.
struct Markers {
    at: usize,
    values: Vec<u64>,
}

impl<'i> Names<'i> {
    /// The names whose markers come before `tokens`.
    pub fn before(words: Words<'i>, tokens: &Tokens<'_>) -> Option<Self> {
        marker_runs(words, tokens.table)
            .take(MOST_MARKER_RUNS)
            .find_map(|markers| Self::of_markers(words, &markers))
    }

    /// The tokens of each name, in order.
    pub fn records(&self) -> impl Iterator<Item = &'i [u8]> + use<'i> {
        records(self.bytes).take(self.count)
    }

    fn of_markers(words: Words<'i>, markers: &Markers) -> Option<Self> {
        // The bytes after the last marker can read as one or two more.
        (0..=2)
            .filter_map(|extra| markers.values.len().checked_sub(extra))
            .filter(|&len| len >= FEWEST_MARKERS)
            .find_map(|len| Self::of_marker_values(words, markers.at, &markers.values[..len]))
    }

    /// The names end just before their markers, and the last marker says how
    /// far from the start the last block is. So the start is in reach of one
    /// block, and the count before it tells which place it is.
    fn of_marker_values(words: Words<'i>, markers: usize, values: &[u64]) -> Option<Self> {
        let last_block = usize::try_from(*values.last()?).ok()?;
        let latest = markers.checked_sub(last_block)?;
        let earliest = latest.saturating_sub(*BLOCK_BYTES.end() as usize + MOST_ALIGNMENT);
        let starts = (earliest..=latest)
            .rev()
            .filter(move |start| (markers - start).is_multiple_of(LEAST_ALIGNMENT));
        starts
            .flat_map(|start| counts_before(start).map(move |count_at| (start, count_at)))
            .filter_map(|(start, count_at)| {
                let count = words.word(count_at)? as usize;
                let fits = count.div_ceil(SYMBOLS_IN_A_BLOCK) == values.len();
                fits.then_some((start, count_at, count))
            })
            .take(MOST_NAME_STARTS)
            .find_map(|(start, count_at, count)| {
                let bytes = words.image.get(start..markers)?;
                markers_agree(bytes, count, values).then_some(Self {
                    count_at,
                    start,
                    markers,
                    count,
                    bytes,
                })
            })
    }
}

/// Where the low word of the count can be for names at `start`: at the start
/// of the alignment before them, or half a pointer on, as in a big-endian
/// count of 64 bits.
fn counts_before(start: usize) -> impl Iterator<Item = usize> {
    ALIGNMENTS
        .into_iter()
        .flat_map(|alignment| [alignment, alignment - LEAST_ALIGNMENT])
        .filter(|&back| back > 0)
        .filter_map(move |back| start.checked_sub(back))
}

/// Each run of numbers before `end` that rises from zero as markers do, the
/// nearest first.
fn marker_runs(words: Words<'_>, end: usize) -> impl Iterator<Item = Markers> + '_ {
    let widths: &[Width] = match words.layout.width {
        Width::Bits32 => &[Width::Bits32],
        // Linux 4.20 made them 32 bits wide on each architecture.
        Width::Bits64 => &[Width::Bits32, Width::Bits64],
    };
    let reach = end.min(MARKER_REACH);
    (LEAST_ALIGNMENT..=reach).step_by(LEAST_ALIGNMENT).flat_map(move |back| {
        let at = end - back;
        widths.iter().filter_map(move |&width| {
            let is_step = |before: u64, next: u64| {
                next.checked_sub(before).is_some_and(|step| BLOCK_BYTES.contains(&step))
            };
            let value = |index: usize| {
                let at = at + index * width.bytes();
                (at < end).then(|| words.sized(width, at)).flatten()
            };
            if value(0)? != 0 || !is_step(0, value(1)?) {
                return None;
            }
            let mut before = None;
            let values: Vec<u64> = (0..)
                .map_while(value)
                .take_while(|&next| {
                    let follows = before.is_none_or(|before| is_step(before, next));
                    before = Some(next);
                    follows
                })
                .collect();
            (values.len() >= FEWEST_MARKERS).then_some(Markers { at, values })
        })
    })
}

/// The tokens of each name in `bytes`.
///
/// One byte gives the number of tokens. From Linux 6.1 on, a name of more
/// than 127 tokens gives it in two bytes, the low seven bits first.
fn records(mut bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    const MORE: u8 = 0x80;
    core::iter::from_fn(move || {
        let (&low, rest) = bytes.split_first()?;
        let (len, rest) = match low & MORE {
            0 => (usize::from(low), rest),
            _ => {
                let (&high, rest) = rest.split_first()?;
                (usize::from(low & !MORE) | usize::from(high) << 7, rest)
            }
        };
        let (record, rest) = rest.split_at_checked(len)?;
        bytes = rest;
        // A name holds its type at the least.
        (len > 0).then_some(record)
    })
}

/// Whether `bytes`, up to the markers, hold `count` names and padding, with
/// each block where its marker says.
fn markers_agree(bytes: &[u8], count: usize, markers: &[u64]) -> bool {
    let mut records = records(bytes);
    let mut offset = 0;
    for index in 0..count {
        if index % SYMBOLS_IN_A_BLOCK == 0
            && markers.get(index / SYMBOLS_IN_A_BLOCK) != Some(&(offset as u64))
        {
            return false;
        }
        let Some(record) = records.next() else { return false };
        offset += record.len() + if record.len() < 0x80 { 1 } else { 2 };
    }
    let padding = &bytes[offset.min(bytes.len())..];
    padding.len() < MOST_ALIGNMENT && padding.iter().all(|&byte| byte == 0)
}
