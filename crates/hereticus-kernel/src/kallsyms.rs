//! The table of every symbol, as `/proc/kallsyms` shows it.
//!
//! The build writes the table as arrays, which lie close together:
//!
//! | Array | Holds |
//! |---|---|
//! | `kallsyms_num_syms` | the number of symbols |
//! | `kallsyms_names` | for each symbol, a length and that many tokens |
//! | `kallsyms_markers` | the offset in `names` of each 256th symbol |
//! | `kallsyms_token_table` | the text of the 256 tokens, each ended by a NUL |
//! | `kallsyms_token_index` | the offset in `token_table` of each token |
//! | `kallsyms_addresses` or `kallsyms_offsets` | where each symbol is |
//! | `kallsyms_relative_base` | what the offsets are counted from |
//!
//! No array has a mark that says what it is, but each describes another one.
//! The search starts at the token index, which must describe the text before
//! it, and goes on from array to array. A false table fails one of these
//! checks. Nothing here reads the version of the kernel, so a kernel with
//! the arrays of another version reads too.
//!
//! Before Linux 6.4 the positions come first, and after it they come last.
//! Linux 6.2 added `kallsyms_seqs_of_names`, which this skips.

mod names;
mod positions;
#[cfg(test)]
mod tests;
mod tokens;

use crate::words::Words;
use crate::{FindError, Layout, Symbol, Table};
use names::Names;
use positions::Positions;
use tokens::Tokens;

/// What the arrays of a table can be aligned to, the least first.
///
/// The build aligns each array of a table alike, to a pointer. Before Linux
/// 4.20 it wrote `.align 8` for one of 64 bits and `.align 4` for one of 32,
/// which an assembler for ARM, MIPS or PowerPC reads as a power of two: 256
/// and 16 bytes. The image itself can start at any byte of a file, so only
/// the distance between two arrays tells.
const ALIGNMENTS: [usize; 4] = [LEAST_ALIGNMENT, 8, 16, MOST_ALIGNMENT];
const LEAST_ALIGNMENT: usize = 4;
const MOST_ALIGNMENT: usize = 256;

/// The most token tables to follow. A kernel holds one, and this bounds the
/// work on an image that is made to hold many.
const MOST_TOKEN_TABLES: usize = 16;

/// Find and read the kallsyms of `image`, a kernel that is not compressed.
///
/// The positions are what the table holds:
///
/// - A table of addresses, or of offsets with a base, gives
///   [`Position::Address`](crate::Position::Address).
/// - The offsets are counted from the lowest symbol of the build, which can
///   be one that the table leaves out, so the first offset can be above zero.
/// - Where the base is zero, the kernel writes it when it relocates itself,
///   so the offsets give [`Position::AfterText`](crate::Position::AfterText).
///   The lowest symbol is `_text` or the start of the section that holds it.
/// - Where each offset is counted from its own entry, it gives
///   [`Position::InImage`](crate::Position::InImage). In an ELF file, this
///   is an offset in the segment that holds the table, continued past its
///   ends. Add the address that `parts` of the table load at, less their
///   offset, to get an address. The value wraps below zero for a symbol
///   before the start of the image.
pub fn find(image: &[u8], layout: Layout) -> Result<Table, FindError> {
    let words = Words { image, layout };
    let mut nearest = FindError::Absent;
    for tokens in tokens::all(words).take(MOST_TOKEN_TABLES) {
        let Some(names) = Names::before(words, &tokens) else {
            if nearest == FindError::Absent {
                nearest = FindError::Incomplete { part: tokens::TABLE, offset: tokens.table };
            }
            continue;
        };
        match Positions::around(words, &tokens, &names) {
            Some(positions) => return Ok(table_of(&tokens, &names, positions)),
            None => nearest = FindError::Incomplete { part: names::NAMES, offset: names.start },
        }
    }
    Err(nearest)
}

fn table_of(tokens: &Tokens<'_>, names: &Names<'_>, positions: Positions) -> Table {
    let symbols = names
        .records()
        .zip(positions.values)
        .map(|(record, position)| {
            let mut text = tokens.expand(record);
            // The type leads the name, as in `Tkmalloc`.
            let letter = (!text.is_empty()).then(|| text.remove(0));
            Symbol { position, letter, name: text }
        })
        .collect();
    let mut parts = vec![
        (names::COUNT, names.count_at),
        (names::NAMES, names.start),
        (names::MARKERS, names.markers),
        (tokens::TABLE, tokens.table),
        (tokens::INDEX, tokens.index),
    ];
    parts.extend(positions.parts);
    parts.sort_by_key(|&(_, offset)| offset);
    Table { symbols, parts, base: None }
}
