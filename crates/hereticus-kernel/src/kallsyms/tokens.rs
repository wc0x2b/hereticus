//! The texts that the names are written with.

use core::ops::Range;

use super::MOST_ALIGNMENT;
use crate::words::Words;

pub(super) const TABLE: &str = "kallsyms_token_table";
pub(super) const INDEX: &str = "kallsyms_token_index";

/// One token for each value of a byte.
const TOKENS: usize = 256;

/// The bytes of the index: 16 bits for each token.
pub(super) const INDEX_BYTES: usize = TOKENS * 2;

/// The bytes of the first three starts of the index.
const FIRST_STARTS_BYTES: usize = 6;

/// The longest text of one token. The build joins two tokens at a time, and
/// a token as long as a name would be the whole of it.
const LONGEST_TOKEN: usize = 512;

/// The token table and its index.
#[derive(Clone, Debug)]
pub(super) struct Tokens<'i> {
    /// Where the texts start in the image.
    pub table: usize,
    /// Where the index starts in the image.
    pub index: usize,
    /// The text of each token. One that no name uses is empty.
    texts: Vec<&'i str>,
}

impl Tokens<'_> {
    /// The text that the tokens of `record` spell.
    pub fn expand(&self, record: &[u8]) -> String {
        record.iter().map(|&token| self.texts[usize::from(token)]).collect()
    }
}

/// Each token table of the image that its index describes, in order.
pub(super) fn all(words: Words<'_>) -> impl Iterator<Item = Tokens<'_>> {
    words
        .image
        .windows(FIRST_STARTS_BYTES)
        .enumerate()
        .filter(|(_, first)| first[..2] == [0, 0] && first[2..4] != [0, 0])
        .map(|(at, _)| at)
        .filter(move |&at| first_starts_rise(words, at))
        .filter_map(move |at| {
            let starts = starts_at(words, at)?;
            table_before(words, at, &starts)
        })
}

/// A fast test that few places pass: the second and the third text follow
/// the first, which starts at zero.
fn first_starts_rise(words: Words<'_>, at: usize) -> bool {
    let is_next = |before: u16, next: u16| {
        next.checked_sub(before).is_some_and(|len| (1..=LONGEST_TOKEN).contains(&len.into()))
    };
    matches!(
        (words.half(at + 2), words.half(at + 4)),
        (Some(second), Some(third)) if is_next(0, second) && is_next(second, third)
    )
}

/// The start of each text, as an index at `at` gives it, where they rise.
fn starts_at(words: Words<'_>, at: usize) -> Option<Vec<usize>> {
    let mut before = None;
    (0..TOKENS)
        .map(|token| {
            let start = usize::from(words.half(at + 2 * token)?);
            let follows =
                before.is_none_or(|before| start > before && start - before <= LONGEST_TOKEN);
            before = Some(start);
            follows.then_some(start)
        })
        .collect()
}

/// The table that `starts` describes, which ends just before the index at
/// `index`.
fn table_before<'i>(words: Words<'i>, index: usize, starts: &[usize]) -> Option<Tokens<'i>> {
    let image = words.image;
    let last_start = *starts.last()?;
    // The index gives no end for the last text, so its length and the
    // padding after it are open. The bytes from its end on are zero.
    let zeros =
        image[..index].iter().rev().take(MOST_ALIGNMENT + 1).take_while(|&&byte| byte == 0).count();
    if zeros == 0 {
        return None;
    }
    let text_end = index - zeros;
    let from_end = |text_len: usize, end: usize| end.checked_sub(text_len + last_start);
    let last_len =
        image[..text_end].iter().rev().take(LONGEST_TOKEN).take_while(|&&byte| byte != 0).count();
    let empty_last = (1..=zeros.min(MOST_ALIGNMENT)).filter_map(|back| from_end(0, index - back));
    let table = from_end(last_len, text_end)
        .into_iter()
        .filter(|_| zeros <= MOST_ALIGNMENT)
        .chain(empty_last)
        .find(|&table| texts_are_whole(image, table, starts))?;
    let texts = ranges(starts, last_len)
        .map(|range| {
            let bytes = &image[table + range.start..];
            let end = bytes.iter().position(|&byte| byte == 0)?;
            core::str::from_utf8(&bytes[..end]).ok()
        })
        .collect::<Option<Vec<_>>>()?;
    // A table of empty texts spells no name.
    texts.iter().any(|text| !text.is_empty()).then_some(Tokens { table, index, texts })
}

/// The bytes of each text, less its NUL, with `last_len` for the last.
fn ranges(starts: &[usize], last_len: usize) -> impl Iterator<Item = Range<usize>> + '_ {
    let ends = starts.iter().skip(1).map(|&next| next - 1);
    let last = starts.last().map(|&start| start + last_len);
    starts.iter().copied().zip(ends.chain(last)).map(|(start, end)| start..end)
}

/// Whether each text of a table at `table` is printable, and ends in a NUL
/// where the next one starts.
fn texts_are_whole(image: &[u8], table: usize, starts: &[usize]) -> bool {
    ranges(starts, 0).take(starts.len() - 1).all(|range| {
        image[table + range.start..table + range.end].iter().all(u8::is_ascii_graphic)
            && image[table + range.end] == 0
    })
}
