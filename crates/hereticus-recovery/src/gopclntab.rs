//! Read the function ranges that the function table of a Go binary lists.
//!
//! The Go runtime walks the stack with `.gopclntab`, so the table survives
//! stripping. It lists the start of each Go function, in order.

use core::ops::Range;

use object::{Object, ObjectSection};

use crate::unwind::ByteOrder;

/// The functions that the table of Go 1.18 or later in `file` lists, sorted.
///
/// Returns nothing if `file` has no such table, or if nothing says which
/// address its offsets start from.
pub fn function_ranges(file: &object::File<'_>, order: ByteOrder) -> Vec<Range<u64>> {
    // The linker of Go 1.25 and earlier gives the table the second name in a
    // position-independent executable.
    let table = [".gopclntab", ".data.rel.ro.gopclntab"]
        .into_iter()
        .find_map(|name| file.section_by_name(name));
    let (Some(table), Some(text)) = (table, file.section_by_name(".text")) else {
        return Vec::new();
    };
    let Ok(bytes) = table.data() else { return Vec::new() };
    let module = file.section_by_name(".go.module").and_then(|section| section.data().ok());
    let module_text_start = module
        .and_then(|module| text_start_of_module(module, table.address(), file.is_64(), order));
    let text = text.address()..text.address() + text.size();
    listed_ranges(bytes, order, text, module_text_start).unwrap_or_default()
}

/// The start of the Go code that the module record of Go 1.26 and later
/// holds, if the record is that of the table at `table_address`.
///
/// It is not always the start of `.text`, because a C linker can put other
/// code first.
fn text_start_of_module(
    module: &[u8],
    table_address: u64,
    is_64: bool,
    order: ByteOrder,
) -> Option<u64> {
    /// The index of the field `text` of `runtime.moduledata`, in words.
    const TEXT_WORD: usize = 22;

    let word_len = if is_64 { 8 } else { 4 };
    let text_start = read_word(module, TEXT_WORD * word_len, word_len, order)?;
    (read_word(module, 0, word_len, order)? == table_address).then_some(text_start)
}

/// The functions that `table` lists, or `None` if one lies outside `text`.
fn listed_ranges(
    table: &[u8],
    order: ByteOrder,
    text: Range<u64>,
    module_text_start: Option<u64>,
) -> Option<Vec<Range<u64>>> {
    let offsets = function_offsets(table, order)?;
    let base = match offsets.text_start {
        0 => module_text_start?,
        stored => stored,
    };
    let end = base.checked_add(*offsets.functions.last()?)?;
    if base < text.start || end > text.end {
        return None;
    }
    let ranges = offsets
        .functions
        .windows(2)
        .filter(|pair| pair[0] < pair[1])
        .map(|pair| base + pair[0]..base + pair[1])
        .collect();
    Some(ranges)
}

/// What the table says of where the functions lie.
struct FunctionOffsets {
    /// The address that the offsets start from, which is 0 from Go 1.26 on.
    text_start: u64,
    /// The start of each function and then the end of the last one, in
    /// order.
    functions: Vec<u64>,
}

/// Read the header of the table and its list of functions.
///
/// The magic number is not checked, because garble replaces it. The offset
/// of the first subtable, which follows the header, identifies the layout.
fn function_offsets(table: &[u8], order: ByteOrder) -> Option<FunctionOffsets> {
    /// The magic number, two zero bytes, the instruction size and the
    /// pointer size.
    const PREFIX_LEN: usize = 8;
    /// The words of the header after the prefix.
    const HEADER_WORDS: usize = 8;
    /// The linker of Go 1.25 and earlier aligns each subtable to this.
    const MAX_ALIGNMENT: u64 = 32;

    let &[_, _, _, _, 0, 0, _, pointer_size] = table.first_chunk::<PREFIX_LEN>()? else {
        return None;
    };
    let word_len = match pointer_size {
        4 | 8 => usize::from(pointer_size),
        _ => return None,
    };
    let header_word =
        |index: usize| read_word(table, PREFIX_LEN + index * word_len, word_len, order);
    let function_count = usize::try_from(header_word(0)?).ok()?;
    let text_start = header_word(2)?;
    let names_offset = header_word(3)?;
    let functions_offset = usize::try_from(header_word(7)?).ok()?;
    let header_len = (PREFIX_LEN + HEADER_WORDS * word_len) as u64;
    if !(header_len..header_len + MAX_ALIGNMENT).contains(&names_offset) {
        return None;
    }

    // Each function has two words, its start and the offset of its
    // description. The end of the last function follows them.
    let list_len = function_count.checked_mul(8)?.checked_add(4)?;
    let list = table.get(functions_offset..)?.get(..list_len)?;
    let functions: Vec<u64> =
        list.chunks(8).filter_map(|entry| read_u32(entry, order)).map(u64::from).collect();
    functions.is_sorted().then_some(FunctionOffsets { text_start, functions })
}

/// The word of `word_len` bytes, 4 or 8, at `offset`.
fn read_word(bytes: &[u8], offset: usize, word_len: usize, order: ByteOrder) -> Option<u64> {
    let bytes = bytes.get(offset..)?;
    match word_len {
        4 => read_u32(bytes, order).map(u64::from),
        _ => read_u64(bytes, order),
    }
}

fn read_u32(bytes: &[u8], order: ByteOrder) -> Option<u32> {
    let bytes = *bytes.first_chunk()?;
    Some(match order {
        ByteOrder::Little => u32::from_le_bytes(bytes),
        ByteOrder::Big => u32::from_be_bytes(bytes),
    })
}

fn read_u64(bytes: &[u8], order: ByteOrder) -> Option<u64> {
    let bytes = *bytes.first_chunk()?;
    Some(match order {
        ByteOrder::Little => u64::from_le_bytes(bytes),
        ByteOrder::Big => u64::from_be_bytes(bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: Range<u64> = 0x1000..0x2000;
    const GO_1_20_MAGIC: u32 = 0xffff_fff1;

    /// A table with the given magic number, start of the code and offsets.
    fn table(
        magic: u32,
        order: ByteOrder,
        pointer_size: u8,
        text_start: u64,
        offsets: &[u32],
    ) -> Vec<u8> {
        let u32_bytes = |value: u32| match order {
            ByteOrder::Little => value.to_le_bytes(),
            ByteOrder::Big => value.to_be_bytes(),
        };
        let word_bytes = |value: u64| match (pointer_size, order) {
            (4, _) => u32_bytes(value as u32).to_vec(),
            (_, ByteOrder::Little) => value.to_le_bytes().to_vec(),
            (_, ByteOrder::Big) => value.to_be_bytes().to_vec(),
        };
        let header_len = 8 + 8 * u64::from(pointer_size);
        let function_count = offsets.len() as u64 - 1;
        let header = [
            function_count,
            0,
            text_start,
            header_len,
            header_len,
            header_len,
            header_len,
            header_len,
        ];

        let mut table = u32_bytes(magic).to_vec();
        table.extend([0, 0, 1, pointer_size]);
        table.extend(header.into_iter().flat_map(word_bytes));
        for (index, &offset) in offsets.iter().enumerate() {
            table.extend(u32_bytes(offset));
            if index + 1 < offsets.len() {
                table.extend(u32_bytes(0));
            }
        }
        table
    }

    #[rstest::rstest]
    fn reads_each_word_size_and_byte_order(
        #[values(4, 8)] pointer_size: u8,
        #[values(ByteOrder::Little, ByteOrder::Big)] order: ByteOrder,
        #[values(GO_1_20_MAGIC, 0xd7a4_ab67)] magic: u32,
    ) {
        let table = table(magic, order, pointer_size, 0x1100, &[0, 0x20, 0x20, 0x50]);
        assert_eq!(
            listed_ranges(&table, order, TEXT, None),
            Some(vec![0x1100..0x1120, 0x1120..0x1150])
        );
    }

    #[test]
    fn the_module_gives_the_start_that_the_table_leaves_out() {
        let table = table(GO_1_20_MAGIC, ByteOrder::Little, 8, 0, &[0, 0x20, 0x30]);
        let ranges = |start| listed_ranges(&table, ByteOrder::Little, TEXT, start);
        assert_eq!(ranges(Some(0x1140)), Some(vec![0x1140..0x1160, 0x1160..0x1170]));
        assert_eq!(ranges(None), None);
    }

    #[rstest::rstest]
    fn the_module_must_be_that_of_the_table(#[values(true, false)] is_64: bool) {
        let words = (0..24).map(|index| match index {
            0 => 0x5000_u64,
            22 => 0x1140,
            _ => 0,
        });
        let module: Vec<u8> = match is_64 {
            true => words.flat_map(u64::to_le_bytes).collect(),
            false => words.flat_map(|word| (word as u32).to_le_bytes()).collect(),
        };
        let start = |address| text_start_of_module(&module, address, is_64, ByteOrder::Little);
        assert_eq!(start(0x5000), Some(0x1140));
        assert_eq!(start(0x5008), None);
    }

    #[rstest::rstest]
    #[case::before_the_text(0xff0, &[0, 0x20])]
    #[case::past_the_text(0x1100, &[0, 0xf01])]
    #[case::out_of_order(0x1000, &[0, 0x40, 0x20])]
    fn an_impossible_table_lists_nothing(#[case] text_start: u64, #[case] offsets: &[u32]) {
        let table = table(GO_1_20_MAGIC, ByteOrder::Little, 8, text_start, offsets);
        assert_eq!(listed_ranges(&table, ByteOrder::Little, TEXT, None), None);
    }

    #[rstest::rstest]
    #[case::go_1_26(0x48, true)]
    #[case::go_1_25(0x60, true)]
    #[case::header_of_go_1_16(0x40, false)]
    #[case::too_far(0x68, false)]
    fn the_first_subtable_follows_the_header(#[case] names_offset: u8, #[case] is_read: bool) {
        let mut table = table(GO_1_20_MAGIC, ByteOrder::Little, 8, 0x1000, &[0, 0x20]);
        table[8 + 3 * 8] = names_offset;
        assert_eq!(listed_ranges(&table, ByteOrder::Little, TEXT, None).is_some(), is_read);
    }

    #[test]
    fn a_table_cut_short_lists_nothing() {
        let table = table(GO_1_20_MAGIC, ByteOrder::Little, 8, 0x1000, &[0, 0x20]);
        for len in 0..table.len() {
            assert_eq!(listed_ranges(&table[..len], ByteOrder::Little, TEXT, None), None);
        }
    }

    #[test]
    fn any_bytes_are_read_without_a_panic() {
        bolero::check!().with_type::<(Vec<u8>, u64, bool)>().for_each(
            |(bytes, start, is_little)| {
                let order = if *is_little { ByteOrder::Little } else { ByteOrder::Big };
                let _ = text_start_of_module(bytes, 0, *is_little, order);
                for range in listed_ranges(bytes, order, TEXT, Some(*start)).into_iter().flatten() {
                    assert!(TEXT.start <= range.start && range.end <= TEXT.end);
                }
            },
        );
    }
}
