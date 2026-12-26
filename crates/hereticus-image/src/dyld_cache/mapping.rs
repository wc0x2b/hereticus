//! The mapped regions of a cache, and the pointers in them.
//!
//! A cache slides as a whole, so the loader must find each pointer in it. The
//! builder links the pointers of a page into a chain: each one keeps, in
//! bits that no address uses, how far on the next one is. Read as it is
//! stored, such a word is no address.

use core::ops::Range;

use object::Endianness;
use object::macho;
use object::read::macho::DyldCacheSlideInfo;

use super::CacheError;

/// Header fields up to `mapping_with_slide_count` are there where the
/// mappings start at this offset or later.
const HEADER_WITH_SLIDE_MAPPINGS: u32 =
    core::mem::offset_of!(macho::DyldCacheHeader<Endianness>, dylibs_pbl_state_array_addr_unused)
        as u32;

/// One region of a cache file, as the loader maps it.
pub(super) struct Mapping<'data> {
    pub(super) address: u64,
    pub(super) bytes: &'data [u8],
    chain: Chain<'data>,
}

/// How a mapping links its pointers.
#[derive(Clone, Copy)]
enum Chain<'data> {
    /// No pointer, or none that needs a change: each word is as it reads.
    Plain,
    /// The bits of `delta_mask` hold the distance, in words of four bytes.
    /// Caches of x86-64 and arm64 use it.
    V2 {
        page_size: u64,
        starts: &'data [object::U16<Endianness>],
        extras: &'data [object::U16<Endianness>],
        delta_mask: u64,
        value_add: u64,
    },
    /// Pointers that can be signed, as arm64e has them.
    V3 { page_size: u64, starts: &'data [object::U16<Endianness>], auth_value_add: u64 },
    /// As V3, with an offset from the start of the cache in every pointer.
    V5 { page_size: u64, starts: &'data [object::U16<Endianness>], value_add: u64 },
}

/// A pointer of a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Link {
    /// The address it holds once loaded.
    target: u64,
    /// The bytes to the next pointer, zero at the end of the chain.
    next: u64,
}

impl Chain<'_> {
    /// Read `raw`, a pointer as the file stores it.
    fn link(self, raw: u64) -> Link {
        match self {
            Self::Plain => Link { target: raw, next: 0 },
            Self::V2 { delta_mask, value_add, .. } => {
                let value = raw & !delta_mask;
                Link {
                    target: if value == 0 { 0 } else { value.wrapping_add(value_add) },
                    next: ((raw & delta_mask) >> delta_mask.trailing_zeros().min(63))
                        .saturating_mul(4),
                }
            }
            Self::V3 { auth_value_add, .. } => {
                let pointer = macho::DyldCacheSlidePointer3(raw);
                let target = if pointer.is_auth() {
                    pointer.runtime_offset().wrapping_add(auth_value_add)
                } else {
                    pointer.target() | pointer.high8() << 56
                };
                Link { target, next: pointer.next() * 8 }
            }
            Self::V5 { value_add, .. } => {
                let pointer = macho::DyldCacheSlidePointer5(raw);
                let value = pointer.runtime_offset().wrapping_add(value_add);
                let target = if pointer.is_auth() { value } else { value | pointer.high8() << 56 };
                Link { target, next: pointer.next() * 8 }
            }
        }
    }

    fn page_size(self) -> Option<u64> {
        match self {
            Self::Plain => None,
            Self::V2 { page_size, .. }
            | Self::V3 { page_size, .. }
            | Self::V5 { page_size, .. } => (page_size != 0).then_some(page_size),
        }
    }

    /// Where the chains of the page `index` start, as offsets in the page.
    fn starts_in(self, index: usize) -> Vec<u64> {
        let at = |list: &[object::U16<Endianness>], index: usize| {
            list.get(index).map(|start| start.get(Endianness::Little))
        };
        match self {
            Self::Plain => Vec::new(),
            Self::V3 { starts, .. } | Self::V5 { starts, .. } => at(starts, index)
                .filter(|&start| start != macho::DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE)
                .map(u64::from)
                .into_iter()
                .collect(),
            Self::V2 { starts, extras, .. } => {
                let offset =
                    |start: u16| u64::from(start & !macho::DYLD_CACHE_SLIDE_PAGE_ATTRS) * 4;
                let Some(start) = at(starts, index) else { return Vec::new() };
                if start & macho::DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE != 0 {
                    return Vec::new();
                }
                if start & macho::DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA == 0 {
                    return vec![offset(start)];
                }
                // More than one chain: a run of starts, the last one marked.
                let first = usize::from(start & !macho::DYLD_CACHE_SLIDE_PAGE_ATTRS);
                let mut chains = Vec::new();
                for extra in extras.get(first..).unwrap_or_default() {
                    let extra = extra.get(Endianness::Little);
                    chains.push(offset(extra));
                    if extra & macho::DYLD_CACHE_SLIDE_PAGE_ATTR_END != 0 {
                        break;
                    }
                }
                chains
            }
        }
    }
}

impl<'data> Mapping<'data> {
    /// The mappings of one file of a cache.
    pub(super) fn all_of(file: &'data [u8]) -> Result<Vec<Self>, CacheError> {
        let endian = Endianness::Little;
        let header = macho::DyldCacheHeader::<Endianness>::parse(file)?;
        let with_slide = header.mapping_offset.get(endian) >= HEADER_WITH_SLIDE_MAPPINGS
            && header.mapping_with_slide_count.get(endian) != 0;
        let infos: Vec<macho::DyldCacheMappingAndSlideInfo<Endianness>> = if with_slide {
            table(
                file,
                header.mapping_with_slide_offset.get(endian),
                header.mapping_with_slide_count.get(endian),
            )?
            .to_vec()
        } else {
            let plain: &[macho::DyldCacheMappingInfo<Endianness>] =
                table(file, header.mapping_offset.get(endian), header.mapping_count.get(endian))?;
            plain
                .iter()
                .enumerate()
                .map(|(index, info)| with_old_slide(header, index, info))
                .collect()
        };
        infos
            .iter()
            .map(|info| {
                let start = usize::try_from(info.file_offset.get(endian));
                let size = usize::try_from(info.size.get(endian));
                let bytes = start
                    .ok()
                    .zip(size.ok())
                    .and_then(|(start, size)| file.get(start..start.checked_add(size)?))
                    .ok_or(CacheError::BadFile("a mapping is outside its file"))?;
                let chain = Chain::of(info, file)?;
                Ok(Self { address: info.address.get(endian), bytes, chain })
            })
            .collect()
    }

    /// The addresses the mapping fills.
    pub(super) fn range(&self) -> Range<u64> {
        self.address..self.address.saturating_add(self.bytes.len() as u64)
    }

    /// The bytes from `address` to the end of the mapping.
    pub(super) fn bytes_at(&self, address: u64) -> Option<&'data [u8]> {
        let offset = usize::try_from(address.checked_sub(self.address)?).ok()?;
        self.bytes.get(offset..).filter(|rest| !rest.is_empty())
    }

    /// The address that the pointer at `address` holds once loaded.
    pub(super) fn pointer_at(&self, address: u64) -> Option<u64> {
        let raw = self.bytes_at(address)?.first_chunk()?;
        Some(self.chain.link(u64::from_le_bytes(*raw)).target)
    }

    /// Each pointer in `range`, by its address, with the address it holds
    /// once loaded.
    pub(super) fn pointers_in(&self, range: Range<u64>) -> impl Iterator<Item = (u64, u64)> + '_ {
        let start = range.start.saturating_sub(self.address);
        let end = range.end.saturating_sub(self.address).min(self.bytes.len() as u64);
        let pages = match self.chain.page_size() {
            Some(size) if start < end => start / size..end.div_ceil(size),
            _ => 0..0,
        };
        let size = self.chain.page_size().unwrap_or(1);
        pages
            .flat_map(move |page| {
                let starts = self.chain.starts_in(usize::try_from(page).unwrap_or(usize::MAX));
                starts.into_iter().flat_map(move |first| self.chain_from(page * size, first, size))
            })
            .map(|(offset, target)| (self.address + offset, target))
            .filter(move |(address, _)| range.contains(address))
    }

    /// The pointers of the chain that starts `first` bytes into the page at
    /// `page`. A chain never leaves its page, so a hostile one ends too.
    fn chain_from(
        &self,
        page: u64,
        first: u64,
        size: u64,
    ) -> impl Iterator<Item = (u64, u64)> + '_ {
        let mut next = Some(first);
        core::iter::from_fn(move || {
            let at = next.filter(|&at| at < size)?;
            let offset = usize::try_from(page.checked_add(at)?).ok()?;
            let raw = self.bytes.get(offset..)?.first_chunk()?;
            let link = self.chain.link(u64::from_le_bytes(*raw));
            next = (link.next != 0).then(|| at.saturating_add(link.next));
            Some((offset as u64, link.target))
        })
    }
}

impl<'data> Chain<'data> {
    fn of(
        info: &macho::DyldCacheMappingAndSlideInfo<Endianness>,
        file: &'data [u8],
    ) -> Result<Self, CacheError> {
        let endian = Endianness::Little;
        Ok(match info.slide(endian, file)? {
            DyldCacheSlideInfo::V2 { slide, page_starts, page_extras } => Self::V2 {
                page_size: slide.page_size.get(endian).into(),
                starts: page_starts,
                extras: page_extras,
                delta_mask: slide.delta_mask.get(endian),
                value_add: slide.value_add.get(endian),
            },
            DyldCacheSlideInfo::V3 { slide, page_starts } => Self::V3 {
                page_size: slide.page_size.get(endian).into(),
                starts: page_starts,
                auth_value_add: slide.auth_value_add.get(endian),
            },
            DyldCacheSlideInfo::V5 { slide, page_starts } => Self::V5 {
                page_size: slide.page_size.get(endian).into(),
                starts: page_starts,
                value_add: slide.value_add.get(endian),
            },
            _ => Self::Plain,
        })
    }
}

/// A mapping of a cache before macOS 11 and iOS 14, whose header holds the
/// one slide info there is, for the second mapping, the data.
fn with_old_slide(
    header: &macho::DyldCacheHeader<Endianness>,
    index: usize,
    info: &macho::DyldCacheMappingInfo<Endianness>,
) -> macho::DyldCacheMappingAndSlideInfo<Endianness> {
    const DATA: usize = 1;
    let endian = Endianness::Little;
    let zero = object::U64::new(endian, 0);
    let (offset, size) = match index {
        DATA => (header.slide_info_offset_unused, header.slide_info_size_unused),
        _ => (zero, zero),
    };
    macho::DyldCacheMappingAndSlideInfo {
        address: info.address,
        size: info.size,
        file_offset: info.file_offset,
        slide_info_file_offset: offset,
        slide_info_file_size: size,
        flags: object::U64::new(endian, macho::DyldCacheMappingFlags(0)),
        max_prot: info.max_prot,
        init_prot: info.init_prot,
    }
}

/// The `count` records of a table at `offset` of `file`.
pub(super) fn table<T: object::pod::Pod>(
    file: &[u8],
    offset: u32,
    count: u32,
) -> Result<&[T], CacheError> {
    let rest = usize::try_from(offset).ok().and_then(|offset| file.get(offset..));
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    rest.and_then(|rest| object::pod::slice_from_bytes(rest, count).ok())
        .map(|(records, _)| records)
        .ok_or(CacheError::BadFile("a table is outside its file"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn halves(values: &[u16]) -> Vec<object::U16<Endianness>> {
        values.iter().map(|&value| object::U16::new(Endianness::Little, value)).collect()
    }

    fn page(words: &[(usize, u64)], size: usize) -> Vec<u8> {
        let mut bytes = vec![0; size];
        for &(at, word) in words {
            bytes[at..at + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn a_signed_pointer_and_a_plain_one_make_one_chain() {
        let starts = halves(&[8, 0xffff]);
        // At 8 a plain pointer to 0x1_8000_4000 with the next 16 bytes on, at
        // 24 a signed one at 0x5000 from the start of the cache.
        let bytes = page(&[(8, 2 << 51 | 0x1_8000_4000), (24, 1 << 63 | 0x5000)], 0x200);
        let chain = Chain::V3 { page_size: 0x100, starts: &starts, auth_value_add: 0x1_8000_0000 };
        let mapping = Mapping { address: 0x1000, bytes: &bytes, chain };
        let all: Vec<_> = mapping.pointers_in(0..u64::MAX).collect();
        assert_eq!(all, [(0x1008, 0x1_8000_4000), (0x1018, 0x1_8000_5000)]);
        assert_eq!(mapping.pointers_in(0x1010..0x1020).count(), 1, "only those of the range");
        assert_eq!(mapping.pointer_at(0x1018), Some(0x1_8000_5000));
        assert_eq!(mapping.pointer_at(0x11fc), None, "no whole word");
    }

    #[test]
    fn a_page_can_hold_more_than_one_chain() {
        const MASK: u64 = 0x00ff_ff00_0000_0000;
        let starts = halves(&[0x8000]);
        let extras = halves(&[2, 0x8000 | 8]);
        // From 8 a chain of two, four bytes a step, and one at 32.
        let bytes = page(&[(8, 2 << 40 | 0x10), (16, 0x20), (32, 0x30)], 0x100);
        let chain = Chain::V2 {
            page_size: 0x100,
            starts: &starts,
            extras: &extras,
            delta_mask: MASK,
            value_add: 0x7000,
        };
        let mapping = Mapping { address: 0, bytes: &bytes, chain };
        let all: Vec<_> = mapping.pointers_in(0..0x100).collect();
        assert_eq!(all, [(8, 0x7010), (16, 0x7020), (32, 0x7030)]);
    }

    #[test]
    fn a_pointer_of_version_5_counts_from_the_cache() {
        let starts = halves(&[0]);
        let bytes = page(&[(0, 1 << 52 | 0x40), (8, 1 << 63 | 0x80)], 0x100);
        let chain = Chain::V5 { page_size: 0x100, starts: &starts, value_add: 0x1_8000_0000 };
        let mapping = Mapping { address: 0, bytes: &bytes, chain };
        let all: Vec<_> = mapping.pointers_in(0..0x100).collect();
        assert_eq!(all, [(0, 0x1_8000_0040), (8, 0x1_8000_0080)]);
    }

    #[test]
    fn any_chain_ends_and_stays_in_its_mapping() {
        bolero::check!().with_type::<(Vec<u8>, Vec<u16>, u8, u64, u8)>().for_each(
            |(bytes, starts, page_size, mask, kind)| {
                let starts = halves(starts);
                let page_size = u64::from(*page_size);
                let chain = match kind % 3 {
                    0 => Chain::V2 {
                        page_size,
                        starts: &starts,
                        extras: &starts,
                        delta_mask: *mask,
                        value_add: 1,
                    },
                    1 => Chain::V3 { page_size, starts: &starts, auth_value_add: *mask },
                    _ => Chain::V5 { page_size, starts: &starts, value_add: *mask },
                };
                let mapping = Mapping { address: 0x1000, bytes, chain };
                for (address, _) in mapping.pointers_in(0..u64::MAX) {
                    assert!(mapping.range().contains(&address));
                }
            },
        );
    }
}
