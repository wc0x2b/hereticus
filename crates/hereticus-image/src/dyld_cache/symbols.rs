//! The names of the code and the data of a cache.
//!
//! An image keeps the names of what it exports. The builder takes the names
//! of its local symbols out and puts them in one table for the whole cache,
//! in the main file or in the `.symbols` file.

use core::mem::offset_of;
use std::collections::{BTreeMap, HashMap};

use object::read::macho::Nlist as _;
use object::{Endianness, Object, ObjectSymbol, macho};

use super::CacheError;
use super::mapping::table;
use crate::macho::MachO;
use crate::stable_name;

const LITTLE: Endianness = Endianness::Little;

/// The name the builder leaves where it took a local name out.
const REDACTED: &str = "<redacted>";

/// More exports than any image has. A trie can hold one node under any
/// number of names, so a hostile one of a few bytes could go on without an
/// end.
const MOST_EXPORTS: usize = 1 << 21;

/// The local symbols of all images.
#[derive(Default)]
pub(super) struct LocalSymbols<'data> {
    symbols: &'data [macho::Nlist64<Endianness>],
    strings: &'data [u8],
    /// The first symbol and the count of each image, by the distance of its
    /// header from the start of the cache.
    images: HashMap<u64, (u32, u32)>,
}

impl<'data> LocalSymbols<'data> {
    /// The table that `file` holds, where it holds one. `main` is the main
    /// file of the cache, whose header tells the form of the table.
    pub(super) fn of(file: &'data [u8], main: &[u8]) -> Result<Self, CacheError> {
        /// `dyld_cache_local_symbols_info`: the offset and the count of the
        /// symbols, the offset and the size of the strings, and the offset
        /// and the count of the images. Each offset is from this record.
        const INFO: usize = 6;
        /// Caches with a header this long give an image in 64 bits.
        const WIDE: usize = offset_of!(macho::DyldCacheHeader<Endianness>, symbol_file_uuid);

        let header = macho::DyldCacheHeader::<Endianness>::parse(file)?;
        if header.local_symbols_size.get(LITTLE) == 0 {
            return Ok(Self::default());
        }
        let outside = CacheError::BadFile("the local symbols are outside their file");
        let info = usize::try_from(header.local_symbols_offset.get(LITTLE))
            .ok()
            .and_then(|offset| file.get(offset..))
            .ok_or(outside)?;
        let fields: &[object::U32<Endianness>] = table(info, 0, INFO as u32)?;
        let field = |index: usize| fields[index].get(LITTLE);
        let symbols = table(info, field(0), field(1))?;
        let strings = table(info, field(2), field(3))?;
        let main = macho::DyldCacheHeader::<Endianness>::parse(main)?;
        let is_wide = main.mapping_offset.get(LITTLE) as usize >= WIDE;
        let images = if is_wide {
            let entries: &[[object::U32<Endianness>; 4]] = table(info, field(4), field(5))?;
            entries
                .iter()
                .map(|[low, high, first, count]| {
                    let offset = u64::from(high.get(LITTLE)) << 32 | u64::from(low.get(LITTLE));
                    (offset, (first.get(LITTLE), count.get(LITTLE)))
                })
                .collect()
        } else {
            let entries: &[[object::U32<Endianness>; 3]] = table(info, field(4), field(5))?;
            entries
                .iter()
                .map(|[offset, first, count]| {
                    (offset.get(LITTLE).into(), (first.get(LITTLE), count.get(LITTLE)))
                })
                .collect()
        };
        Ok(Self { symbols, strings, images })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.images.is_empty()
    }

    /// The local symbols of the image whose header is `offset` bytes into
    /// the cache.
    pub(super) fn of_image(&self, offset: u64) -> impl Iterator<Item = (u64, &'data str)> + '_ {
        let (first, count) = self.images.get(&offset).copied().unwrap_or_default();
        let symbols = (first as usize)
            .checked_add(count as usize)
            .and_then(|end| self.symbols.get(first as usize..end))
            .unwrap_or_default();
        symbols.iter().filter(|symbol| symbol.is_definition()).filter_map(|symbol| {
            let name = self.strings.get(symbol.n_strx(LITTLE) as usize..)?;
            let end = name.iter().position(|&byte| byte == 0)?;
            let name = core::str::from_utf8(&name[..end]).ok()?;
            is_name(name).then(|| (symbol.n_value(LITTLE), name))
        })
    }
}

fn is_name(name: &str) -> bool {
    !name.is_empty() && name != REDACTED
}

/// The symbols that `file`, an image, still holds.
pub(super) fn kept_symbols<'data>(file: &MachO<'data>) -> impl Iterator<Item = (u64, &'data str)> {
    let symbols: Vec<(u64, &'data str)> = file
        .symbols()
        .filter(|symbol| symbol.is_definition())
        .filter_map(|symbol| Some((symbol.address(), symbol.name().ok()?)))
        .filter(|(_, name)| is_name(name))
        .collect();
    symbols.into_iter()
}

/// The names of one image, by address.
#[derive(Default)]
pub(super) struct Names {
    exported: BTreeMap<u64, String>,
    local: BTreeMap<u64, String>,
}

impl Names {
    /// The names of `file`, whose local symbols are `locals`.
    pub(super) fn of<'data, Locals: Iterator<Item = (u64, &'data str)>>(
        file: &MachO<'data>,
        locals: Locals,
    ) -> Self {
        fn add(names: &mut BTreeMap<u64, String>, address: u64, name: &str) {
            let name = stable_name(name);
            match names.get_mut(&address) {
                Some(held) if held.as_str() <= name => {}
                Some(held) => *held = name.to_string(),
                None => {
                    names.insert(address, name.to_string());
                }
            }
        }
        let mut names = Self::default();
        // A bad entry of the trie ends the list. The names before it hold.
        let exports = file.exports().into_iter().flatten().map_while(Result::ok);
        for export in exports.take(MOST_EXPORTS) {
            let object::read::NameOrOrdinal::Name(name) = export.name() else { continue };
            let Ok(name) = core::str::from_utf8(name) else { continue };
            match export.target() {
                object::ExportTarget::Address { address }
                | object::ExportTarget::TlvDescriptor { address } => {
                    add(&mut names.exported, address, name);
                }
                // The function that chooses one of several forms at load.
                object::ExportTarget::Resolver { stub: Some(stub), .. } => {
                    add(&mut names.exported, stub, name);
                }
                _ => {}
            }
        }
        for (address, name) in kept_symbols(file).chain(locals) {
            add(&mut names.local, address, name);
        }
        names
    }

    /// The name of what is at `address`: an exported one first, as each
    /// build of the image keeps it, and the first in sorted order of those
    /// that share an address.
    pub(super) fn at(&self, address: u64) -> Option<&str> {
        self.exported.get(&address).or_else(|| self.local.get(&address)).map(String::as_str)
    }
}
