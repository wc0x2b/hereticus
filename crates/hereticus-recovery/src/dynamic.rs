//! Read the dynamic segment of an ELF file through its program headers.
//!
//! `sstrip`, which OpenWrt runs on every binary it ships, removes the section
//! headers. The loader does not need them: the dynamic segment gives the
//! dynamic symbol table, its strings and the relocations by address. So the
//! names a stripped file keeps, of what it exports and of the slots its
//! calls go through, are still there to read, though not through sections.

use std::collections::BTreeMap;

use crate::arch::Recovery;

use object::read::elf::{Dyn, ElfFile, FileHeader, ProgramHeader};
use object::{Endianness, Object, ObjectSegment, ObjectSymbol, ObjectSymbolTable};

/// The tags of the dynamic segment read here.
const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_PLTGOT: u64 = 3;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_STRSZ: u64 = 10;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;
const DT_GNU_HASH: u64 = 0x6fff_fef5;
const DT_MIPS_SYMTABNO: u64 = 0x7000_0011;

/// The type of a symbol that names a function.
const STT_FUNC: u8 = 2;
/// The section of a symbol that another file defines.
const SHN_UNDEF: u64 = 0;
/// The type of a symbol whose value is an offset into the storage of a
/// thread.
const STT_TLS: u8 = 6;
/// The type of a symbol that names a function that picks another one when
/// the program starts.
const STT_GNU_IFUNC: u8 = 10;

/// The dynamic segment of one ELF file, and the memory its addresses name.
pub struct Dynamic<'data> {
    entries: Vec<(u64, u64)>,
    /// Each loaded segment: its address and the bytes the file holds for it.
    loaded: Vec<(u64, &'data [u8])>,
    order: Endianness,
    width: Width,
}

/// The size of an address, and so of each field the tables hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    Bits32,
    Bits64,
}

/// A function the dynamic symbol table names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export<'data> {
    pub name: &'data str,
    pub address: u64,
    pub size: u64,
    /// The `st_other` field, where MIPS marks a MIPS16e function.
    pub other: u8,
}

impl<'data> Dynamic<'data> {
    /// The dynamic segment of `file`, or `None` where it has none.
    pub fn of(file: &object::File<'data>) -> Option<Self> {
        let entries = match file {
            object::File::Elf32(elf) => entries_of(elf)?,
            object::File::Elf64(elf) => entries_of(elf)?,
            _ => return None,
        };
        let loaded = file
            .segments()
            .filter_map(|segment| Some((segment.address(), segment.data().ok()?)))
            .collect();
        let order = if file.is_little_endian() { Endianness::Little } else { Endianness::Big };
        let width = if file.is_64() { Width::Bits64 } else { Width::Bits32 };
        Some(Self { entries, loaded, order, width })
    }

    /// The dynamic segment that a raw image of a whole ELF file holds, as
    /// `objcopy -O binary` writes one, or `None` where none is found.
    ///
    /// A raw image has no program header to point at it, but the segment is
    /// loaded, so it is among the bytes: a run of entries that ends with
    /// `DT_NULL` and names a symbol table and its strings inside the image.
    /// `pointer_width` is 4 or 8, and `order` the byte order of the image.
    pub fn find_in_raw(
        base: u64,
        image: &'data [u8],
        pointer_width: usize,
        order: Endianness,
    ) -> Option<Self> {
        /// More entries than any dynamic segment holds.
        const MOST_ENTRIES: usize = 128;
        let width = match pointer_width {
            4 => Width::Bits32,
            8 => Width::Bits64,
            _ => return None,
        };
        let loaded = vec![(base, image)];
        let inside = |address: u64| (base..base + image.len() as u64).contains(&address);
        let probe = Self { entries: Vec::new(), loaded: loaded.clone(), order, width };
        (0..image.len()).step_by(pointer_width).find_map(|start| {
            let mut entries = Vec::new();
            for index in 0..MOST_ENTRIES {
                let at = base + (start + 2 * index * pointer_width) as u64;
                let tag = probe.word(at, pointer_width as u64)?;
                let value = probe.word(at + pointer_width as u64, pointer_width as u64)?;
                if tag == DT_NULL {
                    break;
                }
                if !is_known_tag(tag) {
                    return None;
                }
                entries.push((tag, value));
            }
            let names_tables = [DT_STRTAB, DT_SYMTAB]
                .iter()
                .all(|&tag| entries.iter().any(|&(held, value)| held == tag && inside(value)))
                && entries.iter().any(|&(tag, _)| tag == DT_STRSZ);
            names_tables.then(|| Self { entries, loaded: loaded.clone(), order, width })
        })
    }

    /// The address of the global offset table, as `DT_PLTGOT` gives it.
    pub fn global_offset_table(&self) -> Option<u64> {
        self.value(DT_PLTGOT)
    }

    /// The word of the width of a field of the file at `address`, where the
    /// file loads it.
    pub fn field(&self, address: u64) -> Option<u64> {
        self.word(address, self.field_width())
    }

    /// The value of the first entry with `tag`.
    pub fn value(&self, tag: u64) -> Option<u64> {
        self.entries.iter().find_map(|&(entry_tag, value)| (entry_tag == tag).then_some(value))
    }

    /// Where the tables that the loader reads lie: the relocations, and the
    /// dynamic symbols with their names. An addend or the value of a symbol
    /// there is an address that nothing of the program refers to.
    pub fn loader_tables(&self) -> Vec<core::ops::Range<u64>> {
        let sized = |start, size| {
            let start = self.value(start)?;
            Some(start..start.checked_add(self.value(size)?)?)
        };
        // No entry gives the size of the symbol table. A linker puts the
        // names after it, with the hash and version tables between.
        let symbols =
            self.value(DT_SYMTAB).zip(self.value(DT_STRTAB)).map(|(start, end)| start..end);
        [
            sized(DT_RELA, DT_RELASZ),
            sized(DT_REL, DT_RELSZ),
            sized(DT_JMPREL, DT_PLTRELSZ),
            sized(DT_STRTAB, DT_STRSZ),
            symbols,
        ]
        .into_iter()
        .flatten()
        .filter(|table| !table.is_empty())
        .collect()
    }

    /// The symbol each slot of the global offset table is written with: by a
    /// relocation that names a symbol, and by the rules of `arch`, as the
    /// order of the global slots of MIPS.
    pub fn slot_names(&self, arch: &dyn Recovery) -> BTreeMap<u64, String> {
        let mut names = self.relocated_slot_names();
        names.extend(arch.global_slot_names(self));
        names
    }

    /// The number of dynamic symbols that the bytes the file loads from the
    /// start of the symbol table could hold, as a bound on an index that a
    /// tag gives.
    pub fn symbol_count(&self) -> u64 {
        self.symbols_held()
    }

    /// The width in bytes of a field of the file, as a slot of the global
    /// offset table.
    pub fn field_width(&self) -> u64 {
        match self.width {
            Width::Bits32 => 4,
            Width::Bits64 => 8,
        }
    }

    /// The name of dynamic symbol number `index`.
    pub fn symbol_name(&self, index: u64) -> Option<&'data str> {
        let name = self.name(self.symbol(index)?.name)?;
        (!name.is_empty()).then_some(name)
    }

    /// The functions the dynamic symbol table names, as many as a hash
    /// table, or on MIPS `DT_MIPS_SYMTABNO`, says it holds.
    pub fn exports(&self) -> Vec<Export<'data>> {
        let count = self
            .value(DT_MIPS_SYMTABNO)
            .or_else(|| self.word(self.value(DT_HASH)?.wrapping_add(4), 4))
            .or_else(|| self.gnu_hash_symbol_count())
            .unwrap_or(0)
            .min(self.symbols_held());
        (1..count)
            .filter_map(|index| self.symbol(index))
            .filter(|symbol| symbol.kind == STT_FUNC && symbol.address != 0 && symbol.size != 0)
            .filter_map(|symbol| {
                let name = self.name(symbol.name)?;
                let (address, size, other) = (symbol.address, symbol.size, symbol.other);
                (!name.is_empty()).then_some(Export { name, address, size, other })
            })
            .collect()
    }

    /// The number of dynamic symbols, from the GNU hash table, which has no
    /// field for it.
    ///
    /// The table lists, for each bucket, its first symbol, and then a chain
    /// word for each symbol from `symoffset` on, with bit 0 set on the last
    /// of a bucket. So the symbols end where the chain of the bucket with
    /// the highest first symbol ends.
    fn gnu_hash_symbol_count(&self) -> Option<u64> {
        /// More symbols than any binary holds, which bounds a walk of a
        /// table that is not one.
        const MOST_SYMBOLS: u64 = 1 << 20;

        let table = self.value(DT_GNU_HASH)?;
        let buckets = self.word(table, 4)?;
        let first_hashed = self.word(table.wrapping_add(4), 4)?;
        let bloom_words = self.word(table.wrapping_add(8), 4)?;
        let bucket_start = table.wrapping_add(16 + bloom_words * self.field_width());
        // A table that is not one can say it has four billion buckets.
        let buckets = buckets.min(self.bytes_from(bucket_start)?.len() as u64 / 4);
        let chain_start = bucket_start.wrapping_add(buckets * 4);
        let highest = (0..buckets)
            .filter_map(|bucket| self.word(bucket_start.wrapping_add(bucket * 4), 4))
            .max()?;
        if highest < first_hashed {
            return Some(first_hashed);
        }
        (highest..MOST_SYMBOLS)
            .find(|&symbol| {
                self.word(chain_start.wrapping_add((symbol - first_hashed) * 4), 4)
                    .is_none_or(|chain| chain & 1 == 1)
            })
            .map(|last| last + 1)
    }

    /// The slots that a relocation with a symbol writes: `JUMP_SLOT` and
    /// `GLOB_DAT` ones, as the PLT and the GOT of ARM and AArch64 use.
    fn relocated_slot_names(&self) -> BTreeMap<u64, String> {
        self.slot_symbols()
            .filter_map(|(slot, symbol)| {
                let name = self.name(symbol.name)?;
                (!name.is_empty()).then(|| (slot, name.to_string()))
            })
            .collect()
    }

    /// The address that the loader writes to each slot, where a relocation
    /// gives the slot a symbol that the same file defines. A `COPY`
    /// relocation, which lies at its own symbol, writes no address.
    pub fn slot_addresses(&self) -> BTreeMap<u64, u64> {
        self.slot_symbols()
            .filter(|(_, symbol)| ![STT_TLS, STT_GNU_IFUNC].contains(&symbol.kind))
            .filter(|(_, symbol)| symbol.section != SHN_UNDEF)
            .map(|(slot, symbol)| (slot, symbol.address))
            .filter(|&(slot, address)| address != 0 && address != slot)
            .collect()
    }

    /// Each slot that a relocation writes, with the symbol it names.
    fn slot_symbols(&self) -> impl Iterator<Item = (u64, Symbol)> {
        let jump_format = match self.value(DT_PLTREL) {
            Some(DT_RELA) => RelocationFormat::Rela,
            _ => RelocationFormat::Rel,
        };
        let tables = [
            (self.value(DT_JMPREL), self.value(DT_PLTRELSZ), jump_format),
            (self.value(DT_REL), self.value(DT_RELSZ), RelocationFormat::Rel),
            (self.value(DT_RELA), self.value(DT_RELASZ), RelocationFormat::Rela),
        ];
        tables
            .into_iter()
            .filter_map(|(start, size, format)| Some((start?, size?, format)))
            .flat_map(|(start, size, format)| self.relocations(start, size, format))
            .filter(|&(_, symbol)| symbol != 0)
            .filter_map(|(slot, symbol)| Some((slot, self.symbol(symbol)?)))
    }

    /// Each relocation of the table at `start`, of `size` bytes: the slot it
    /// writes, and the index of its symbol.
    fn relocations(&self, start: u64, size: u64, format: RelocationFormat) -> Vec<(u64, u64)> {
        let field = self.field_width();
        let entry = match format {
            RelocationFormat::Rela => 3 * field,
            RelocationFormat::Rel => 2 * field,
        };
        let symbol_shift = match self.width {
            Width::Bits32 => 8,
            Width::Bits64 => 32,
        };
        // A size past the end of the file is no table.
        let held = self.bytes_from(start).map_or(0, |bytes| bytes.len() as u64);
        let count = size.min(held) / entry;
        (0..count)
            .filter_map(|index| {
                let at = start.wrapping_add(index * entry);
                let slot = self.word(at, field)?;
                let info = self.word(at.wrapping_add(field), field)?;
                Some((slot, info >> symbol_shift))
            })
            .collect()
    }

    /// How many symbols the bytes from the start of the symbol table could
    /// hold, which bounds any count a damaged file gives.
    fn symbols_held(&self) -> u64 {
        let size = match self.width {
            Width::Bits32 => 16,
            Width::Bits64 => 24,
        };
        let held = self.value(DT_SYMTAB).and_then(|table| self.bytes_from(table));
        held.map_or(0, |bytes| bytes.len() as u64 / size)
    }

    /// The fields of symbol number `index` that are read here.
    ///
    /// A run of words in a raw image can read as a dynamic segment and be
    /// none, so its addresses can be any number. One that wraps leads to
    /// other bytes or to none, as any wrong address does.
    fn symbol(&self, index: u64) -> Option<Symbol> {
        let table = self.value(DT_SYMTAB)?;
        match self.width {
            // st_name, st_value, st_size, st_info, st_other, st_shndx
            Width::Bits32 => {
                let at = table.wrapping_add(index.wrapping_mul(16));
                Some(Symbol {
                    name: self.word(at, 4)?,
                    address: self.word(at.wrapping_add(4), 4)?,
                    size: self.word(at.wrapping_add(8), 4)?,
                    kind: self.bytes(at.wrapping_add(12), 1)?[0] & 0xf,
                    other: self.bytes(at.wrapping_add(13), 1)?[0],
                    section: self.word(at.wrapping_add(14), 2)?,
                })
            }
            // st_name, st_info, st_other, st_shndx, st_value, st_size
            Width::Bits64 => {
                let at = table.wrapping_add(index.wrapping_mul(24));
                Some(Symbol {
                    name: self.word(at, 4)?,
                    kind: self.bytes(at.wrapping_add(4), 1)?[0] & 0xf,
                    other: self.bytes(at.wrapping_add(5), 1)?[0],
                    section: self.word(at.wrapping_add(6), 2)?,
                    address: self.word(at.wrapping_add(8), 8)?,
                    size: self.word(at.wrapping_add(16), 8)?,
                })
            }
        }
    }

    /// The string at `offset` into the string table.
    fn name(&self, offset: u64) -> Option<&'data str> {
        let table = self.value(DT_STRTAB)?;
        if offset >= self.value(DT_STRSZ)? {
            return None;
        }
        let bytes = self.bytes_from(table.wrapping_add(offset))?;
        let end = bytes.iter().position(|&byte| byte == 0)?;
        core::str::from_utf8(&bytes[..end]).ok()
    }

    /// The unsigned number of `length` bytes at `address`.
    fn word(&self, address: u64, length: u64) -> Option<u64> {
        let bytes = self.bytes(address, length)?;
        let mut word = [0u8; 8];
        let length = bytes.len();
        Some(match self.order {
            Endianness::Little => {
                word[..length].copy_from_slice(bytes);
                u64::from_le_bytes(word)
            }
            Endianness::Big => {
                word[8 - length..].copy_from_slice(bytes);
                u64::from_be_bytes(word)
            }
        })
    }

    fn bytes(&self, address: u64, length: u64) -> Option<&'data [u8]> {
        self.bytes_from(address)?.get(..usize::try_from(length).ok()?)
    }

    /// The bytes the file holds from `address` to the end of its segment.
    fn bytes_from(&self, address: u64) -> Option<&'data [u8]> {
        self.loaded.iter().find_map(|&(start, data)| {
            let offset = usize::try_from(address.checked_sub(start)?).ok()?;
            data.get(offset..)
        })
    }
}

/// Whether each entry of a relocation table holds its addend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelocationFormat {
    /// The slot holds the addend.
    Rel,
    /// The entry holds the addend.
    Rela,
}

/// Whether `tag` is one the ELF standard or a common extension defines, so
/// that a run of words holding it can be a dynamic segment.
fn is_known_tag(tag: u64) -> bool {
    /// The tags of the generic ABI, up to `DT_SYMTAB_SHNDX`.
    const LAST_GENERIC: u64 = 34;
    /// The tags of GNU and of the processor supplements.
    const EXTENSIONS: core::ops::RangeInclusive<u64> = 0x6000_0000..=0x7fff_ffff;
    tag <= LAST_GENERIC || EXTENSIONS.contains(&tag)
}

/// The fields of a symbol that are read here.
struct Symbol {
    name: u64,
    address: u64,
    size: u64,
    kind: u8,
    other: u8,
    /// The index of the section that holds it, or [`SHN_UNDEF`].
    section: u64,
}

/// The entries of the dynamic segment, up to `DT_NULL`.
fn entries_of<'data, Elf>(elf: &ElfFile<'data, Elf>) -> Option<Vec<(u64, u64)>>
where
    Elf: FileHeader<Endian = Endianness>,
{
    let endian = elf.endian();
    let entries = elf
        .elf_program_headers()
        .iter()
        .find_map(|header| header.dynamic(endian, elf.data()).ok().flatten())?;
    Some(
        entries
            .iter()
            // A tag is signed; the ones read here are all positive.
            .map(|entry| (entry.d_tag(endian).0 as u64, entry.d_val(endian).into()))
            .take_while(|&(tag, _)| tag != DT_NULL)
            .collect(),
    )
}

/// The symbol each slot of the global offset table holds, where a
/// relocation or the rules of `arch` name it, and each slot of the import
/// address table of a PE file.
pub fn slot_names(file: &object::File<'_>, arch: &dyn Recovery) -> BTreeMap<u64, String> {
    let mut slots = jump_slot_names(file);
    slots.extend(crate::pe::import_slot_names(file));
    if let Some(dynamic) = Dynamic::of(file) {
        // A file with no section headers names its slots only through the
        // dynamic segment.
        match file.sections().next() {
            None => slots.extend(dynamic.slot_names(arch)),
            Some(_) => slots.extend(arch.global_slot_names(&dynamic)),
        }
    }
    slots
}

/// A relocation that the dynamic segment of a file lists.
pub struct DynamicRelocation {
    /// The address of the word it writes.
    pub address: u64,
    pub target: object::RelocationTarget,
    /// Its type. An entry of n64 packs three, the first in the low byte.
    pub r_type: object::elf::RelocationType,
    /// What it adds to the target, where the entry holds it, and `None`
    /// where the word does.
    pub addend: Option<i64>,
}

/// The dynamic relocations of an ELF `file`.
///
/// `object` 0.40 puts the fields of a little-endian n64 entry in order only
/// where the entry holds an addend, `Elf64_Rela`. GNU `ld` writes the other
/// form, so its fields are put in order here.
pub fn dynamic_relocations(file: &object::File<'_>) -> impl Iterator<Item = DynamicRelocation> {
    let mixed = file.architecture() == object::Architecture::Mips64 && file.is_little_endian();
    file.dynamic_relocations().into_iter().flatten().filter_map(move |(address, relocation)| {
        let object::RelocationFlags::Elf { r_type } = relocation.flags() else { return None };
        let implicit = relocation.has_implicit_addend();
        let (target, r_type) = match mixed && implicit {
            true => in_order_of_n64(relocation.target(), r_type),
            false => (relocation.target(), r_type),
        };
        let addend = (!implicit).then(|| relocation.addend());
        Some(DynamicRelocation { address, target, r_type, addend })
    })
}

/// The target and the types of a little-endian n64 entry, from what a
/// reader of the plain ELF64 layout takes for them.
///
/// The symbol lies in the first four bytes of the entry, where that reader
/// finds the type, and the types follow it from the last to the first.
fn in_order_of_n64(
    target: object::RelocationTarget,
    r_type: object::elf::RelocationType,
) -> (object::RelocationTarget, object::elf::RelocationType) {
    let types = match target {
        object::RelocationTarget::Symbol(index) => index.0 as u32,
        _ => 0,
    };
    let target = match r_type.0 {
        0 => object::RelocationTarget::Absolute,
        symbol => object::RelocationTarget::Symbol(object::SymbolIndex(symbol as usize)),
    };
    (target, object::elf::RelocationType(types.swap_bytes()))
}

/// The symbol that each `JUMP_SLOT` or `GLOB_DAT` relocation writes into a
/// slot of the global offset table.
fn jump_slot_names(file: &object::File<'_>) -> BTreeMap<u64, String> {
    let Some(symbols) = file.dynamic_symbol_table() else { return BTreeMap::new() };
    dynamic_relocations(file)
        .filter_map(|relocation| match relocation.target {
            object::RelocationTarget::Symbol(index) => {
                let name = symbols.symbol_by_index(index).ok()?.name().ok()?;
                (!name.is_empty()).then(|| (relocation.address, name.to_string()))
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `R_MIPS_REL32/R_MIPS_64` of symbol 5, as GNU `ld` writes it in a
    /// little-endian n64 file, and of no symbol.
    #[test]
    fn a_little_endian_n64_entry_reads_in_order() {
        use object::elf::RelocationType;
        use object::{RelocationTarget, SymbolIndex};
        let read = |bytes: [u8; 8]| {
            let info = u64::from_le_bytes(bytes);
            let target = RelocationTarget::Symbol(SymbolIndex((info >> 32) as usize));
            in_order_of_n64(target, RelocationType(info as u32))
        };
        let types = RelocationType(0x1203);
        let named = RelocationTarget::Symbol(SymbolIndex(5));
        assert_eq!(read([5, 0, 0, 0, 0, 0, 18, 3]), (named, types));
        assert_eq!(read([0, 0, 0, 0, 0, 0, 18, 3]), (RelocationTarget::Absolute, types));
    }

    const TAGS: [u64; 10] = [
        DT_STRTAB,
        DT_SYMTAB,
        DT_STRSZ,
        DT_HASH,
        DT_GNU_HASH,
        DT_JMPREL,
        DT_PLTRELSZ,
        DT_REL,
        DT_RELSZ,
        DT_RELA,
    ];

    /// Tables at any address, near the top of memory above all, give a
    /// result and no overflow, and take no longer than the image is large.
    #[test]
    fn any_dynamic_segment_reads_without_a_panic() {
        bolero::check!().with_type::<(Vec<u8>, [(u8, i16); 10], bool, bool)>().for_each(
            |(image, values, is_wide, is_big)| {
                let base = u64::MAX - 0x1000;
                let entries = TAGS
                    .iter()
                    .zip(values)
                    .map(|(&tag, &(near, far))| {
                        (tag, base.wrapping_add(near.into()).wrapping_add_signed(far.into()))
                    })
                    .collect();
                let dynamic = Dynamic {
                    entries,
                    loaded: vec![(base, image.as_slice())],
                    order: if *is_big { Endianness::Big } else { Endianness::Little },
                    width: if *is_wide { Width::Bits64 } else { Width::Bits32 },
                };
                dynamic.exports();
                dynamic.relocated_slot_names();
                dynamic.symbol_name(u64::MAX);
            },
        );
    }

    /// A slot takes the address of a symbol that the file defines. One that
    /// another file defines, one of a thread and a `COPY` relocation, which
    /// lies at its own symbol, give none.
    #[test]
    fn a_slot_holds_the_address_of_a_defined_symbol() {
        const TABLE: u64 = 0x1000;
        const RELOCATIONS: u64 = 0x1100;
        let symbol = |address: u32, kind: u8, section: u16| {
            let mut entry = [0_u8; 16];
            entry[4..8].copy_from_slice(&address.to_le_bytes());
            entry[12] = kind;
            entry[14..].copy_from_slice(&section.to_le_bytes());
            entry
        };
        let mut image = [
            symbol(0, 0, 0),
            symbol(0x5000, 1, 7),
            symbol(0x6000, STT_FUNC, 0),
            symbol(0x10, STT_TLS, 7),
            symbol(0x7000, 1, 7),
        ]
        .concat();
        image.resize((RELOCATIONS - TABLE) as usize, 0);
        let slots = [(0x4000_u32, 1_u32), (0x4004, 2), (0x4008, 3), (0x7000, 4)];
        for (slot, symbol) in slots {
            image.extend(slot.to_le_bytes());
            image.extend((symbol << 8 | 21).to_le_bytes());
        }
        let dynamic = Dynamic {
            entries: vec![(DT_SYMTAB, TABLE), (DT_REL, RELOCATIONS), (DT_RELSZ, 32)],
            loaded: vec![(TABLE, image.as_slice())],
            order: Endianness::Little,
            width: Width::Bits32,
        };
        assert_eq!(dynamic.slot_addresses(), BTreeMap::from([(0x4000, 0x5000)]));
    }

    /// The tables lie where their tags say, and a tag with no size, as the
    /// relocations with none here, gives no table.
    #[test]
    fn the_tables_of_the_loader_lie_where_the_tags_say() {
        let dynamic = Dynamic {
            entries: vec![
                (DT_SYMTAB, 0x100),
                (DT_STRTAB, 0x200),
                (DT_STRSZ, 0x40),
                (DT_RELA, 0x300),
            ],
            loaded: Vec::new(),
            order: Endianness::Little,
            width: Width::Bits64,
        };
        assert_eq!(dynamic.loader_tables(), [0x200..0x240, 0x100..0x200]);
    }

    /// A hash table of zeros but for its count of buckets.
    #[test]
    fn a_false_count_of_buckets_ends_with_the_image() {
        let mut image = vec![0; 64];
        image[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let dynamic = Dynamic {
            entries: vec![(DT_GNU_HASH, 0x1000)],
            loaded: vec![(0x1000, image.as_slice())],
            order: Endianness::Little,
            width: Width::Bits32,
        };
        assert_eq!(dynamic.gnu_hash_symbol_count(), Some(1), "the chain ends at once");
    }
}
