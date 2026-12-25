//! What the linker left in a binary: the texts, the slots of the global
//! offset table, and the stubs that jump through them.

use core::ops::Range;
use std::collections::{BTreeMap, BTreeSet};

use object::{
    Object, ObjectKind, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable, SectionKind,
};

use crate::obj::{Isa, stable_name};
use crate::unlinked::Unlinked;
use hereticus_arch::Arch;
use hereticus_il::arch::InsnKind;
use hereticus_recovery::dynamic::slot_names;

/// What the linker left that names the callees of a binary.
#[derive(Clone, Debug, Default)]
pub struct Links {
    /// The bytes the binary loads, by address, to read a stub or a slot.
    memory: Vec<(u64, Vec<u8>)>,
    /// Bytes of other images of a dyld shared cache that this one points
    /// at, as the texts of its selectors, in order of their addresses with
    /// no overlap.
    far: Vec<(u64, Vec<u8>)>,
    /// The symbol each named slot of the global offset table holds.
    slots: BTreeMap<u64, String>,
    /// The symbol each Mach-O stub and each named PowerPC call stub stands
    /// for, by the address of the stub.
    stubs: BTreeMap<u64, String>,
    /// The address of the global offset table, from which a stub of 32-bit
    /// x86 PIC finds its slot.
    table: Option<u64>,
    /// The symbol a relocation at a call names, by the address of the call.
    sites: BTreeMap<u64, String>,
    /// Where each section of read-only data starts, whose first string
    /// follows whatever the section before it ends with.
    read_only_starts: BTreeSet<u64>,
    /// The address each dynamic relocation stores, by the address of the
    /// word it writes. A shared library fills its vtables this way, so
    /// the file holds zero or an addend where the loader puts a function.
    relocated: BTreeMap<u64, u64>,
    /// The address of the symbol that a relocation gives each slot, where
    /// this binary defines the symbol, by the address of the slot. The file
    /// holds zero there, or the address of a stub.
    slot_addresses: BTreeMap<u64, u64>,
    /// The tables that only the loader reads, as the dynamic symbols.
    loader_tables: Vec<Range<u64>>,
    /// How a stub is named for the symbol it jumps to.
    stub_names: StubNames,
    /// Where a view places the sections of an unlinked object, and what its
    /// relocations point at there.
    unlinked: Option<Box<Unlinked>>,
}

/// What an image of a dyld shared cache gives to its [`Links`].
#[derive(Default)]
pub(crate) struct CachedLinks {
    /// The segments of the image, with each pointer as the loader leaves it.
    pub(crate) memory: Vec<(u64, Vec<u8>)>,
    /// Bytes of the rest of the cache: see [`Links`].
    pub(crate) far: Vec<(u64, Vec<u8>)>,
    pub(crate) slots: BTreeMap<u64, String>,
    pub(crate) stubs: BTreeMap<u64, String>,
    pub(crate) read_only_starts: BTreeSet<u64>,
    /// Where the image holds its Mach-O header and load commands.
    pub(crate) headers: Range<u64>,
}

/// How a stub that jumps through a named slot is named.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum StubNames {
    /// As an entry of the PLT of an ELF file, as `getpwnam@plt`.
    #[default]
    Plt,
    /// As the import thunk of a PE file, which the linker names for its
    /// import, as `log_event`.
    Import,
}

impl Links {
    /// Links for a raw image of `isa` code: its bytes, and the names of the
    /// slots the relocations of its dynamic segment write, where the image
    /// holds one, as an image of a whole shared library does.
    pub fn of_raw_image(base: u64, data: &[u8], isa: Isa) -> Self {
        let order = match isa.byte_order() {
            ByteOrder::Little => object::Endianness::Little,
            ByteOrder::Big => object::Endianness::Big,
        };
        let pointer_width = isa.arch().pointer_width();
        let dynamic =
            hereticus_recovery::dynamic::Dynamic::find_in_raw(base, data, pointer_width, order);
        let slots =
            dynamic.as_ref().map(|dynamic| dynamic.slot_names(isa.arch())).unwrap_or_default();
        let table = isa.arch().global_table(dynamic.as_ref(), &[(base, data)], None);
        let mut loader_tables =
            dynamic.as_ref().map(|dynamic| dynamic.loader_tables()).unwrap_or_default();
        let slot_addresses =
            dynamic.as_ref().map(|dynamic| dynamic.slot_addresses()).unwrap_or_default();
        let runs = relative_relocations(base, data, isa);
        loader_tables.extend(runs.iter().map(|run| run.table.clone()));
        let relocated = runs.into_iter().flat_map(|run| run.stored).collect();
        Self {
            memory: vec![(base, data.to_vec())],
            slots,
            slot_addresses,
            table,
            loader_tables,
            relocated,
            ..Self::default()
        }
    }

    /// Read what an object file says about its calls.
    pub fn of_object(file: &object::File<'_>) -> Self {
        if file.kind() == ObjectKind::Relocatable {
            let unlinked = Isa::of_file(file)
                .and_then(|isa| Unlinked::of(file, isa.arch(), |section| Some(section.address())))
                .map(Box::new);
            return Self { sites: call_site_names(file), unlinked, ..Self::default() };
        }

        let mut memory = loaded_memory(file);

        let arch = Isa::of_file(file).map(Isa::arch);
        let mut slots = arch.map(|arch| slot_names(file, arch)).unwrap_or_default();
        // A PowerPC call stub that GNU `ld` writes holds a symbol of no type
        // that names its callee, as `00008000.got2.plt_pic32.strlen`. The
        // stub loads its slot from the table register of the object that
        // calls it, which each object of the link sets for itself, so the
        // symbol is what names it surely.
        let mut stubs: BTreeMap<u64, String> = file
            .symbols()
            .filter_map(|symbol| {
                let callee = crate::obj::powerpc_stub_callee(symbol.name().ok()?)?;
                Some((symbol.address(), callee.to_string()))
            })
            .collect();
        if let object::File::MachO64(macho) = file {
            crate::apply_chained_fixups(macho, &mut memory);
            let (macho_stubs, macho_slots) = crate::indirect_names(macho, macho.data());
            stubs.extend(macho_stubs);
            slots.extend(macho_slots);
        }
        let read_only_starts = file
            .sections()
            .filter(|section| {
                matches!(section.kind(), SectionKind::ReadOnlyData | SectionKind::ReadOnlyString)
            })
            .map(|section| section.address())
            .filter(|&address| address != 0)
            .collect();
        let relocated =
            arch.map(|arch| relocated_addresses(file, arch, &memory)).unwrap_or_default();
        let dynamic = hereticus_recovery::dynamic::Dynamic::of(file);
        let slot_addresses =
            dynamic.as_ref().map(|dynamic| dynamic.slot_addresses()).unwrap_or_default();
        let mut loader_tables = file_tables(file);
        loader_tables.extend(dynamic.iter().flat_map(|dynamic| dynamic.loader_tables()));
        let table = match arch {
            Some(arch) => {
                let regions: Vec<(u64, &[u8])> =
                    memory.iter().map(|(start, data)| (*start, data.as_slice())).collect();
                let got = file.section_by_name(".got").map(|got| got.address());
                arch.global_table(dynamic.as_ref(), &regions, got)
            }
            None => dynamic.and_then(|dynamic| dynamic.global_offset_table()),
        };
        let stub_names = match file.format() {
            object::BinaryFormat::Pe => StubNames::Import,
            _ => StubNames::Plt,
        };
        Self {
            memory,
            far: Vec::new(),
            slots,
            slot_addresses,
            stubs,
            table,
            sites: BTreeMap::new(),
            read_only_starts,
            relocated,
            loader_tables,
            stub_names,
            unlinked: None,
        }
    }

    /// Links for an image of a dyld shared cache.
    pub(crate) fn of_cached_image(image: CachedLinks) -> Self {
        let CachedLinks { memory, mut far, slots, stubs, read_only_starts, headers } = image;
        far.sort_unstable_by_key(|&(start, _)| start);
        Self {
            memory,
            far,
            slots,
            stubs,
            read_only_starts,
            loader_tables: vec![headers],
            ..Self::default()
        }
    }

    /// The segments given to [`Self::of_cached_image`].
    pub(crate) fn into_memory(self) -> Vec<(u64, Vec<u8>)> {
        self.memory
    }

    /// Links for a kernel module, or another unlinked object, whose code
    /// sections lie at the addresses `bases` gives, by section index: the
    /// symbol each call relocation names, and the code as memory.
    pub fn of_module(
        file: &object::File<'_>,
        arch: &dyn Arch,
        bases: &BTreeMap<usize, u64>,
    ) -> Self {
        let base_of = |section: &object::Section<'_, '_>| bases.get(&section.index().0).copied();
        let memory = file
            .sections()
            .filter_map(|section| Some((base_of(&section)?, section.data().ok()?.to_vec())))
            .collect();
        let unlinked = Unlinked::of(file, arch, base_of).map(Box::new);
        Self { memory, sites: call_site_names_at(file, base_of), unlinked, ..Self::default() }
    }

    /// The symbol whose stub is at `address`: a Mach-O stub, or a PLT stub
    /// whose slot a relocation names.
    pub fn stub_callee(&self, arch: &dyn Arch, address: u64) -> Option<&str> {
        if let Some(name) = self.stubs.get(&address) {
            return Some(name);
        }
        let slot = self.stub_slot(arch, self.bytes_at(address)?, address)?;
        self.slot_name(slot)
    }

    /// The symbol whose stub is at `address`, where the stub finds its slot
    /// from `table`, the table its caller holds: see
    /// [`Recovery::stub_table_register`].
    ///
    /// [`Recovery::stub_table_register`]: hereticus_recovery::arch::Recovery::stub_table_register
    pub fn stub_callee_through(&self, arch: &dyn Arch, address: u64, table: u64) -> Option<&str> {
        let offset = arch.stub_table_offset(self.bytes_at(address)?)?;
        // A 32-bit offset back from the table wraps at 32 bits.
        let mask = match arch.pointer_width() {
            4 => u64::from(u32::MAX),
            _ => u64::MAX,
        };
        self.slot_name(table.wrapping_add(offset) & mask)
    }

    /// The address that a relocation stores in the slot of the PLT stub at
    /// `address`, where the relocation names no symbol.
    ///
    /// A loader fills such a slot with an address of the binary itself, so
    /// the stub calls the function there. A linker writes no such stub for a
    /// function that it can call directly, but a binary whose symbols were
    /// removed after the link has them.
    pub fn stub_target(&self, arch: &dyn Arch, address: u64) -> Option<u64> {
        let slot = self.stub_slot(arch, self.bytes_at(address)?, address)?;
        self.relocated.get(&slot).copied()
    }

    /// The symbol a relocation at the call at `address` names.
    pub fn site_name(&self, address: u64) -> Option<&str> {
        self.sites.get(&address).map(String::as_str)
    }

    /// The symbol a relocation in the instruction at `start..end` names.
    /// An x86 call holds its relocation past its opcode, as at `start + 1`
    /// for `call rel32`.
    pub fn site_name_in(&self, start: u64, end: u64) -> Option<&str> {
        self.sites.range(start..end.max(start + 1)).next().map(|(_, name)| name.as_str())
    }

    /// The symbol a relocation writes into the slot at `address`.
    pub fn slot_name(&self, address: u64) -> Option<&str> {
        self.slots.get(&address).map(String::as_str)
    }

    /// The address of the symbol that a relocation writes into the slot at
    /// `address`, where this binary defines the symbol.
    pub fn slot_address(&self, address: u64) -> Option<u64> {
        self.slot_addresses.get(&address).copied()
    }

    /// Each slot that holds a symbol of this binary, with the address of the
    /// symbol, as [`Self::slot_address`] gives it.
    pub fn slot_addresses(&self) -> impl Iterator<Item = (u64, u64)> {
        self.slot_addresses.iter().map(|(&slot, &address)| (slot, address))
    }

    /// Each slot of the global offset table that a relocation names, by its
    /// address, with its symbol.
    pub fn named_slots(&self) -> impl Iterator<Item = (u64, &str)> {
        self.slots.iter().map(|(&slot, name)| (slot, name.as_str()))
    }

    /// Whether `address` is in a table that only the loader reads, as the
    /// relocations: a word there refers to nothing.
    pub fn is_in_loader_table(&self, address: u64) -> bool {
        self.loader_tables.iter().any(|table| table.contains(&address))
    }

    /// The address of the global offset table, or of the TOC of 64-bit
    /// PowerPC, where the binary shows it.
    pub fn global_table(&self) -> Option<u64> {
        self.table
    }

    /// The name of the function whose PLT stub `function` is, as
    /// `getpwnam@plt`, where a relocation names the slot it jumps through.
    /// The import thunk of a PE file takes the name of its import alone, as
    /// its linker gives it.
    pub fn stub_name(
        &self,
        arch: &dyn Arch,
        function: &hereticus_memory::Function,
    ) -> Option<String> {
        let slot = self.stub_slot(arch, &function.code, function.address)?;
        let name = self.slots.get(&slot)?;
        Some(match self.stub_names {
            StubNames::Plt => format!("{name}@plt"),
            StubNames::Import => name.clone(),
        })
    }

    /// The slot the PLT stub `code` at `address` jumps through: the one it
    /// names, or the one at its distance from the global offset table.
    fn stub_slot(&self, arch: &dyn Arch, code: &[u8], address: u64) -> Option<u64> {
        arch.stub_slot(code, address)
            .or_else(|| Some(self.table?.wrapping_add(arch.stub_table_offset(code)?)))
    }

    /// These links, with `relocated` as the address that a relocation
    /// stores at each word, for a test to build.
    pub fn with_relocated(self, relocated: BTreeMap<u64, u64>) -> Self {
        Self { relocated, ..self }
    }

    /// These links, with `sites` as the symbol each relocation at a call or
    /// at an address names, for a test to build.
    pub fn with_sites(self, sites: BTreeMap<u64, String>) -> Self {
        Self { sites, ..self }
    }

    /// Links from loaded bytes and named slots, for a test to build.
    pub fn of_parts(memory: Vec<(u64, Vec<u8>)>, slots: BTreeMap<u64, String>) -> Self {
        Self {
            memory,
            far: Vec::new(),
            slots,
            slot_addresses: BTreeMap::new(),
            loader_tables: Vec::new(),
            stubs: BTreeMap::new(),
            table: None,
            sites: BTreeMap::new(),
            read_only_starts: BTreeSet::new(),
            relocated: BTreeMap::new(),
            stub_names: StubNames::Plt,
            unlinked: None,
        }
    }

    /// These links, with each of `starts` as the start of a section of
    /// read-only data.
    pub(crate) fn with_read_only_starts(self, starts: Vec<u64>) -> Self {
        Self { read_only_starts: starts.into_iter().collect(), ..self }
    }

    /// Where a view places the sections of an unlinked object, and what the
    /// relocations of its code point at there.
    pub fn unlinked(&self) -> Option<&Unlinked> {
        self.unlinked.as_deref()
    }

    /// The loaded bytes, each section at its address, as [`Memory`] reads
    /// them.
    ///
    /// [`Memory`]: hereticus_recovery::arch::Memory
    pub fn regions(&self) -> Vec<(u64, &[u8])> {
        self.memory.iter().map(|(start, data)| (*start, data.as_slice())).collect()
    }

    /// The text that starts at `address`: printable ASCII up to a NUL, just
    /// after the NUL of the text before it.
    ///
    /// Anything else is not text as far as this can tell, such as a table,
    /// a word of code, or a string too long to be a message or a format. A
    /// compiler packs C strings end to end, so a string starts after a NUL
    /// or zero fill. A table of pointers, where the pointer bytes can spell
    /// `"!e"` by chance, and Rust strings, which have no NUL, do not. Nor
    /// does the first byte of a section that can be written: tinyxml2 for
    /// MIPS points at the start of `.data.rel.ro`, a table. A section of
    /// read-only data can start with a string right after code, as GCC puts
    /// `.rodata` after `.text` in Lua for Thumb-2.
    pub fn text_at(&self, address: u64) -> Option<&str> {
        let after_a_nul = address
            .checked_sub(1)
            .and_then(|before| self.bytes_at(before))
            .is_some_and(|before| before[0] == 0);
        if !after_a_nul && !self.read_only_starts.contains(&address) {
            return None;
        }
        self.printable_at(address)
    }

    /// The text that holds `address`, and how far into it `address` is.
    ///
    /// A linker merges a text that ends another into it: GNU `ld` keeps one
    /// `"DEVPATH"` for `procd` of OpenWrt, and a pointer 3 into it for
    /// `"PATH"`. GCC also reaches a text from the address of another, as
    /// `"Unexpected character\n"` from 10 bytes on in `jsonfilter`, so a
    /// pointer into a text is no text of its own. Only the view asks for
    /// one, to show the text it is in.
    pub fn text_holding(&self, address: u64) -> Option<(&str, u64)> {
        if let Some(text) = self.text_at(address) {
            return Some((text, 0));
        }
        let is_text_at = |at: u64| self.bytes_at(at).is_some_and(|bytes| is_text_byte(bytes[0]));
        let start = (1..=LONGEST as u64)
            .map_while(|back| address.checked_sub(back))
            .take_while(|&at| is_text_at(at))
            .last()?;
        let whole = self.text_at(start)?;
        let offset = address - start;
        let inside = (offset as usize) < whole.len();
        (inside && self.is_sure_text(start, whole)).then_some((whole, offset))
    }

    /// [`Self::text_at`], or the text right after an instruction of `arch`
    /// that ends a function, a return or a jump, or after padding.
    ///
    /// That is where `.rodata` starts when a linker puts it right after
    /// `.text`, as GNU `ld` does, and a raw image has no section to say so.
    /// Measured on Lua built by GCC for AArch64 as a raw image, the first
    /// string of `.rodata` otherwise read as text in one release and not in
    /// the next, and `lua_replace` read as changed.
    pub fn text_after_code(&self, arch: &dyn Arch, address: u64) -> Option<&str> {
        self.text_at(address).or_else(|| {
            let width = arch.instruction_width();
            let start = address.checked_sub(width as u64)?;
            let word = self.bytes_at(start)?.get(..width)?;
            let before = arch.decode(word, 0, start).ok()?;
            let ends = matches!(before.kind, InsnKind::Return | InsnKind::Jump { .. })
                || arch.is_padding(&before);
            ends.then(|| self.printable_at(address)).flatten()
        })
    }

    /// Printable ASCII from `address` up to a NUL, wherever it starts.
    ///
    /// [`Self::text_at`] takes a text only after a NUL or at the start of
    /// read-only data, as a raw image may not show where its texts start.
    /// This says whether a pointer that reads no text there may still point
    /// at one, as `"1.2.12"` after a word of a table in zlib for MIPS read
    /// raw.
    pub fn printable_text(&self, address: u64) -> Option<&str> {
        self.printable_at(address)
    }

    /// Printable ASCII from `address` up to a NUL.
    fn printable_at(&self, address: u64) -> Option<&str> {
        let rest = self.bytes_at(address)?;
        let rest = &rest[..rest.len().min(LONGEST + 1)];
        let end = rest.iter().position(|&byte| byte == 0)?;
        let text = &rest[..end];
        let printable =
            text.iter().all(|&byte| byte.is_ascii_graphic() || b" \t\n\r".contains(&byte));
        if text.len() < SHORTEST || !printable {
            return None;
        }
        core::str::from_utf8(text).ok()
    }

    /// Report whether a change to `text`, read at `address`, is sure enough
    /// to report.
    ///
    /// A text shorter than `SURE_LENGTH` can be a word of data by chance:
    /// a panic location of Rust for ARM read as `"!\t"`, and a table of
    /// tinyxml2 for MIPS as `"!e"`, and both changed with the pointers they
    /// hold. Their section does not settle it, as both are read-only data.
    /// So a short text is sure only where another text follows it, as in
    /// the pool a compiler packs C strings into. A text that is not sure
    /// still tells twins apart.
    pub fn is_sure_text(&self, address: u64, text: &str) -> bool {
        text.len() >= SURE_LENGTH || self.text_follows(address + text.len() as u64 + 1)
    }

    /// Report whether a text of [`SHORTEST`] bytes or more starts at
    /// `address`, after zero fill a compiler aligns texts with.
    fn text_follows(&self, address: u64) -> bool {
        /// More fill than any alignment of a text needs.
        const MOST_FILL: usize = 7;
        let Some(rest) = self.bytes_at(address) else { return false };
        let fill = rest.iter().take(MOST_FILL + 1).take_while(|&&byte| byte == 0).count();
        let rest = &rest[fill.min(rest.len())..];
        let length = rest.iter().take_while(|&&byte| is_text_byte(byte)).count();
        length >= SHORTEST && rest.get(length) == Some(&0)
    }

    /// Each word of `width` bytes the loaded bytes hold, by its address,
    /// as the loader leaves it: the address a dynamic relocation stores
    /// where one writes the word, else the stored value.
    pub fn words(&self, width: Width, order: ByteOrder) -> impl Iterator<Item = (u64, u64)> + '_ {
        let size = width.bytes();
        self.memory.iter().flat_map(move |(start, data)| {
            // A word of a table is aligned to its width.
            let skip = (size - (*start % size as u64) as usize) % size;
            data.get(skip..).unwrap_or_default().chunks_exact(size).enumerate().map(
                move |(index, bytes)| {
                    let address = start + (skip + index * size) as u64;
                    let value =
                        self.relocated.get(&address).copied().unwrap_or_else(|| order.read(bytes));
                    (address, value)
                },
            )
        })
    }

    /// The word of `width` bytes at `address`, as [`Self::words`] reads it.
    pub fn word_at(&self, address: u64, width: Width, order: ByteOrder) -> Option<u64> {
        if let Some(&value) = self.relocated.get(&address) {
            return Some(value);
        }
        Some(order.read(self.bytes_at(address)?.get(..width.bytes())?))
    }

    /// The loaded bytes from `address` to the end of their section.
    pub fn bytes_at(&self, address: u64) -> Option<&[u8]> {
        let rest_of = |(start, data): &'_ (u64, Vec<u8>)| {
            let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
            (offset < data.len()).then_some(offset)
        };
        let far = || {
            let after = self.far.partition_point(|&(start, _)| start <= address);
            self.far.get(after.checked_sub(1)?)
        };
        self.memory.iter().chain(far()).find_map(|region| Some(&region.1[rest_of(region)?..]))
    }
}

/// Report whether `name` is a local symbol that OpenWrt's
/// `strip-kmod.sh` renamed to a number, as `_7`, which names nothing from
/// one build to the next.
pub fn is_renamed_local(name: &str) -> bool {
    name.strip_prefix('_').is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// The width of an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    /// Four bytes, as on ARM32 and MIPS32.
    Bits32,
    /// Eight bytes, as on AArch64.
    Bits64,
}

impl Width {
    /// The number of bytes.
    pub fn bytes(self) -> usize {
        match self {
            Self::Bits32 => 4,
            Self::Bits64 => 8,
        }
    }
}

/// The order of the bytes of a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteOrder {
    /// Least significant byte first.
    Little,
    /// Most significant byte first.
    Big,
}

impl ByteOrder {
    /// The value of `bytes`, four or eight of them.
    pub fn read(self, bytes: &[u8]) -> u64 {
        let fold = |value: u64, &byte: &u8| (value << 8) | u64::from(byte);
        match self {
            Self::Little => bytes.iter().rev().fold(0, fold),
            Self::Big => bytes.iter().fold(0, fold),
        }
    }
}

/// The bytes of a linked `file`, by address: its segments, as the loader
/// maps them, so that the bytes around a section are there as in a raw image
/// of the same file, or else its sections.
fn loaded_memory(file: &object::File<'_>) -> Vec<(u64, Vec<u8>)> {
    let memory: Vec<(u64, Vec<u8>)> = file
        .segments()
        .filter_map(|segment| Some((segment.address(), segment.data().ok()?.to_vec())))
        .filter(|(_, data)| !data.is_empty())
        .collect();
    if !memory.is_empty() {
        return memory;
    }
    file.sections()
        .filter(|section| section.address() != 0)
        .filter_map(|section| Some((section.address(), section.data().ok()?.to_vec())))
        .filter(|(_, data)| !data.is_empty())
        .collect()
}

/// A table of relative relocations in a raw image.
struct RelativeRelocations {
    /// Where the table lies.
    table: Range<u64>,
    /// The word that each entry writes, and the address it stores there.
    stored: Vec<(u64, u64)>,
}

/// The tables of relative relocations in the raw image `data`, which loads
/// at `base`.
///
/// A 64-bit kernel that can load anywhere applies such a table to itself as
/// it starts. The table has no header in the image, and the words that it
/// writes hold zero, as `ld --no-apply-dynamic-relocs` leaves them. So code
/// that loads an address from the global offset table shows none without it.
/// A 32-bit table keeps each address in the word itself.
///
/// Each entry is three words: the address of a word of the image, the type,
/// and the address to store. A run of `FEWEST_ENTRIES` such entries does not
/// happen by chance.
fn relative_relocations(base: u64, data: &[u8], isa: Isa) -> Vec<RelativeRelocations> {
    const FEWEST_ENTRIES: usize = 16;
    const WORD: usize = 8;
    const ENTRY: usize = 3 * WORD;
    let Some([_, relative]) =
        isa.arch().address_relocations().filter(|_| isa.address_width() == Width::Bits64)
    else {
        return Vec::new();
    };
    let order = isa.byte_order();
    let image = base..base.saturating_add(data.len() as u64);
    let read = |at: usize| Some(order.read(data.get(at..at + WORD)?));
    let entry = |at: usize| {
        let is_relative = read(at + WORD)? == u64::from(relative.0);
        let (word, stored) = (read(at)?, read(at + 2 * WORD)?);
        // An address can be just past the end of the image, where `.bss` is.
        let in_image = image.contains(&word) && stored >= base;
        (is_relative && in_image).then_some((word, stored))
    };
    let first = (base.next_multiple_of(WORD as u64) - base) as usize;
    let mut tables = Vec::new();
    let mut at = first;
    while at + ENTRY <= data.len() {
        let stored: Vec<(u64, u64)> = (at..).step_by(ENTRY).map_while(entry).collect();
        if stored.len() < FEWEST_ENTRIES {
            at += WORD;
            continue;
        }
        let end = at + stored.len() * ENTRY;
        tables.push(RelativeRelocations { table: base + at as u64..base + end as u64, stored });
        at = end;
    }
    tables
}

/// Where a linked `file` loads its own headers, and the `__LINKEDIT` segment
/// of a Mach-O file, which holds its symbols. Both hold the addresses of
/// sections and symbols, for the loader and for tools to read.
fn file_tables(file: &object::File<'_>) -> Vec<Range<u64>> {
    let headers = match file {
        object::File::Elf32(elf) => {
            size_of_val(elf.elf_header()) + size_of_val(elf.elf_program_headers())
        }
        object::File::Elf64(elf) => {
            size_of_val(elf.elf_header()) + size_of_val(elf.elf_program_headers())
        }
        object::File::MachO64(macho) => {
            let commands = macho.macho_header().sizeofcmds.get(macho.endian()) as usize;
            size_of_val(macho.macho_header()) + commands
        }
        _ => 0,
    } as u64;
    file.segments()
        .filter_map(|segment| {
            let start = segment.address();
            let is_symbols = matches!(segment.name(), Ok(Some("__LINKEDIT")));
            let holds_headers = segment.file_range().0 == 0 && segment.size() > 0;
            match (is_symbols, holds_headers) {
                (true, _) => Some(start..start.saturating_add(segment.size())),
                (false, true) => Some(start..start.saturating_add(headers)),
                (false, false) => None,
            }
        })
        .collect()
}

/// The address each dynamic relocation of a linked `file` stores in a word.
pub(crate) fn stored_addresses(file: &object::File<'_>) -> impl Iterator<Item = u64> {
    let addresses = match Isa::of_file(file) {
        Some(isa) => relocated_addresses(file, isa.arch(), &loaded_memory(file)),
        None => BTreeMap::new(),
    };
    addresses.into_values()
}

/// The address each dynamic relocation of `file` stores in a word, by the
/// address of the word: see [`Links::words`].
///
/// Only the relocations that store an address are read: an absolute one,
/// which adds the address of a symbol, and a relative one, which adds the
/// load address, zero as the file is linked.
fn relocated_addresses(
    file: &object::File<'_>,
    arch: &dyn Arch,
    memory: &[(u64, Vec<u8>)],
) -> BTreeMap<u64, u64> {
    let Some(stores_address) = arch.address_relocations() else {
        return BTreeMap::new();
    };
    let Some(relocations) = file.dynamic_relocations() else { return BTreeMap::new() };
    let symbols = file.dynamic_symbol_table();
    let order = if file.is_little_endian() { ByteOrder::Little } else { ByteOrder::Big };
    let width = if file.is_64() { Width::Bits64 } else { Width::Bits32 };
    let stored = |address: u64| -> Option<u64> {
        memory.iter().find_map(|(start, data)| {
            let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
            Some(order.read(data.get(offset..offset + width.bytes())?))
        })
    };
    relocations
        .filter_map(|(address, relocation)| {
            let object::RelocationFlags::Elf { r_type } = relocation.flags() else { return None };
            if !stores_address.contains(&r_type) {
                return None;
            }
            let base = match relocation.target() {
                object::RelocationTarget::Symbol(index) => {
                    symbols.as_ref()?.symbol_by_index(index).ok()?.address()
                }
                object::RelocationTarget::Absolute => 0,
                _ => return None,
            };
            let addend = if relocation.has_implicit_addend() {
                stored(address)?
            } else {
                relocation.addend() as u64
            };
            Some((address, base.wrapping_add(addend)))
        })
        .collect()
}

/// Fewer bytes than this are as likely a small number as text: the word
/// 0x41 reads `"A"` in little-endian order.
const SHORTEST: usize = 2;
/// Longer than any format or message, and it keeps a stray pointer into a
/// large table cheap.
const LONGEST: usize = 256;
/// Texts this long or longer are reported wherever they are; see
/// [`Links::is_sure_text`].
const SURE_LENGTH: usize = 4;

/// Report whether `byte` can be part of a text.
fn is_text_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() || b" \t\n\r".contains(&byte)
}

/// The symbol a relocation at each call of an unlinked object names.
///
/// Every section of an unlinked object starts at zero, so two sections can
/// put a call at the same offset. Such an offset names no callee.
fn call_site_names(file: &object::File<'_>) -> BTreeMap<u64, String> {
    call_site_names_at(file, |section| Some(section.address()))
}

/// [`call_site_names`], with each code section at the address `base_of`
/// gives it, where it gives one.
fn call_site_names_at(
    file: &object::File<'_>,
    base_of: impl Fn(&object::Section<'_, '_>) -> Option<u64>,
) -> BTreeMap<u64, String> {
    let mut names: BTreeMap<u64, Option<String>> = BTreeMap::new();
    for section in file.sections().filter(|section| section.kind() == object::SectionKind::Text) {
        let Some(base) = base_of(&section) else { continue };
        for (offset, relocation) in section.relocations() {
            let object::RelocationTarget::Symbol(index) = relocation.target() else { continue };
            let Some(name) = file
                .symbol_by_index(index)
                .ok()
                .and_then(|symbol| symbol.name().ok().map(|name| stable_name(name).to_string()))
                .filter(|name| {
                    !name.is_empty() && !is_renamed_local(name) && !is_riscv_label(file, name)
                })
            else {
                continue;
            };
            let site = base + offset + distance_to_call(file, relocation.flags());
            names
                .entry(site)
                .and_modify(|known| {
                    if known.as_deref() != Some(name.as_str()) {
                        *known = None;
                    }
                })
                .or_insert(Some(name));
        }
    }
    names.into_iter().filter_map(|(site, name)| Some((site, name?))).collect()
}

/// Whether `file` is of RISC-V, and `name` a label of its assembler.
///
/// A linker of RISC-V shortens code, so each branch inside a function keeps a
/// relocation that names its label, as `.LBB0_1`, and the lower part of an
/// address one that names the `auipc` of the upper part, as `.Lpcrel_hi0`.
/// The numbers change with each build.
fn is_riscv_label(file: &object::File<'_>, name: &str) -> bool {
    is_riscv(file) && name.starts_with(".L")
}

fn is_riscv(file: &object::File<'_>) -> bool {
    matches!(file.architecture(), object::Architecture::Riscv32 | object::Architecture::Riscv64)
}

/// How far after its relocation the call lies that the relocation names.
///
/// One relocation of RISC-V fills an `auipc` and the `jalr` after it, and
/// sits at the first. The `jalr` calls.
fn distance_to_call(file: &object::File<'_>, flags: object::RelocationFlags) -> u64 {
    use object::elf::{R_RISCV_CALL, R_RISCV_CALL_PLT};
    let is_pair =
        matches!(flags, object::RelocationFlags::Elf { r_type: R_RISCV_CALL | R_RISCV_CALL_PLT });
    match is_riscv(file) && is_pair {
        true => hereticus_il::arch::riscv::LONGEST as u64,
        false => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use hereticus_il::arch::aarch64::Aarch64;

    /// An image of zeros but for a table of `entries` relative relocations
    /// at 0x100, each for a word of the image, to addresses from `BASE` on.
    fn relocated_image(entries: u64) -> Vec<u8> {
        let mut image = vec![0; 0x100];
        for index in 0..entries {
            for word in [BASE + 8 * index, 0x403, BASE + 0x1000 + index] {
                image.extend(word.to_le_bytes());
            }
        }
        image.resize(0x1000, 0);
        image
    }

    const BASE: u64 = 0xffff_8000_1000_0000;

    #[test]
    fn a_table_of_relocations_fills_the_words_of_a_raw_image() {
        let links = Links::of_raw_image(BASE, &relocated_image(16), Isa::Aarch64);
        let word = |links: &Links, at| links.word_at(at, Width::Bits64, ByteOrder::Little);
        assert_eq!(word(&links, BASE + 8), Some(BASE + 0x1001));
        assert_eq!(word(&links, BASE + 0x800), Some(0), "no entry writes it");
        assert!(links.is_in_loader_table(BASE + 0x110), "an addend is no pointer");
        assert!(!links.is_in_loader_table(BASE + 0x100 + 16 * 24));

        let few = Links::of_raw_image(BASE, &relocated_image(15), Isa::Aarch64);
        assert_eq!(word(&few, BASE + 8), Some(0), "a short run can be chance");
        let elsewhere = Links::of_raw_image(0, &relocated_image(16), Isa::Aarch64);
        assert_eq!(word(&elsewhere, 8), Some(0), "the table is for another base");
    }

    #[test]
    fn any_image_gives_relocations_inside_it() {
        bolero::check!().with_type::<(Vec<u8>, u8)>().for_each(|(bytes, entries)| {
            let mut image = relocated_image((entries % 40).into());
            image.truncate(0x100 + usize::from(*entries) * 3);
            image.extend(bytes);
            for run in relative_relocations(BASE, &image, Isa::Aarch64) {
                let extent = BASE..BASE + image.len() as u64;
                assert!(run.table.end <= extent.end);
                assert!(run.stored.iter().all(|(word, _)| extent.contains(word)));
            }
        });
    }

    /// A word is read at its alignment, in its byte order, and where a
    /// relocation writes it, as the address the relocation stores.
    #[test]
    fn a_word_reads_as_the_loader_leaves_it() {
        // Two bytes before the first aligned word, and one after the last.
        let data = vec![0xaa, 0xbb, 1, 2, 3, 4, 0, 0, 0, 0, 5];
        let links = Links {
            relocated: BTreeMap::from([(0x108, 0x4000)]),
            ..Links::of_parts(vec![(0x102, data)], BTreeMap::new())
        };
        let words = |order| links.words(Width::Bits32, order).collect::<Vec<_>>();
        assert_eq!(words(ByteOrder::Little), [(0x104, 0x0403_0201), (0x108, 0x4000)]);
        assert_eq!(words(ByteOrder::Big), [(0x104, 0x0102_0304), (0x108, 0x4000)]);
        let wide = Links::of_parts(vec![(0x100, (1..=9).collect())], BTreeMap::new());
        let words: Vec<_> = wide.words(Width::Bits64, ByteOrder::Little).collect();
        assert_eq!(words, [(0x100, 0x0807_0605_0403_0201)]);
        assert_eq!(Links::default().words(Width::Bits64, ByteOrder::Big).count(), 0);
    }

    /// A 32-bit PowerPC stub reads its slot from the table that its
    /// caller holds in `r30`, back from it as far as the stub says.
    #[test]
    fn a_powerpc_stub_finds_its_slot_from_the_table_of_its_caller() {
        use hereticus_il::arch::powerpc::PowerPc;
        // lwz r11, -0x7d9c(r30); mtctr r11; bctr; nop
        let stub: Vec<u8> = [0x817e_8264_u32, 0x7d69_03a6, 0x4e80_0420, 0x6000_0000]
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect();
        let slots = BTreeMap::from([(0x300b0, "strlen".to_string())]);
        let links = Links::of_parts(vec![(0x12470, stub)], slots);
        assert_eq!(links.stub_callee_through(&PowerPc::BIG, 0x12470, 0x37e4c), Some("strlen"));
        assert_eq!(links.stub_callee_through(&PowerPc::BIG, 0x12470, 0x37e50), None, "no slot");
        assert_eq!(links.stub_callee_through(&PowerPc::BIG, 0x12474, 0x37e4c), None, "no stub");
    }

    #[test]
    fn a_local_renamed_to_a_number_names_nothing() {
        assert!(is_renamed_local("_0"));
        assert!(is_renamed_local("_17"));
        assert!(!is_renamed_local("_"));
        assert!(!is_renamed_local("_init"));
        assert!(!is_renamed_local("ptm_ioctl"));
    }

    #[test]
    fn text_is_printable_up_to_a_nul() {
        // 0x100 "%d", 0x103 "x", 0x105 two unprintable bytes, 0x108 "no end",
        // each after a NUL.
        let data = b"\0%d\0x\0\x01\x02\0no end\0".to_vec();
        let links = Links::of_parts(
            vec![(0xff, data), (0x1000, vec![b'a'; 300]), (0x2000, b"at start\0".to_vec())],
            BTreeMap::new(),
        );
        assert_eq!(links.text_at(0x100), Some("%d"));
        assert_eq!(links.text_at(0x103), None, "one byte is no text");
        assert_eq!(links.text_at(0x105), None, "not printable");
        assert_eq!(links.text_at(0x108), Some("no end"));
        assert_eq!(links.text_at(0x109), None, "not after a NUL");
        assert_eq!(links.text_holding(0x109), Some(("no end", 1)), "inside a text");
        assert_eq!(links.text_holding(0x10d), Some(("no end", 5)), "its last byte");
        assert_eq!(links.text_holding(0x100), Some(("%d", 0)), "a whole text");
        assert_eq!(links.text_holding(0x10e), None, "the NUL that ends it");
        assert_eq!(links.text_holding(0x1010), None, "no NUL near enough");
        assert_eq!(links.text_at(0x2000), None, "nothing before it says it starts");
        let read_only = Links { read_only_starts: BTreeSet::from([0x2000]), ..links.clone() };
        assert_eq!(read_only.text_at(0x2000), Some("at start"), "read-only data starts there");
        assert_eq!(links.text_at(0x1000), None, "no NUL near enough");
        assert_eq!(links.text_at(0x50), None, "not loaded");
    }

    /// A short text is sure where another text follows it, after fill.
    #[test]
    fn a_short_text_is_sure_only_in_a_pool() {
        // 0x100 "%d" then "%u"; 0x103 "%u" then fill and "%ld"; 0x10e "!e"
        // then a word that is no text; 0x114 "%s" at the end.
        let data = b"\0%d\0%u\0\0\0\0%ld\0\0!e\0\x01\x02\0%s\0".to_vec();
        let links = Links::of_parts(vec![(0xff, data)], BTreeMap::new());
        let sure = |address: u64| {
            let text = links.text_at(address).expect("a text");
            links.is_sure_text(address, text)
        };
        assert!(sure(0x100), "another text follows");
        assert!(sure(0x103), "a text follows the fill");
        assert!(sure(0x109), "long enough");
        assert!(!sure(0x10e), "a word of data follows");
        assert!(!sure(0x114), "nothing follows");
    }

    /// A raw image has no section to say where `.rodata` starts, so a text
    /// right after the last instruction of a function reads as a text.
    #[test]
    fn text_after_code_follows_an_end_of_function() {
        let after = |word: u32| {
            let mut data = word.to_le_bytes().to_vec();
            data.extend_from_slice(b"text\0");
            Links::of_parts(vec![(0x1000, data)], BTreeMap::new())
        };
        let (ret, nop, add) = (0xd65f_03c0, 0xd503_201f, 0x9100_0400);
        assert_eq!(after(ret).text_after_code(&Aarch64, 0x1004), Some("text"), "after a return");
        assert_eq!(after(nop).text_after_code(&Aarch64, 0x1004), Some("text"), "after padding");
        assert_eq!(after(add).text_after_code(&Aarch64, 0x1004), None, "inside a function");
        assert_eq!(after(ret).text_after_code(&Aarch64, 0x1005), None, "not after a NUL");
        assert_eq!(after(ret).text_after_code(&Aarch64, 0x1002), None, "no whole word before");
    }
}
