//! Find functions in a binary that has no symbol table.
//!
//! A shipped firmware image is usually stripped, so the symbol table that
//! `hereticus_image::obj` reads is not there. This module recovers the function
//! boundaries from the code and from what the linker left behind.
//!
//! Four sources, strongest first:
//!
//! 1. **The dynamic symbol table.** A shared library keeps it after
//!    stripping, because the loader links through it. It names each
//!    exported function, with its start and its end. A raw image has none.
//! 2. **The unwind index.** Where the ABI has one — ARM keeps it in
//!    `.ARM.exidx` — it holds one entry per function, each pointing at where
//!    that function starts. It survives stripping, and when it is there it is
//!    exact. Not every architecture defines one, and a compiler can leave it
//!    out.
//! 3. **Call targets.** Anything a call instruction jumps to is the start of a
//!    function, and so is the address a slot of the global offset table holds
//!    where a call goes through it. This finds what is called but misses
//!    what is not. In an
//!    object file, whose code sections hold only code, so does an address
//!    the code takes, as it takes the address of a callback, and one that a
//!    relocated word of data holds, as a table of callbacks does.
//! 4. **What follows a return or a tail call, and what looks like a
//!    prologue.** Code after a function ends usually starts a new one, and
//!    the architecture says which instruction opens one. This is the weakest
//!    source, so it only fills gaps the others left.
//!
//! Which section holds the unwind index, which instruction is a prologue and
//! which word is padding are all architecture specific, so this module asks
//! [`Recovery`] rather than deciding for itself.
//!
//! Recovery is a guess wherever the first two sources are missing. [`Recovered`]
//! records which source found each function so a caller can tell an exact
//! answer from an inferred one.
//!
//! # Not every return ends a function
//!
//! The obvious rule — a function starts after every return — cuts functions
//! apart, because most of them return from more than one place. Two things
//! keep that in check, and together they took a stripped kernel object from
//! ten recovered functions to exactly the four it holds:
//!
//! * A return that a branch reaches across is inside a function, since control
//!   flows past it.
//! * A prologue starts a function whatever precedes it. An error path can jump
//!   backwards over the end of its own function, and without this the function
//!   after it is lost.

use core::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget, SectionKind, SymbolKind};

use crate::arch::{
    CallTarget, DataAmongCode, DistantBlock, Memory, PointerEvidence, PreambleProof, Recovery,
    TableJumps, decode_all,
};
use crate::sets::{self, Hints};
use hereticus_il::arch::{Insn, InsnKind};
use hereticus_memory::AddressSpace;

/// Bytes in one ARM EHABI unwind entry: a function address and one word
/// that says how to unwind it.
const EXIDX_ENTRY_LEN: usize = 8;

/// The second word of an index entry for code that cannot be unwound.
const EXIDX_CANTUNWIND: u32 = 1;

/// The bit of that word that marks a description inside the entry.
const EXIDX_INLINE: u32 = 1 << 31;

/// One entry of an exception index: where a function starts, and whether the
/// entry describes it alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub address: u64,
    pub unwinding: Unwinding,
}

/// Whether an index entry describes how to unwind its function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwinding {
    /// The entry holds a short description of its function. A linker merges
    /// neighbouring entries with the same one, so the entry can cover
    /// several functions.
    Described,
    /// The description lies in a table of its own, as that of a C++ function
    /// with landing pads does. No linker merges such entries, so the next
    /// entry starts the next function.
    DescribedApart,
    /// The entry lists its function's start and end exactly, as call frame
    /// information does, so nothing but that function lies in its range.
    ///
    /// An unwind index lists only starts: code with no entry of its own,
    /// such as hand-written assembly in a kernel, runs on inside the range
    /// of the entry before.
    Listed,
    /// The code cannot be unwound. A linker merges neighbouring entries of
    /// this kind into one, so the entry can cover many functions. C built
    /// without unwind tables has only these.
    CannotUnwind,
}

/// How a function was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// The symbol table named it. Exact.
    Symbol,
    /// The unwind index listed it. Exact where it is present.
    ExceptionIndex,
    /// Something calls it, so it must be a function. Exact for what it finds.
    CallTarget,
    /// It opens with a sequence only a function entry runs. See
    /// [`Recovery::is_function_entry`].
    Entry,
    /// It follows the end of another function. A guess.
    AfterReturn,
    /// A vector table names it. Exact.
    Vector,
}

impl Source {
    /// Report whether this source states a fact rather than a guess.
    pub fn is_exact(self) -> bool {
        self != Self::AfterReturn
    }
}

/// A function found without help from the symbol table. It has no name: a
/// stripped binary has nothing to read one from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovered {
    /// The address of the first instruction.
    pub address: u64,
    /// The machine code, exactly the bytes of the function.
    pub code: Vec<u8>,
    /// What told the scan where the function starts.
    pub source: Source,
    /// The instruction set the function is in.
    pub set: InstructionSet,
}

/// The instruction set of a function the scan found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstructionSet {
    /// The set the scan reads the binary in.
    Main,
    /// The set that [`Recovery::other_set`] names, as the code of a binary
    /// that mixes two, and the PLT stubs of T32 and MIPS16e code. A stub that
    /// opens with a switch from the main set, as GNU `ld` writes one that
    /// T32 code calls, is in the main set.
    Other,
}

/// Find the functions in a binary with no usable symbol table.
///
/// Returns them in address order.
///
/// See RESEARCH.md, A16.
pub fn recover_functions(data: &[u8], arch: &dyn Recovery) -> Vec<Recovered> {
    recover_functions_with(data, arch, Linked::default())
}

/// [`recover_functions`], where `known` says more of the functions than the
/// file does, as the symbol table that a kernel keeps for itself.
pub fn recover_functions_with(data: &[u8], arch: &dyn Recovery, known: Linked) -> Vec<Recovered> {
    let Ok(file) = object::File::parse(data) else { return Vec::new() };

    // Only executable sections hold functions. A binary can hold several, as
    // `.text.hot` and `.text.unlikely` show, so take them all. The PLT is
    // read apart where its stubs are in another architecture.
    let stub_arch = arch.stub_arch();
    let mut stubs: Vec<(u64, &[u8])> = Vec::new();
    let mut code_sections: Vec<(u64, &[u8])> = Vec::new();
    for section in file.sections() {
        if section.kind() != SectionKind::Text || section.size() == 0 {
            continue;
        }
        let Ok(data) = section.data() else { continue };
        let is_plt = stub_arch.is_some() && section.name() == Ok(".plt");
        if is_plt { &mut stubs } else { &mut code_sections }.push((section.address(), data));
    }

    // Where the ABI has no index of its own, as on MIPS, the call frame
    // information of C++ and of C built with unwind tables serves as one.
    let mut index = exception_index(&file, arch);
    if index.is_empty() {
        index = pe_index(&file, arch);
    }
    if index.is_empty()
        && let Some(section) = file.section_by_name(".eh_frame")
        && let Ok(bytes) = section.data()
    {
        let order = if file.is_little_endian() {
            crate::unwind::ByteOrder::Little
        } else {
            crate::unwind::ByteOrder::Big
        };
        let ranges = crate::unwind::function_ranges(bytes, section.address(), order);
        index = index_from_ranges(&ranges, arch);
    }

    // Call frame information can list a whole PLT as one function, as it
    // does for i386, where each entry is a stub of its own.
    if let Some(size) = arch.plt_entry_size() {
        for section in file.sections() {
            let is_plt = section.name().is_ok_and(|name| name.starts_with(".plt"));
            if is_plt && section.kind() == SectionKind::Text {
                let range = section.address()..section.address() + section.size();
                index.extend(
                    range
                        .step_by(size as usize)
                        .map(|address| IndexEntry { address, unwinding: Unwinding::Listed }),
                );
            }
        }
        index.sort_by_key(|entry| entry.address);
    }

    // Where the unwind index lists a function at the end of the PLT, its
    // entry closes the last stub already.
    let plt = plt_index(&file, arch);
    if stub_arch.is_none() {
        let listed: BTreeSet<u64> = index.iter().map(|entry| entry.address).collect();
        index.extend(plt.iter().filter(|entry| !listed.contains(&entry.address)));
        index.sort_by_key(|entry| entry.address);
    }

    // Tables that code reads, such as those a `switch` jumps through, can
    // lie in any section the binary loads.
    let loaded: Vec<(u64, &[u8])> = file
        .sections()
        .filter(|section| section.address() != 0)
        .filter_map(|section| section.data().ok().map(|data| (section.address(), data)))
        .collect();

    let memory = Memory::new(&loaded);
    let mut linked = Linked {
        exported: exported_functions(&file, arch),
        pointers: relocated_pointers(&file, arch, &memory),
        slot_names: crate::dynamic::slot_names(&file, arch),
        in_other_set: known.in_other_set,
    };
    linked.exported.extend(known.exported);
    linked.pointers.extend(known.pointers);
    linked.slot_names.extend(known.slot_names);
    let mut found =
        recover_in_memory(&code_sections, &index, &linked, Regions::CodeOnly, arch, &memory);
    if let Some(stub_arch) = stub_arch
        && !stubs.is_empty()
    {
        let none = Linked::default();
        let found_stubs =
            recover_in_memory(&stubs, &plt, &none, Regions::CodeOnly, stub_arch, &memory)
                .into_iter()
                .map(|stub| match arch.switch_at_start(&stub.code, stub.address) {
                    Some(_) => stub,
                    None => Recovered { set: InstructionSet::Other, ..stub },
                });
        found.extend(found_stubs);
        found.sort_by_key(|recovered| recovered.address);
    }
    found
}

/// The index of a PE file: each function its exception directory lists,
/// each function it exports or its symbols name, and its entry point.
/// Empty where `file` is no PE file.
///
/// The directory leaves out each leaf function, and an export, a symbol or
/// the entry point is exact at its start only, so one with no entry of its own starts
/// a range that is scanned as code with no index.
fn pe_index(file: &object::File<'_>, arch: &dyn Recovery) -> Vec<IndexEntry> {
    let mut index = index_from_ranges(&crate::pe::function_ranges(file), arch);
    let listed: BTreeSet<u64> = index.iter().map(|entry| entry.address).collect();
    index.extend(
        crate::pe::exports(file)
            .into_iter()
            .map(|(address, _)| address)
            .chain(crate::pe::entry_point(file))
            .chain(crate::pe::symbol_starts(file))
            .filter(|address| !listed.contains(address))
            .map(|address| IndexEntry { address, unwinding: Unwinding::CannotUnwind }),
    );
    index.sort_by_key(|entry| entry.address);
    index.dedup_by_key(|entry| entry.address);
    index
}

/// The entries of each `.plt` of `file` whose stubs [`Recovery::plt_entries`]
/// finds, each listed alone: the first entry, the stubs, and the end of
/// the section. Where the stubs lie among the code, each code section is
/// read as [`raw_plt_index`] reads an image.
///
/// No symbol and no unwind entry names a stub, and a jump through a slot
/// is no return, so without this the scan lists the whole PLT of an ARM
/// library as one function. The end closes the last stub, so the index
/// says nothing of the code past it.
fn plt_index(file: &object::File<'_>, arch: &dyn Recovery) -> Vec<IndexEntry> {
    if arch.stub_place() == crate::arch::StubPlace::AmongCode {
        return file
            .sections()
            .filter(|section| section.kind() == SectionKind::Text)
            .filter_map(|section| Some((section.address(), section.data().ok()?)))
            .flat_map(|(base, code)| raw_plt_index(code, base, arch))
            .collect();
    }
    file.sections()
        .filter(|section| section.name() == Ok(".plt") && section.kind() == SectionKind::Text)
        .filter_map(|section| Some((section.address(), section.data().ok()?)))
        .flat_map(|(base, code)| {
            let stubs = arch.plt_entries(code, base);
            let Some(first_stub) = stubs.first().map(|stub| stub.start) else { return Vec::new() };
            let first_entry = (first_stub != base).then_some(base);
            let end = base + code.len() as u64;
            listed_plt(first_entry, stubs.iter().map(|stub| stub.start), end)
        })
        .collect()
}

/// The entries of each PLT in a raw image, `code` at `base`, as
/// [`plt_index`] lists them: each run of stubs that lie end to end, with
/// the first entry before it where [`Recovery::plt_header`] finds one.
///
/// The image has no section that says where a PLT lies, so the shape of
/// each stub says it. Measured on tinyxml2 for Thumb-2 as a raw image, the
/// scan cut the T32 prefix of a stub into two functions of a halfword and
/// some stubs in two, so a stub of one import paired with that of another.
pub fn raw_plt_index(code: &[u8], base: u64, arch: &dyn Recovery) -> Vec<IndexEntry> {
    let stubs = arch.plt_entries(code, base);
    stubs
        .chunk_by(|before, after| before.end == after.start)
        .flat_map(|run| {
            let first_stub = run[0].start;
            let header = arch.plt_header(code, base, first_stub);
            let end = run[run.len() - 1].end;
            listed_plt(header, run.iter().map(|stub| stub.start), end)
        })
        .collect()
}

/// The first entry of a PLT, where it is known, and each of its `stubs`,
/// listed alone, and its `end`, which closes the last stub.
fn listed_plt(
    first_entry: Option<u64>,
    stubs: impl Iterator<Item = u64>,
    end: u64,
) -> Vec<IndexEntry> {
    first_entry
        .into_iter()
        .chain(stubs)
        .map(|address| IndexEntry { address, unwinding: Unwinding::Listed })
        .chain([IndexEntry { address: end, unwinding: Unwinding::CannotUnwind }])
        .collect()
}

/// What a linked object file says about its functions, beyond its code.
#[derive(Clone, Debug, Default)]
pub struct Linked {
    /// Where each function the dynamic symbol table exports lies.
    pub exported: Vec<core::ops::Range<u64>>,
    /// The addresses the data holds, which the loader moves with the code,
    /// in runs of words that lie next to each other.
    pub pointers: Vec<Vec<u64>>,
    /// The symbol each slot of the global offset table holds, by the
    /// address of the slot.
    pub slot_names: BTreeMap<u64, String>,
    /// The starts of the exported functions in [`Recovery::other_set`].
    pub in_other_set: BTreeSet<u64>,
}

/// The addresses the words that relative relocations name hold.
///
/// A shared library moves where it loads, so the loader adds the load address
/// to each word of data that holds an address: a relocation with no symbol.
/// Where such a word holds an address in the code, it points at a function,
/// as a table of callbacks does: Lua keeps `str_find` in one.
///
/// The words come in runs of neighbours, as a table holds them, because a
/// table of labels inside one function looks like a table of callbacks
/// word by word: see [`taken_addresses`].
fn relocated_pointers(
    file: &object::File<'_>,
    arch: &dyn Recovery,
    memory: &Memory<'_>,
) -> Vec<Vec<u64>> {
    let width = arch.pointer_width() as u64;
    // A REL relocation keeps the address in the word, as ARM and MIPS do,
    // and a RELA one in the relocation, as AArch64 does.
    let mut words: Vec<(u64, u64)> = crate::dynamic::dynamic_relocations(file)
        .filter(|relocation| relocation.target == RelocationTarget::Absolute)
        .filter_map(|relocation| {
            let pointer = match relocation.addend {
                None => memory
                    .bytes(relocation.address, arch.pointer_width())
                    .map(|bytes| arch.read_pointer(bytes))?,
                Some(addend) => u64::try_from(addend).ok()?,
            };
            Some((relocation.address, pointer))
        })
        .collect();
    words.sort_unstable();
    words
        .chunk_by(|before, after| after.0 == before.0 + width)
        .map(|run| run.iter().map(|&(_, pointer)| pointer).collect())
        .collect()
}

/// Where each function the dynamic symbol table exports lies.
///
/// Stripping removes the symbol table but keeps the dynamic one, because the
/// loader needs it to link a shared library. So every exported function of a
/// stripped library is known, start and end. Measured on the releases built
/// for the tests, the scan alone missed the start of 843 of 27500 functions,
/// such as zlib's `crc32` after `crc32_z`, which ends with a jump back.
fn exported_functions(file: &object::File<'_>, arch: &dyn Recovery) -> Vec<core::ops::Range<u64>> {
    file.dynamic_symbols()
        .filter(|symbol| symbol.kind() == SymbolKind::Text && symbol.size() > 0)
        .filter(|symbol| symbol.section_index().is_some())
        .map(|symbol| symbol_range(arch, symbol.address(), symbol.size()))
        .collect()
}

/// The code a symbol of `size` bytes at `address` names.
///
/// ARM marks a Thumb function, and MIPS a MIPS16e one, by setting bit 0 of
/// its address. GCC can count that bit in the size of a MIPS16e function
/// too, as `XMLPrinter::Print` of tinyxml2 has 265 bytes of 264. Where an
/// instruction can be one byte, as on x86, a function can start and end at
/// any byte, and bit 0 marks nothing.
pub fn symbol_range(arch: &dyn Recovery, address: u64, size: u64) -> core::ops::Range<u64> {
    let start = symbol_address(arch, address);
    start..symbol_address(arch, start + size)
}

/// The address of the code a symbol at `address` names: see
/// [`symbol_range`].
pub fn symbol_address(arch: &dyn Recovery, address: u64) -> u64 {
    match arch.instruction_width() {
        1 => address,
        _ => address & !1,
    }
}

/// Turn the function ranges of call frame information into index entries.
///
/// Each range is described exactly. A gap after one holds code the table
/// does not list, such as hand-written assembly, so it is marked as an entry
/// that cannot unwind, which the scan searches as it would with no index.
///
/// A range of MIPS16e code starts at an address with bit 0 set, as a
/// pointer to such a function has it, so `arch` reads each end as one.
pub fn index_from_ranges(ranges: &[core::ops::Range<u64>], arch: &dyn Recovery) -> Vec<IndexEntry> {
    let ranges: Vec<core::ops::Range<u64>> = ranges
        .iter()
        .map(|range| arch.function_address(range.start)..arch.function_address(range.end))
        .collect();
    let mut entries = Vec::new();
    for (position, range) in ranges.iter().enumerate() {
        entries.push(IndexEntry { address: range.start, unwinding: Unwinding::Listed });
        let next = ranges.get(position + 1).map(|next| next.start);
        if next.is_none_or(|next| next > range.end) {
            entries.push(IndexEntry { address: range.end, unwinding: Unwinding::CannotUnwind });
        }
    }
    entries
}

/// Find the functions in code that is already located.
///
/// This is the part of recovery that needs no container format. A raw firmware
/// image is one region at whatever address it loads at, and has no exception
/// index, so it comes through here with an empty `exception_index`.
///
/// Each region is an address and the bytes stored there. Returns the functions
/// in address order, with empty names.
pub fn recover_from_regions(
    regions: &[(u64, &[u8])],
    exception_index: &[IndexEntry],
    arch: &dyn Recovery,
) -> Vec<Recovered> {
    let linked = Linked::default();
    recover_in_memory(
        regions,
        exception_index,
        &linked,
        Regions::CodeAndData,
        arch,
        &Memory::new(regions),
    )
}

/// What the regions given to the scan hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Regions {
    /// Only code, as the sections of an object file that it marks as code.
    CodeOnly,
    /// Code and data together, as a raw image holds them.
    CodeAndData,
}

/// A region of code, with its instructions decoded once for every pass of
/// the scan. A pass that decoded the region itself made the scan of a
/// library decode each instruction about eight times.
struct Region<'a> {
    base: u64,
    code: &'a [u8],
    insns: Vec<Insn>,
    /// What the other parts of the same raw image call in this one.
    called_from_others: Vec<u64>,
    /// What [`call_targets`] finds, kept from the first time.
    called: OnceCell<Vec<u64>>,
}

impl<'a> Region<'a> {
    /// Decode a region of a raw image, whose data decodes as branches too:
    /// see [`Recovery::forget_branches_in_data`].
    fn decode_with_data(arch: &dyn Recovery, base: u64, code: &'a [u8]) -> Self {
        let mut region = Self::decode(arch, base, code);
        arch.forget_branches_in_data(&mut region.insns);
        region
    }

    /// Decode `code`, and point each call and jump at the start of the
    /// function it enters: see [`Recovery::entered_function`].
    fn decode(arch: &dyn Recovery, base: u64, code: &'a [u8]) -> Self {
        let mut insns = decode_all(arch, code, base).0;
        for insn in &mut insns {
            if let InsnKind::Call { target: Some(target) }
            | InsnKind::Jump { target: Some(target) } = &mut insn.kind
            {
                *target = arch.entered_function(code, base, *target);
            }
        }
        Self { base, code, insns, called_from_others: Vec::new(), called: OnceCell::new() }
    }

    fn contains(&self, address: u64) -> bool {
        (self.base..self.base + self.code.len() as u64).contains(&address)
    }
}

/// Let each of `parts`, the code of one raw image, know what the others call
/// in it: the initial code of a kernel calls the rest of it past the data.
/// So does the code in the other set, which calls `switching`.
fn share_calls(arch: &dyn Recovery, parts: &mut [Region<'_>], switching: &[u64]) {
    if parts.len() < 2 && switching.is_empty() {
        return;
    }
    let called: BTreeSet<u64> = parts
        .iter()
        .flat_map(|part| direct_calls(arch, part))
        .chain(switching.iter().copied())
        .collect();
    for part in parts {
        part.called_from_others = called
            .range(part.base..part.base + part.code.len() as u64)
            .copied()
            .filter(|target| part.insns.binary_search_by_key(target, |insn| insn.address).is_ok())
            .collect();
    }
}

/// Find the functions in code that is already located, where `memory` holds
/// everything else the binary loads, for the tables the code reads, and
/// `linked` what an object file says about its functions.
///
/// Code in [`Recovery::other_set`] of `arch` is told apart and scanned in
/// that set: see [`crate::sets`].
///
/// See RESEARCH.md, A16.
pub fn recover_in_memory(
    regions: &[(u64, &[u8])],
    exception_index: &[IndexEntry],
    linked: &Linked,
    contents: Regions,
    arch: &dyn Recovery,
    memory: &Memory<'_>,
) -> Vec<Recovered> {
    let hints = Hints { exported: &linked.exported, in_other: &linked.in_other_set };
    let in_other = sets::other_ranges(arch, regions, hints);
    let whole = Scan {
        regions,
        image: None,
        exception_index,
        linked,
        called: &[],
        parts: Parts::of(contents),
        contents,
        memory,
    };
    let (Some(other), false) = (arch.other_set(), in_other.is_empty()) else {
        return recover_one_set(&whole, arch);
    };
    let (main_regions, other_regions) = split_by_set(regions, &in_other);
    let calls_from = |from: &dyn Recovery, regions: &[(u64, &[u8])]| -> Vec<u64> {
        regions.iter().flat_map(|&(base, code)| from.switching_calls(code, base)).collect()
    };
    let into_main = calls_from(other, &other_regions);
    let into_other = calls_from(arch, &main_regions);
    let distances_in = |arch: &dyn Recovery, regions: &[(u64, &[u8])]| -> BTreeSet<u64> {
        regions
            .iter()
            .flat_map(|&(base, code)| arch.distance_words(code, &decode_all(arch, code, base).0))
            .collect()
    };
    let mut distances = distances_in(arch, &main_regions);
    distances.extend(distances_in(other, &other_regions));
    let image = Image { regions, distances: &distances };
    // The stubs between the two sets are exact at both ends, as an export is.
    let mut linked = linked.clone();
    for &(base, code) in regions {
        linked.exported.extend(arch.veneers(code, base));
        linked.exported.extend(other.veneers(code, base));
    }
    let part = |regions, called| Scan {
        regions,
        linked: &linked,
        image: Some(image),
        called,
        parts: Parts::OfOneImage,
        ..whole
    };
    let mut found = recover_one_set(&part(&main_regions, &into_main), arch);
    found.extend(
        recover_one_set(&part(&other_regions, &into_other), other)
            .into_iter()
            .map(|function| Recovered { set: InstructionSet::Other, ..function }),
    );
    found.sort_by_key(|function| function.address);
    found
}

/// Split `regions` into the parts outside `in_other` and those inside, which
/// is in order.
#[allow(clippy::type_complexity)]
fn split_by_set<'a>(
    regions: &[(u64, &'a [u8])],
    in_other: &[core::ops::Range<u64>],
) -> (Vec<(u64, &'a [u8])>, Vec<(u64, &'a [u8])>) {
    let mut other_regions = Vec::new();
    let mut main_regions = Vec::new();
    for &(base, code) in regions {
        let end = base + code.len() as u64;
        let inside: Vec<core::ops::Range<u64>> = in_other
            .iter()
            .filter(|range| base <= range.start && range.end <= end)
            .cloned()
            .collect();
        main_regions.extend(without_data(base, code, &inside));
        other_regions.extend(inside.iter().map(|range| {
            (range.start, &code[(range.start - base) as usize..(range.end - base) as usize])
        }));
    }
    (main_regions, other_regions)
}

/// How the regions of a scan belong together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Parts {
    /// Each is a section, whose calls to another are left to the symbols and
    /// the index.
    OfSections,
    /// They are what is left of an image once its data, or its code in
    /// another set, is taken out, so each calls the others.
    OfOneImage,
}

impl Parts {
    fn of(contents: Regions) -> Self {
        match contents {
            Regions::CodeOnly => Self::OfSections,
            Regions::CodeAndData => Self::OfOneImage,
        }
    }
}

/// A whole image, whose pointers a scan of a part of it reads.
#[derive(Clone, Copy)]
struct Image<'a> {
    regions: &'a [(u64, &'a [u8])],
    /// The words that code of either set adds to `pc`. The scan of one set
    /// does not decode the code of the other that loads them, and in an image
    /// loaded near address 0 a distance reads as a pointer to a function.
    distances: &'a BTreeSet<u64>,
}

/// What a scan of one instruction set reads.
#[derive(Clone, Copy)]
struct Scan<'a> {
    /// The code to scan.
    regions: &'a [(u64, &'a [u8])],
    /// The image around `regions`, where they are the part of it in one set.
    image: Option<Image<'a>>,
    exception_index: &'a [IndexEntry],
    linked: &'a Linked,
    /// Where calls that switch into this set go.
    called: &'a [u64],
    parts: Parts,
    contents: Regions,
    memory: &'a Memory<'a>,
}

/// [`recover_in_memory`], in one instruction set.
fn recover_one_set(scan: &Scan<'_>, arch: &dyn Recovery) -> Vec<Recovered> {
    let &Scan { regions, image, exception_index, linked, called, parts, contents, memory } = scan;
    if regions.is_empty() {
        return Vec::new();
    }

    let mut starts: BTreeSet<(u64, Source)> = BTreeSet::new();
    // A vector table is data, and the code after it is read on its own, so
    // its words cannot put the decoder out of step. Each handler it names
    // starts a function.
    let mut split = Vec::with_capacity(regions.len());
    for &(base, code) in regions {
        let table =
            (contents == Regions::CodeAndData).then(|| arch.vector_table(code, base)).flatten();
        match table {
            Some(table) => {
                let length = (table.words.end - base) as usize;
                split.push((base, &code[..length]));
                split.push((table.words.end, &code[length..]));
                starts.extend(table.handlers.into_iter().map(|address| (address, Source::Vector)));
            }
            None => split.push((base, code)),
        }
    }
    let whole = split;
    let everything = image.map_or(whole.as_slice(), |image| image.regions);
    let known: BTreeSet<u64> = exception_index
        .iter()
        .map(|entry| entry.address)
        .chain(linked.exported.iter().map(|range| range.start))
        .collect();
    let split: Vec<(u64, &[u8])> = match contents {
        Regions::CodeAndData => whole
            .iter()
            .flat_map(|&(base, bytes)| {
                let data = arch.data_runs(bytes, base);
                without_data(base, bytes, &outside_known(data, &known))
            })
            .collect(),
        Regions::CodeOnly => whole.clone(),
    };
    let regions = split.as_slice();
    let no_distances = BTreeSet::new();
    let held = image.unwrap_or(Image { regions, distances: &no_distances });
    let mut decoded: Vec<Region<'_>> = regions
        .iter()
        .map(|&(base, code)| match contents {
            Regions::CodeAndData => Region::decode_with_data(arch, base, code),
            Regions::CodeOnly => Region::decode(arch, base, code),
        })
        .collect();
    if parts == Parts::OfOneImage {
        share_calls(arch, &mut decoded, called);
    }
    // The code after a run of replacements is a function, and no function
    // starts inside one.
    let replacements = match contents {
        Regions::CodeAndData => arch.replacement_code(regions),
        Regions::CodeOnly => Vec::new(),
    };
    starts.extend(
        replacements
            .iter()
            .filter_map(|range| past_padding(regions, range.end, arch))
            .map(|address| (address, Source::AfterReturn)),
    );
    // An exported function is exact at both ends, and what follows it,
    // past the padding, starts another function.
    for range in &linked.exported {
        starts.insert((range.start, Source::Symbol));
        starts.insert((range.end, Source::AfterReturn));
        if let Some(next) = past_padding(regions, range.end, arch) {
            starts.insert((next, Source::AfterReturn));
        }
    }
    for entry in exception_index {
        starts.insert((entry.address, Source::ExceptionIndex));
    }

    // An entry that describes its function lists it alone, so between two
    // such entries the index is the whole answer. Guessing there only invents
    // boundaries: an internal `bx lr` would split one function into two.
    //
    // An entry that cannot unwind may cover many functions, merged by the
    // linker, so its range is scanned as if there were no index. Measured on
    // zlib built as an ARM shared library, five such entries covered all 123
    // functions, and trusting them found 27.
    if !exception_index.is_empty() {
        let mut blind = cannot_unwind_ranges(exception_index);
        let described = described_ranges(exception_index);
        let merged = mergeable_ranges(exception_index);
        for region in &decoded {
            let (base, code) = (&region.base, region.code);
            // Code before the first entry of a region is listed by nothing,
            // so it is searched as a region with no index.
            let end = base + code.len() as u64;
            let first = exception_index
                .iter()
                .map(|entry| entry.address)
                .filter(|address| (*base..end).contains(address))
                .min()
                .unwrap_or(end);
            if first > *base {
                starts.insert((*base, Source::AfterReturn));
                blind.push(*base..first);
            }
            // An entry that lists its function exactly covers it to the next
            // entry, so a "call" into the middle of it is data that decodes
            // as one, or a `bal` that only reads the program counter. An
            // unwind index lists only starts, so it proves no such thing.
            // Measured on tinyxml2 for MIPS at -O3 as a raw image, one cut a
            // template function short, and its caller then read as changed.
            let taken =
                taken_addresses(arch, regions, held, contents, &linked.pointers, region, memory);
            let local = slot_call_targets(arch, region, memory);
            // A linker merges neighbouring entries with the same short
            // description, so one entry can cover several functions. In the
            // ARM kernel of OpenWrt 22.03.5 for the EX6100 v2, one covers
            // `genphy_read_abilities` and `phy_probe`, which nothing calls,
            // and which only `movw` and `movt` name. In a raw image the
            // addresses that code forms reach data too, so only one that
            // follows the end of a function counts. So does a pointer to a
            // handler that a structure of the data holds.
            let formed = match contents {
                Regions::CodeAndData if !merged.is_empty() => {
                    let end = region.base + region.code.len() as u64;
                    let in_code = AddressSpace::of_raw_image(region.base, end - region.base);
                    let pool = data_words(arch, memory, region.base..end, &region.insns);
                    arch.data_addresses(region.code, &region.insns, &in_code, memory)
                        .into_iter()
                        .chain(pointers_in_data(arch, region, &pool))
                        .filter(|address| range_around(&merged, *address).is_some())
                        .filter(|&address| follows_an_end(arch, &region.insns, &pool, address))
                        .filter(|&address| !lies_inside_a_body(&region.insns, address))
                        .collect()
                }
                _ => Vec::new(),
            };
            let found = call_targets(arch, region).into_iter().chain(taken).chain(local);
            for address in found.chain(formed) {
                if range_around(&described, address).is_none_or(|range| range.start == address) {
                    starts.insert((address, Source::CallTarget));
                }
            }
            for address in starts_after_returns_in(arch, region, memory, linked) {
                if blind.iter().any(|range| range.contains(&address))
                    || contents == Regions::CodeAndData && range_around(&merged, address).is_some()
                {
                    starts.insert((address, Source::AfterReturn));
                }
            }
            for address in function_entries(arch, region) {
                if blind.iter().any(|range| range.contains(&address)) {
                    starts.insert((address, Source::Entry));
                }
            }
        }
        let starts = at_patch_sites(starts, arch, &decoded);
        let starts = outside_replacements(within_exports(starts, &linked.exported), &replacements);
        let starts = outside_pool_spans(starts, arch, &decoded, memory);
        return build_functions(&starts, regions, arch);
    }

    for region in &decoded {
        let taken =
            taken_addresses(arch, regions, held, contents, &linked.pointers, region, memory);
        let local = slot_call_targets(arch, region, memory);
        for address in call_targets(arch, region).into_iter().chain(taken).chain(local) {
            starts.insert((address, Source::CallTarget));
        }
        for address in function_entries(arch, region) {
            starts.insert((address, Source::Entry));
        }
        for address in starts_after_returns_in(arch, region, memory, linked) {
            starts.insert((address, Source::AfterReturn));
        }
        // A region begins with a function unless something says otherwise.
        starts.insert((region.base, Source::AfterReturn));
    }

    // Where a pointer to code has no tag, as on MIPS32 and A32, a run of
    // words that point into the code is a table of functions where most of
    // its targets already start one: a `switch` keeps a run of labels too,
    // which start none. In the MIPS kernels of OpenWrt 22.03.2,
    // `tcp_v4_early_demux` starts right after a branch back into
    // `tcp_v4_get_syncookie`, nothing calls it, and only `tcp_protocol`
    // points at it, with two handlers whose starts follow returns.
    if contents == Regions::CodeAndData && arch.tagged_function(1).is_none() {
        let known: BTreeSet<u64> = starts.iter().map(|&(address, _)| address).collect();
        for region in &decoded {
            let end = region.base + region.code.len() as u64;
            let width = arch.instruction_width() as u64;
            // In a raw image, the region holds the data too, so a run of
            // pointers to texts reads as one into the code. A start of a
            // function follows the end of the one before it.
            let lone = match arch.pointer_evidence() {
                PointerEvidence::Tables => Vec::new(),
                PointerEvidence::LoneWords => {
                    let mut lone = lone_pointers(arch, everything, region);
                    lone.extend(formed_in_code(arch, region, memory));
                    lone
                }
            };
            let named = function_tables(arch, everything, region.base..end, &known)
                .into_iter()
                .chain(lone)
                .filter(|address| {
                    region
                        .insns
                        .binary_search_by_key(address, |insn| insn.address)
                        .is_ok_and(|index| !arch.is_padding(&region.insns[index]))
                })
                .filter(|address| address % width == 0 && !known.contains(address))
                .filter(|&address| follows_an_end(arch, &region.insns, &BTreeSet::new(), address))
                .filter(|&address| !lies_inside_a_body(&region.insns, address));
            starts.extend(named.map(|address| (address, Source::CallTarget)));
        }
    }

    let starts = at_patch_sites(starts, arch, &decoded);
    let starts = outside_replacements(within_exports(starts, &linked.exported), &replacements);
    let starts = outside_pool_spans(starts, arch, &decoded, memory);
    build_functions(&starts, regions, arch)
}

/// The parts of `runs` that lie outside the span of the `known` functions
/// in each. A kernel holds the image of the vDSO among its data.
fn outside_known(
    runs: Vec<core::ops::Range<u64>>,
    known: &BTreeSet<u64>,
) -> Vec<core::ops::Range<u64>> {
    /// Room for the last of the known functions, whose end is not known.
    const LAST_FUNCTION: u64 = 0x1000;
    runs.into_iter()
        .flat_map(|run| {
            let first = known.range(run.clone()).next().copied().unwrap_or(run.end);
            let last = known.range(run.clone()).next_back().copied().unwrap_or(run.end);
            let after = last.saturating_add(LAST_FUNCTION).min(run.end);
            [run.start..first, after..run.end]
        })
        .filter(|part| !part.is_empty())
        .collect()
}

/// The parts of the region `code`, loaded at `base`, between the `data` runs
/// in it, which are in order.
fn without_data<'a>(
    base: u64,
    code: &'a [u8],
    data: &[core::ops::Range<u64>],
) -> Vec<(u64, &'a [u8])> {
    let end = base + code.len() as u64;
    let starts = core::iter::once(base).chain(data.iter().map(|run| run.end));
    let ends = data.iter().map(|run| run.start).chain([end]);
    starts
        .zip(ends)
        .filter(|(start, end)| start < end)
        .map(|(start, end)| (start, &code[(start - base) as usize..(end - base) as usize]))
        .collect()
}

/// The first address from `address` on that holds no padding, in the
/// region that holds `address`, or `None` where padding runs to its end.
///
/// A linker pads after a function to align the next. GCC for Thumb-2 pads
/// with `nop` and zero halfwords, and `trim_padding` keeps zeros there, as
/// a pool can end with them. A start at the padding made a function of it,
/// and where the padding was `nop`s it took in the function after it too:
/// measured on zlib 1.2.11 by clang for Thumb-2, `crc32_combine_`. A word
/// of data that decodes as padding is not padding, but no start is guessed
/// inside a pool: see [`outside_pool_spans`].
fn past_padding(regions: &[(u64, &[u8])], address: u64, arch: &dyn Recovery) -> Option<u64> {
    let &(base, code) = regions
        .iter()
        .find(|&&(base, code)| (base..base + code.len() as u64).contains(&address))?;
    let from = |mut offset: usize| {
        core::iter::from_fn(move || {
            let insn = arch.decode(code, offset, base + offset as u64).ok()?;
            offset += insn.bytes().len();
            Some(insn)
        })
    };
    let mut offset = usize::try_from(address - base).ok()?;
    let mut previous: Option<Insn> = None;
    while offset < code.len() {
        match arch.decode(code, offset, base + offset as u64) {
            Ok(insn) if pads_after(arch, previous.as_ref(), from(offset)) => {
                offset += insn.bytes().len();
                previous = Some(insn);
            }
            _ => return Some(base + offset as u64),
        }
    }
    None
}

/// Whether the first of `rest`, right after `previous`, is padding.
///
/// Go pads with fill that traps and opens some functions with `nop`, as
/// `internal/abi.(*Type).Len` for x86-64 and AArch64: so a `nop` after
/// such fill is the first work of a function. Clang puts 16 bytes of `nop`
/// between the fill and each function of a Linux kernel for x86-64, and one
/// trap can stand alone after a jump, against speculation, before `nop`s.
fn pads_after(
    arch: &dyn Recovery,
    previous: Option<&Insn>,
    rest: impl IntoIterator<Item = impl core::borrow::Borrow<Insn>>,
) -> bool {
    /// Compilers align each function to this where they pad with traps.
    const ALIGNMENT: u64 = 16;
    let mut rest = rest.into_iter();
    let Some(first) = rest.next() else { return false };
    let insn = first.borrow();
    if !arch.is_padding(insn) {
        return false;
    }
    let follows_fill =
        previous.is_some_and(|previous| arch.is_trap_fill(previous)) && !arch.is_trap_fill(insn);
    // A `nop` that a function opens with leaves the code after it out of line.
    !follows_fill
        || rest
            .find(|next| !arch.is_padding(next.borrow()))
            .is_some_and(|next| next.borrow().address.is_multiple_of(ALIGNMENT))
}

/// The width of a word of a literal pool or of a jump table, the widest
/// data [`data_words`] lists.
const WORD_WIDTH: u64 = 4;

/// Drop the guessed starts that fall between a load from a literal pool and
/// the word it loads.
///
/// A compiler puts a function's pool after its code, so all between is the
/// same function. A guess there splits it, as at an exception landing pad
/// after the return: only the unwind tables reach it. The pool then goes with
/// the second piece, apart from the code that tells its words are distances,
/// and each release reads as a changed constant. Measured on tinyxml2 read
/// as a raw Thumb-2 image, `XMLElement::~XMLElement` split so at each level.
fn outside_pool_spans(
    starts: BTreeSet<(u64, Source)>,
    arch: &dyn Recovery,
    regions: &[Region<'_>],
    memory: &Memory<'_>,
) -> BTreeSet<(u64, Source)> {
    let mut spans: Vec<(u64, u64)> = regions
        .iter()
        .flat_map(|region| {
            let (base, code, insns) = (region.base, region.code, region.insns.as_slice());
            // A pool word or a jump table can decode as a load from a pool,
            // which reaches nothing.
            let data = data_words(arch, memory, base..base + code.len() as u64, insns);
            let is_data = |address: u64| {
                data.range(address.saturating_sub(WORD_WIDTH - 1)..=address).next().is_some()
            };
            // So can data outside the code, but there a word that does not
            // decode soon follows. Code up to its pool reads whole, but for
            // an extension the decoder does not read, as NEON.
            let unreadable: Vec<u64> = insns
                .iter()
                .filter(|insn| {
                    insn.kind == InsnKind::Unknown
                        && !arch.is_unread_extension(insn)
                        && !is_data(insn.address)
                })
                .map(|insn| insn.address)
                .collect();
            let reads_whole = |from: u64, to: u64| {
                let first = unreadable.partition_point(|&address| address <= from);
                unreadable.get(first).is_none_or(|&address| address >= to)
            };
            arch.literal_pool_loads(insns)
                .into_iter()
                .filter(|&(load, word)| load < word && !is_data(load) && reads_whole(load, word))
                .collect::<Vec<_>>()
        })
        .collect();
    if spans.is_empty() {
        return starts;
    }
    spans.sort_unstable();
    // The farthest word that any load at or before each one reaches.
    let reach: Vec<u64> = spans
        .iter()
        .scan(0, |farthest, &(_, word)| {
            *farthest = (*farthest).max(word);
            Some(*farthest)
        })
        .collect();
    let inside_a_span = |address: u64| {
        let loads_before = spans.partition_point(|&(load, _)| load < address);
        loads_before > 0 && reach[loads_before - 1] >= address
    };
    starts
        .into_iter()
        .filter(|&(address, source)| source.is_exact() || !inside_a_span(address))
        .collect()
}

/// How many `nop`s open each function that `region` calls, where most open
/// with the same count: the place a compiler leaves so that a kernel can
/// trace the function. 0 where they do not.
///
/// The kernel of Ubuntu for AArch64 with Linux 6.3.0 has two there, so a
/// scan that takes them for padding finds each start 8 bytes late.
fn patch_site_length(arch: &dyn Recovery, region: &Region<'_>) -> usize {
    /// Fewer calls than this show no habit of the compiler.
    const LEAST_FUNCTIONS: usize = 32;
    /// No compiler leaves more, and alignment does.
    const MOST_NOPS: usize = 4;
    let insns = region.insns.as_slice();
    let called: BTreeSet<u64> = call_targets(arch, region).into_iter().collect();
    let mut functions_with = [0; MOST_NOPS + 1];
    for &address in &called {
        let first = insns.partition_point(|insn| insn.address < address);
        let nops = insns[first..]
            .iter()
            .take_while(|insn| arch.is_padding(insn) && !arch.is_trap_fill(insn))
            .count();
        if let Some(functions) = functions_with.get_mut(nops) {
            *functions += 1;
        }
    }
    (1..=MOST_NOPS)
        .find(|&nops| called.len() >= LEAST_FUNCTIONS && functions_with[nops] * 2 > called.len())
        .unwrap_or(0)
}

/// Move each guessed start to the first of the `nop`s that open its
/// function: see [`patch_site_length`]. More `nop`s before those align it.
fn at_patch_sites(
    starts: BTreeSet<(u64, Source)>,
    arch: &dyn Recovery,
    regions: &[Region<'_>],
) -> BTreeSet<(u64, Source)> {
    let sites: Vec<(&Region<'_>, usize)> = regions
        .iter()
        .map(|region| (region, patch_site_length(arch, region)))
        .filter(|&(_, nops)| nops > 0)
        .collect();
    let is_nop = |insn: &Insn| arch.is_padding(insn) && !arch.is_trap_fill(insn);
    let site_of = |address: u64| {
        sites.iter().find_map(|&(region, nops)| {
            let insns = region.insns.as_slice();
            let at = insns.binary_search_by_key(&address, |insn| insn.address).ok()?;
            let work = at + insns[at..].iter().take_while(|insn| is_nop(insn)).count();
            let site = insns.get(work.checked_sub(nops)?..work)?;
            site.iter().all(is_nop).then(|| site[0].address)
        })
    };
    starts
        .into_iter()
        .map(|(address, source)| match source {
            Source::AfterReturn => (site_of(address).unwrap_or(address), source),
            _ => (address, source),
        })
        .collect()
}

/// Drop the starts inside `replacements` that no symbol names, where the
/// ranges are in order and do not meet: see [`Recovery::replacement_code`].
///
/// The end of a range of call frame information is a start too, and in the
/// kernels of Android it lies there.
fn outside_replacements(
    starts: BTreeSet<(u64, Source)>,
    replacements: &[core::ops::Range<u64>],
) -> BTreeSet<(u64, Source)> {
    let is_inside = |address: u64| range_around(replacements, address).is_some();
    starts
        .into_iter()
        .filter(|&(address, source)| source == Source::Symbol || !is_inside(address))
        .collect()
}

/// Drop the starts that fall inside an exported function.
///
/// The dynamic symbol table gives such a function exactly, so what the scan
/// guessed inside it is wrong. Measured on Lua for Thumb-2, the doubles a
/// `vldr` loads after the return of `luaopen_math` started a function.
fn within_exports(
    starts: BTreeSet<(u64, Source)>,
    exported: &[core::ops::Range<u64>],
) -> BTreeSet<(u64, Source)> {
    let mut ranges = exported.to_vec();
    ranges.sort_unstable_by_key(|range| range.start);
    // The furthest end of the ranges up to each one. A kernel names tens of
    // thousands of functions, so a search of every range for each start
    // takes minutes.
    let furthest: Vec<u64> = ranges
        .iter()
        .scan(0, |end, range| {
            *end = range.end.max(*end);
            Some(*end)
        })
        .collect();
    let is_inside = |address: u64| {
        let before = ranges.partition_point(|range| range.start < address);
        before > 0 && address < furthest[before - 1]
    };
    starts.into_iter().filter(|&(address, _)| !is_inside(address)).collect()
}

/// Functions of the C library and of the C++ runtime that never return.
const NEVER_RETURN: [&str; 16] = [
    "abort",
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "__assert_fail",
    "__assert",
    "__stack_chk_fail",
    "__fortify_fail",
    "longjmp",
    "siglongjmp",
    "pthread_exit",
    "err",
    "errx",
    "__cxa_throw",
    "_Unwind_Resume",
];

/// The addresses of the calls among `insns` whose callee never returns, as
/// the slot it goes through, or the slot of the PLT stub it reaches, names
/// it.
fn calls_that_never_return(
    arch: &dyn Recovery,
    insns: &[Insn],
    memory: &Memory<'_>,
    slot_names: &BTreeMap<u64, String>,
) -> BTreeSet<u64> {
    if slot_names.is_empty() {
        return BTreeSet::new();
    }
    let never_returns =
        |slot: u64| slot_names.get(&slot).is_some_and(|name| NEVER_RETURN.contains(&name.as_str()));
    /// More bytes than any PLT stub holds.
    const STUB_BYTES: usize = 16;
    arch.call_targets(insns)
        .into_iter()
        .filter(|&(index, _)| matches!(insns[index].kind, InsnKind::Call { .. }))
        .filter(|(_, target)| match *target {
            Some(CallTarget::Slot(slot)) => never_returns(slot),
            Some(CallTarget::Address(address)) => {
                let stub = (1..=STUB_BYTES).rev().find_map(|length| memory.bytes(address, length));
                stub.and_then(|code| arch.stub_slot(code, address)).is_some_and(never_returns)
            }
            _ => false,
        })
        .map(|(index, _)| insns[index].address)
        .collect()
}

/// The addresses of the calls in `region` to the functions that it shows not
/// to return: a sure start of a function follows two or more of their calls,
/// and at least one in ten.
///
/// A static image names no callee, but in a kernel hundreds of functions end
/// with a call to `__stack_chk_fail`. One such call in ten is enough, as the
/// code after a call to `panic` is mostly a further block of the same
/// function. Of the functions that do return, none passed one in a hundred
/// in five MIPS kernels, where data that decodes as a call adds the few.
fn calls_before_starts(
    arch: &dyn Recovery,
    region: &Region<'_>,
    pool: &BTreeSet<u64>,
    sure_starts: &BTreeSet<u64>,
) -> Vec<u64> {
    const LEAST_STARTS: usize = 2;
    const MOST_CALLS_PER_START: usize = 10;
    let insns = region.insns.as_slice();
    let end = region.base + region.code.len() as u64;
    // In a relocatable object, each call with no target yet reads as one to
    // the first address.
    let calls = || {
        insns.iter().enumerate().filter_map(|(index, insn)| match insn.kind {
            InsnKind::Call { target: Some(target) }
                if region.base < target && target < end && !pool.contains(&insn.address) =>
            {
                Some((index, target))
            }
            _ => None,
        })
    };
    let starts_after = |index: usize| {
        insns
            .iter()
            .skip(index + 1 + arch.delay_slots(&insns[index]))
            .find(|insn| !arch.is_padding(insn) && !pool.contains(&insn.address))
            .is_some_and(|insn| sure_starts.contains(&insn.address))
    };
    let mut counts: BTreeMap<u64, (usize, usize)> = BTreeMap::new();
    for (index, target) in calls() {
        let (calls, starts) = counts.entry(target).or_default();
        *calls += 1;
        *starts += usize::from(starts_after(index));
    }
    let never_returns = |target: u64| {
        counts.get(&target).is_some_and(|&(calls, starts)| {
            starts >= LEAST_STARTS && starts * MOST_CALLS_PER_START >= calls
        })
    };
    calls()
        .filter(|&(_, target)| never_returns(target))
        .map(|(index, _)| insns[index].address)
        .collect()
}

/// The functions `code` calls through a slot of the global offset table
/// that holds an address in its own code.
///
/// MIPS PIC calls a function of its own this way, as it calls an import,
/// so no call names its target in its own bits and [`call_targets`] cannot
/// see it. The slot of an import holds no address in the code. Measured on
/// the releases built for the tests, Lua's `luaZ_init` is called only so,
/// after a function that ends with a jump back, and this found 12 more
/// function starts and invented none.
fn slot_call_targets(arch: &dyn Recovery, region: &Region<'_>, memory: &Memory<'_>) -> Vec<u64> {
    let (base, code, insns) = (region.base, region.code, region.insns.as_slice());
    let end = base + code.len() as u64;
    arch.call_targets(insns)
        .into_iter()
        .filter_map(|(_, target)| match target? {
            CallTarget::Slot(slot) => memory
                .bytes(slot, arch.pointer_width())
                .map(|bytes| arch.function_address(arch.read_pointer(bytes))),
            CallTarget::PageOffset { slot, offset } => {
                let page = arch.read_pointer(memory.bytes(slot, arch.pointer_width())?);
                let address = match arch.pointer_width() {
                    4 => u64::from((page as u32).wrapping_add(offset as u32)),
                    _ => page.wrapping_add(offset),
                };
                Some(arch.function_address(address))
            }
            CallTarget::Address(_) => None,
        })
        .filter(|target| (base..end).contains(target))
        .collect()
}

/// The addresses in code that `code` forms, as a function pointer is.
///
/// Code passes a function it does not call by its address: a callback, or a
/// handler it stores for later. Nothing calls such a function directly, so
/// no call names its start, but the code that takes its address does.
/// Measured on the releases built for the tests, as Lua's `str_find` and
/// expat's `element4` are, this found 40 more function starts and invented
/// none.
///
/// Only where the regions hold nothing but code: in a raw image, the address
/// of a variable lands in the regions too. Measured on the OpenWrt MIPS
/// kernels, it cut hundreds of pieces out of their data.
/// A table this long, of words in a row, may hold the labels of one
/// function rather than functions.
const LEAST_LABELS: usize = 4;

fn taken_addresses(
    arch: &dyn Recovery,
    regions: &[(u64, &[u8])],
    held: Image<'_>,
    contents: Regions,
    pointers: &[Vec<u64>],
    region: &Region<'_>,
    memory: &Memory<'_>,
) -> Vec<u64> {
    let (base, code, insns) = (region.base, region.code, region.insns.as_slice());
    let in_code = AddressSpace::from_ranges(
        regions.iter().map(|(start, bytes)| *start..*start + bytes.len() as u64),
    );
    let width = arch.instruction_width() as u64;
    let pool = data_words(arch, memory, base..base + code.len() as u64, insns);
    // A function starts where the one before it ended. A label inside a
    // function, or a constant that happens to fall in the code, follows code
    // that runs on into it.
    let ends_before = |address: u64| {
        let Ok(index) = insns.binary_search_by_key(&address, |insn| insn.address) else {
            return false;
        };
        let mut before = index;
        while before > 0
            && (arch.is_padding(&insns[before - 1]) || pool.contains(&insns[before - 1].address))
        {
            before -= 1;
        }
        // What ends a function ends it after its delay slots.
        let ends_at = |at: usize| {
            matches!(insns[at].kind, InsnKind::Return | InsnKind::Jump { .. })
                && at + 1 + arch.delay_slots(&insns[at]) == before
        };
        before == 0 || before < index || ends_at(before - 1) || (before >= 2 && ends_at(before - 2))
    };
    // Whether a jump through a register, not a return, ends the code right
    // before `address`, past padding and a pool.
    let follows_a_dispatch = |address: u64| {
        follows(arch, insns, &pool, address, |kind| kind == InsnKind::Jump { target: None })
    };
    let end = base + code.len() as u64;
    let formed = match contents {
        Regions::CodeOnly => {
            let formed = arch.data_addresses(code, insns, &in_code, memory);
            // Where a pointer to code says that it is one, as on Thumb, an
            // address without the tag is a label inside a function: clang for
            // ARMv6-M, which has no `tbb`, loads the cases of a `switch` from
            // a pool. Measured on zlib for Cortex-M0, these cut `deflate`.
            match arch.tagged_function(1) {
                Some(_) => {
                    formed.into_iter().filter_map(|address| arch.tagged_function(address)).collect()
                }
                None => formed,
            }
        }
        Regions::CodeAndData => Vec::new(),
    };
    let distances = || &arch.distance_words(code, insns) | held.distances;
    let tagged = match contents {
        Regions::CodeOnly => Vec::new(),
        Regions::CodeAndData if arch.tagged_function(1).is_none() => Vec::new(),
        Regions::CodeAndData => tagged_functions(arch, held.regions, &distances())
            .into_iter()
            .filter(|address| !held.distances.contains(address))
            .filter(|&address| {
                let opens_with_work = insns
                    .binary_search_by_key(&address, |insn| insn.address)
                    .is_ok_and(|index| !arch.is_padding(&insns[index]));
                opens_with_work
                    && !points_at_text(memory, address + 1)
                    && !lies_inside_a_body(insns, address)
            })
            .collect(),
    };
    // A relocated pointer to a T32 function has bit 0 set, as a word of a
    // table of callbacks does, and one without it is a label. GCC keeps the
    // labels of a computed `goto` so, and sets bit 0 before it jumps: the
    // `disptab` of Lua 5.4's `luaV_execute`.
    //
    // Where a pointer does not say, the table does. A function follows a
    // return or a tail call, but a label mostly follows the jump through a
    // register that ends the case before: in A32, each case of
    // `luaV_execute` ends with `mov pc, r3` to the next.
    // Measured on Lua 5.4 of Debian 13 for armel, the labels otherwise cut
    // `luaV_execute` in 90 pieces.
    let pointed = pointers
        .iter()
        .map(|run| -> Vec<u64> {
            match arch.tagged_function(1) {
                Some(_) => {
                    run.iter().filter_map(|&pointer| arch.tagged_function(pointer)).collect()
                }
                None => run.clone(),
            }
        })
        .filter(|run| {
            let here: Vec<u64> =
                run.iter().copied().filter(|address| (base..end).contains(address)).collect();
            let after_dispatch =
                here.iter().filter(|&&address| follows_a_dispatch(address)).count();
            here.len() < LEAST_LABELS || after_dispatch * 2 <= here.len()
        })
        .flatten();
    formed
        .into_iter()
        .chain(pointed)
        .chain(tagged)
        .filter(|address| (base..end).contains(address))
        .filter(|address| address % width == 0 && ends_before(*address))
        .collect()
}

/// The functions that the aligned words of `regions` point at, where a
/// word says that it points at code.
///
/// The words of `distances` are left out, as bit 0 of a distance says
/// nothing. So are the words that go on with a text: in an image loaded near
/// address 0, the tail `"ue"` of `"true"` reads as the address 0x6575.
fn tagged_functions(
    arch: &dyn Recovery,
    regions: &[(u64, &[u8])],
    distances: &BTreeSet<u64>,
) -> Vec<u64> {
    let width = arch.pointer_width();
    regions
        .iter()
        .flat_map(|&(start, bytes)| {
            let skip = (start.next_multiple_of(width as u64) - start) as usize;
            let words = bytes.get(skip..).unwrap_or_default().chunks_exact(width);
            let before = (skip..)
                .step_by(width)
                .map(|offset| offset.checked_sub(1).and_then(|at| bytes.get(at)).copied());
            words.zip(before).zip((start + skip as u64..).step_by(width))
        })
        .filter(|&((word, before), address)| {
            let goes_on_with_text = before.is_some_and(is_printable) && is_printable(word[0]);
            !distances.contains(&address) && !goes_on_with_text
        })
        .filter_map(|((word, _), _)| arch.tagged_function(arch.read_pointer(word)))
        .collect()
}

/// Whether the instruction at `address` follows a return or a jump, past
/// its delay slots, and past padding and the words of `pool`.
fn follows_an_end(arch: &dyn Recovery, insns: &[Insn], pool: &BTreeSet<u64>, address: u64) -> bool {
    let ends = |kind| matches!(kind, InsnKind::Return | InsnKind::Jump { .. });
    follows(arch, insns, pool, address, ends)
}

/// Whether the instruction at `address` follows one whose kind is `wanted`,
/// past its delay slots, and past padding and the words of `pool`.
fn follows(
    arch: &dyn Recovery,
    insns: &[Insn],
    pool: &BTreeSet<u64>,
    address: u64,
    wanted: impl Fn(InsnKind) -> bool,
) -> bool {
    let Ok(index) = insns.binary_search_by_key(&address, |insn| insn.address) else {
        return false;
    };
    let mut before = index;
    while before > 0
        && (arch.is_padding(&insns[before - 1]) || pool.contains(&insns[before - 1].address))
    {
        before -= 1;
    }
    // A `nop` in a delay slot reads as padding too, so the slots can end
    // after `before`.
    (1..=2).any(|back| {
        before.checked_sub(back).is_some_and(|at| {
            wanted(insns[at].kind)
                && (before..=index).contains(&(at + 1 + arch.delay_slots(&insns[at])))
        })
    })
}

/// The functions in `region` that its aligned words outside `pool` point at,
/// as the handlers of a structure. Empty where a pointer to code has a tag,
/// as [`tagged_functions`] reads those.
///
/// A kernel holds pointers to labels too, and each kind has its sign:
///
/// - An entry of the jump labels holds the address of a `nop` and that of
///   the code a jump there would reach, side by side and close together.
/// - The table of the `BUG` macro points at words that trap.
/// - The interpreter of BPF jumps through a table of its cases, so each case
///   follows such a jump.
fn pointers_in_data(arch: &dyn Recovery, region: &Region<'_>, pool: &BTreeSet<u64>) -> Vec<u64> {
    /// Longer than most functions, and shorter than the way from the code to
    /// the data.
    const SAME_FUNCTION: u64 = 0x4000;
    // An image that loads below its own length holds offsets that read as
    // addresses of its code. In tinyxml2 for ARM, which loads at 0x154, an
    // offset in the unwind index named the middle of `StrPair::~StrPair`.
    let offsets_read_as_addresses = region.base < region.code.len() as u64;
    if arch.tagged_function(1).is_some() || offsets_read_as_addresses {
        return Vec::new();
    }
    let insns = region.insns.as_slice();
    let width = arch.pointer_width();
    let code = region.base..region.base + region.code.len() as u64;
    let skip = (region.base.next_multiple_of(width as u64) - region.base) as usize;
    let words: Vec<u64> = region
        .code
        .get(skip..)
        .unwrap_or_default()
        .chunks_exact(width)
        .map(|word| arch.read_pointer(word))
        .collect();
    let opens_function = |address: u64| {
        let Ok(index) = insns.binary_search_by_key(&address, |insn| insn.address) else {
            return false;
        };
        let follows_a_dispatch = index.checked_sub(1).is_some_and(|before| {
            insns[before].kind == (InsnKind::Jump { target: None })
                && !arch.is_tail_call(&insns[before])
        });
        !follows_a_dispatch
            && !arch.is_padding(&insns[index])
            && !arch.is_trap(&insns[index])
            && !restores_what_it_did_not_save(arch, insns, address)
            && follows_an_end(arch, insns, pool, address)
    };
    let is_label = |position: usize| {
        let pointer = words[position];
        [position.checked_sub(1), Some(position + 1)]
            .into_iter()
            .flatten()
            .filter_map(|beside| words.get(beside))
            .any(|&beside| {
                beside != pointer
                    && code.contains(&beside)
                    && beside.abs_diff(pointer) < SAME_FUNCTION
                    && !follows_an_end(arch, insns, pool, beside)
            })
    };
    words
        .iter()
        .enumerate()
        .filter(|(_, pointer)| code.contains(pointer))
        .filter(|(position, _)| !pool.contains(&(region.base + (skip + position * width) as u64)))
        .filter(|&(position, &pointer)| opens_function(pointer) && !is_label(position))
        .map(|(_, &pointer)| pointer)
        .collect()
}

/// The addresses in `code` that a table of functions in `regions` names: a
/// run of two or more aligned words that each point into `code`, at least
/// half of whose distinct targets are in `known`.
fn function_tables(
    arch: &dyn Recovery,
    regions: &[(u64, &[u8])],
    code: core::ops::Range<u64>,
    known: &BTreeSet<u64>,
) -> Vec<u64> {
    let width = arch.pointer_width();
    let mut found = BTreeSet::new();
    for &(start, bytes) in regions {
        let skip = (start.next_multiple_of(width as u64) - start) as usize;
        let words = bytes.get(skip..).unwrap_or_default().chunks_exact(width);
        let mut run: BTreeSet<u64> = BTreeSet::new();
        let mut length = 0;
        let mut end_run = |run: &mut BTreeSet<u64>, length: &mut usize| {
            let named = run.iter().filter(|target| known.contains(target)).count();
            if *length >= 2 && named * 2 >= run.len() {
                found.extend(run.iter().copied());
            }
            run.clear();
            *length = 0;
        };
        for word in words {
            let value = arch.read_pointer(word);
            if code.contains(&value) {
                run.insert(value);
                length += 1;
            } else {
                end_run(&mut run, &mut length);
            }
        }
        end_run(&mut run, &mut length);
    }
    found.into_iter().collect()
}

/// The addresses in the code of `region` that a word of `regions` names, with
/// no pointer to code right before or after it.
///
/// A structure of operations with one handler set holds such a word. The
/// tables whose words name the middle of functions, as those of a `switch`,
/// of exception fixups and of kernel warnings, hold them in runs. Measured on
/// four MIPS kernels, 1347 of the 1348 lone words that named an unknown
/// address after the end of a function named a function.
///
/// A word among code is an instruction. In an image that loads near address
/// 0, `sll a2, v0, 1` of MIPS, 0x00023040, reads as an address in it.
fn lone_pointers(arch: &dyn Recovery, regions: &[(u64, &[u8])], region: &Region<'_>) -> Vec<u64> {
    let insns = region.insns.as_slice();
    let width = arch.pointer_width();
    let names_code = |word: &[u8]| {
        let address = arch.read_pointer(word);
        let first = insns.binary_search_by_key(&address, |insn| insn.address).ok()?;
        reads_as_code(&insns[first..]).then_some(address)
    };
    let is_among_code = |address: u64| {
        insns
            .binary_search_by_key(&address, |insn| insn.address)
            .is_ok_and(|at| reads_as_code(&insns[at..]) && follows_code(&insns[..at]))
    };
    regions
        .iter()
        .flat_map(|&(start, bytes)| {
            let first = start.next_multiple_of(width as u64);
            let skip = (first - start) as usize;
            let mut words = bytes.get(skip..).unwrap_or_default().chunks_exact(width);
            let mut before = None;
            let mut here = words.next().and_then(names_code);
            let mut alone = Vec::new();
            for (at, after) in (first..).step_by(width).zip(words.map(names_code).chain([None])) {
                if before.is_none() && after.is_none() && !is_among_code(at) {
                    alone.extend(here);
                }
                before = here;
                here = after;
            }
            alone
        })
        .collect()
}

/// The addresses that the code of `region` forms, where code is at them.
///
/// A callback that a function passes on, as `remove_one` in the kernel, is
/// named by nothing else.
fn formed_in_code(arch: &dyn Recovery, region: &Region<'_>, memory: &Memory<'_>) -> Vec<u64> {
    let insns = region.insns.as_slice();
    let space = AddressSpace::of_raw_image(region.base, region.code.len() as u64);
    arch.data_addresses(region.code, insns, &space, memory)
        .into_iter()
        .filter(|address| {
            insns
                .binary_search_by_key(address, |insn| insn.address)
                .is_ok_and(|first| reads_as_code(&insns[first..]))
        })
        .collect()
}

/// Longer than most runs of code with no branch.
const LONGEST_RUN: usize = 64;

/// Whether `insns` run to a branch, a call or a return with no word that
/// does not decode. Data mostly holds such a word, or runs on with zeros.
fn reads_as_code(insns: &[Insn]) -> bool {
    insns
        .iter()
        .take(LONGEST_RUN)
        .find(|insn| insn.kind != InsnKind::Normal)
        .is_some_and(|insn| insn.kind != InsnKind::Unknown)
}

/// Whether `insns` end with a run of code, back to a branch, a call or a
/// return: see [`reads_as_code`].
fn follows_code(insns: &[Insn]) -> bool {
    insns
        .iter()
        .rev()
        .take(LONGEST_RUN)
        .find(|insn| insn.kind != InsnKind::Normal)
        .is_some_and(|insn| insn.kind != InsnKind::Unknown)
}

/// Whether the bytes of `code`, which loads at `address`, are a function
/// rather than a variable, where one of the two is known to start there.
///
/// Up to the first branch, few instructions of a function are zeros or do
/// not decode. Some do not, as the decoder reads no extension in full.
pub fn holds_a_function(arch: &dyn Recovery, code: &[u8], address: u64) -> bool {
    /// One bad instruction, and one more in this many, still read as code.
    const INSNS_PER_BAD_ONE: usize = 8;
    let mut offset = 0;
    let (mut seen, mut bad) = (0, 0);
    while seen < LONGEST_RUN {
        let Ok(insn) = arch.decode(code, offset, address.wrapping_add(offset as u64)) else {
            break;
        };
        offset += insn.bytes().len();
        seen += 1;
        match insn.kind {
            InsnKind::Unknown => bad += 1,
            InsnKind::Normal => bad += usize::from(insn.bytes().iter().all(|&byte| byte == 0)),
            _ => break,
        }
    }
    seen > 0 && bad <= 1 + seen / INSNS_PER_BAD_ONE
}

/// Whether local branches cross `address` both ways, as they cross a label
/// inside a loop or between the arms of an `if`.
///
/// A tail call is a jump, so the branch that crosses forward must be one that
/// can fall through. Then a short tail call between two small functions does
/// not count, and a start that a word in a byte table seems to point at, such
/// as the tail of Lua's `luaP_opmodes`, still does.
fn lies_inside_a_body(insns: &[Insn], address: u64) -> bool {
    /// Longer than this, a branch is likely a tail call, not a local one.
    const REACH: u64 = 256;
    let first = insns.partition_point(|insn| insn.address < address.saturating_sub(REACH));
    let last = insns.partition_point(|insn| insn.address <= address.saturating_add(REACH));
    let (mut forward, mut backward) = (false, false);
    for insn in &insns[first..last] {
        let source = insn.address;
        match insn.kind {
            InsnKind::Branch { target: Some(target) } if target.abs_diff(source) <= REACH => {
                forward |= source < address && address < target;
                backward |= target < address && address < source;
            }
            InsnKind::Jump { target: Some(target) } if target.abs_diff(source) <= REACH => {
                backward |= target < address && address < source;
            }
            _ => {}
        }
    }
    forward && backward
}

/// Whether `address` holds a text of two or more printable bytes up to a
/// NUL.
///
/// A pointer to a text at an odd address has bit 0 set too, as a pointer
/// to a T32 function has.
fn points_at_text(memory: &Memory<'_>, address: u64) -> bool {
    /// Longer than any format or message.
    const LONGEST: u64 = 256;
    let length = (0..=LONGEST)
        .map_while(|offset| memory.bytes(address + offset, 1).map(|byte| byte[0]))
        .take_while(|&byte| byte != 0 && (is_printable(byte) || b"\t\n\r".contains(&byte)))
        .count() as u64;
    (2..LONGEST).contains(&length)
        && memory.bytes(address + length, 1).is_some_and(|byte| byte[0] == 0)
}

fn is_printable(byte: u8) -> bool {
    byte.is_ascii_graphic() || byte == b' '
}

/// Turn a set of start addresses into functions that reach the next start.
fn build_functions(
    starts: &BTreeSet<(u64, Source)>,
    code_sections: &[(u64, &[u8])],
    arch: &dyn Recovery,
) -> Vec<Recovered> {
    // One address can come from several sources. Keep the strongest, which is
    // the first for a given address because `Source` sorts that way.
    let mut best: Vec<(u64, Source)> = Vec::new();
    for (address, source) in starts {
        if best.last().is_none_or(|(last, _)| last != address) {
            best.push((*address, *source));
        }
    }

    // A kernel function can open with a `nop` that the kernel turns into a
    // jump. Where a symbol or a call names it, a guess that steps over the
    // `nop` as padding is the same function. An unwind index does not, as
    // the end of its range is padding too.
    let opens_with_padding: BTreeSet<u64> = best
        .windows(2)
        .filter(|pair| matches!(pair[0].1, Source::Symbol | Source::CallTarget))
        .filter(|pair| pair[1].1 == Source::AfterReturn)
        .filter(|pair| past_padding(code_sections, pair[0].0, arch) == Some(pair[1].0))
        .map(|pair| pair[1].0)
        .collect();
    best.retain(|(address, _)| !opens_with_padding.contains(address));

    let mut out = Vec::new();
    // The end of the island of linker stubs the last guess opened.
    let mut island_end = 0;
    for (index, (address, source)) in best.iter().enumerate() {
        let Some((base, code)) = code_sections
            .iter()
            .find(|(base, data)| *address >= *base && *address < *base + data.len() as u64)
        else {
            continue;
        };
        // A guess, as the end of a range of call frame information is too:
        // see [`index_from_ranges`].
        let guessed = matches!(source, Source::AfterReturn | Source::ExceptionIndex);
        if guessed && *address < island_end {
            continue;
        }

        // A function runs to the next start in the same section, or to the
        // end of the section.
        let section_end = base + code.len() as u64;
        // The branch over an island of stubs ends a function to the scan, so
        // each stub after it is a guess too. The whole island is what the
        // branch jumps over.
        if guessed && let Some(over) = stub_island(arch, *base, code, *address) {
            island_end = over;
            continue;
        }
        let end = best[index + 1..]
            .iter()
            .map(|(next, _)| *next)
            .find(|next| *next > *address && *next <= section_end)
            .unwrap_or(section_end);

        let start_offset = (address - base) as usize;
        let end_offset = (end - base) as usize;
        let Some(bytes) = code.get(start_offset..end_offset) else { continue };

        // A function runs to the next one, but the linker aligns functions,
        // so the gap between them holds padding. Keeping it would make a
        // function look changed when only its neighbour moved.
        let bytes = keep_loaded_words(arch, *address, bytes, arch.trim_padding(bytes).len());
        if bytes.is_empty() {
            continue;
        }
        // A guess that holds only padding is the gap between two functions.
        if *source == Source::AfterReturn
            && past_padding(&[(*address, bytes)], *address, arch).is_none()
        {
            continue;
        }
        // So is a guess of a word or two that can open no function: data
        // between two functions, as the distance clang keeps before a
        // PowerPC PIC function, which the end of an unwind range before it
        // otherwise starts as a function of its own.
        let width = arch.instruction_width();
        if *source != Source::Symbol
            && bytes.len() <= 2 * WORD_WIDTH as usize
            && bytes.chunks(width).all(|word| !arch.may_open_function(word))
        {
            continue;
        }

        out.push(Recovered {
            address: *address,
            code: bytes.to_vec(),
            source: *source,
            set: InstructionSet::Main,
        });
    }

    out
}

/// The end of the island of linker stubs at `address` of the section `code`
/// at `base`, where one is there: the target of the branch that opens it.
/// See [`Recovery::is_stub_island`].
fn stub_island(arch: &dyn Recovery, base: u64, code: &[u8], address: u64) -> Option<u64> {
    /// More than any island holds. A tail call can reach megabytes ahead,
    /// and to decode the code up to its target for each one took a minute on
    /// the raw image of a kernel.
    const MOST_ISLAND_BYTES: usize = 1 << 16;
    let start = usize::try_from(address - base).ok()?;
    let first = arch.decode(code, start, base).ok()?;
    let InsnKind::Jump { target: Some(target) } = first.kind else { return None };
    let end = usize::try_from(target.checked_sub(base)?).ok()?.min(code.len());
    if end.checked_sub(start)? > MOST_ISLAND_BYTES {
        return None;
    }
    let bytes = arch.trim_padding(code.get(start..end)?);
    let (insns, _) = decode_all(arch, bytes, address);
    arch.is_stub_island(&insns, address + bytes.len() as u64).then_some(target)
}

/// The bytes of the function at `address`, cut at `trimmed` but for the
/// pool words its code loads.
///
/// A pool word can hold zero, as the offset of a thread local variable
/// does, and zero is also what a linker pads with. Measured on libjpeg-turbo
/// of Debian 13 for armel, each `jsimd_can_*` function lost its last pool
/// word so.
fn keep_loaded_words<'a>(
    arch: &dyn Recovery,
    address: u64,
    bytes: &'a [u8],
    trimmed: usize,
) -> &'a [u8] {
    if trimmed == bytes.len() {
        return bytes;
    }
    let (insns, _) = decode_all(arch, &bytes[..trimmed], address);
    let loaded_end = arch
        .literal_pool_words(&insns)
        .into_iter()
        .filter_map(|word| usize::try_from(word.checked_sub(address)?).ok())
        .map(|offset| offset + WORD_WIDTH as usize)
        .filter(|&end| end <= bytes.len())
        .max()
        .unwrap_or(0);
    &bytes[..trimmed.max(loaded_end)]
}

/// Find the unwind index in a raw image, which a flash dump copies along
/// with the code.
///
/// Nothing says where it is, but it is easy to recognize: entries of two
/// words, the first an offset from itself to a function of the image, in
/// rising order, and the second `EXIDX_CANTUNWIND`, an unwind description
/// held inline with its top bit set, or an offset to one elsewhere in the
/// image. A run of `FEWEST_INDEX_ENTRIES` such entries does not happen by
/// chance.
///
/// Measured on tinyxml2 for ARM as a raw image, the scan without it joined
/// destructors and short functions that follow a call that does not return.
pub fn find_exception_index(data: &[u8], base: u64, arch: &dyn Recovery) -> Vec<IndexEntry> {
    /// The fewest entries a run needs to be taken for an index.
    const FEWEST_INDEX_ENTRIES: usize = 16;
    /// The personalities an inline description can name: 0, 1 and 2.
    const INLINE_PERSONALITIES: core::ops::RangeInclusive<u32> = 0x80..=0x82;
    /// The most zero fill words to step over, enough to align to 64 bytes.
    const MOST_FILL_WORDS: usize = 15;

    if arch.unwind_section().is_none() {
        return Vec::new();
    }
    let end = base + data.len() as u64;
    let in_image = |address: u64| address >= base && address < end;
    let order = arch.data_order();
    let word = |offset: usize| {
        data.get(offset..offset + 4)
            .map(|bytes| order.read_word([bytes[0], bytes[1], bytes[2], bytes[3]]))
    };
    let prel31 = |offset: usize, value: u32| {
        (value & 0x8000_0000 == 0)
            .then(|| (base + offset as u64).wrapping_add(sign_extend_31(value) as u64))
    };

    // The entry at `offset`, if it can be one.
    let entry = |offset: usize| -> Option<IndexEntry> {
        let (first, second) = (word(offset)?, word(offset + 4)?);
        let mut address = prel31(offset, first).filter(|&address| in_image(address))?;
        if !address.is_multiple_of(arch.instruction_width() as u64) {
            return None;
        }
        let unwinding = match second {
            EXIDX_CANTUNWIND => Unwinding::CannotUnwind,
            inline if INLINE_PERSONALITIES.contains(&(inline >> 24)) => Unwinding::Described,
            elsewhere => {
                prel31(offset + 4, elsewhere).filter(|&address| in_image(address))?;
                Unwinding::DescribedApart
            }
        };
        let word_at = |address: u64| word(usize::try_from(address - base).ok()?);
        let bytes_at = |address: u64| data.get(usize::try_from(address - base).ok()?..);
        // The last entry marks the end of `.text`, where the linker can put
        // zero fill before the next aligned section, as before `.plt`. What
        // follows the fill is code no entry lists.
        if unwinding == Unwinding::CannotUnwind {
            let mut skipped = 0;
            while skipped < MOST_FILL_WORDS && word_at(address) == Some(0) {
                address += 4;
                skipped += 1;
            }
        }
        // The entry names the first instruction of a function. A table of
        // small numbers otherwise reads as an index.
        if !arch.can_open_function(bytes_at(address)?) {
            return None;
        }
        Some(IndexEntry { address, unwinding })
    };

    let mut runs = Vec::new();
    let mut offset = 0;
    while offset + EXIDX_ENTRY_LEN <= data.len() {
        let run: Vec<IndexEntry> = (offset..data.len())
            .step_by(EXIDX_ENTRY_LEN)
            .map_while(entry)
            .scan(None, |previous: &mut Option<u64>, entry| {
                let rising = previous.is_none_or(|previous| entry.address > previous);
                *previous = Some(entry.address);
                rising.then_some(entry)
            })
            .collect();
        // An entry names a function, never the table itself. Zero fill
        // reads as a run of entries that each point at themselves.
        let span = base + offset as u64..base + (offset + run.len() * EXIDX_ENTRY_LEN) as u64;
        let outside = run.iter().all(|entry| !span.contains(&entry.address));
        // A table of one repeated number reads as entries whose targets rise
        // eight bytes at a time, in step with the entries: on Lua for ARM, 23
        // such pointed into the middle of `.text`. Functions of two
        // instructions are not that common.
        let in_step = run
            .windows(2)
            .filter(|pair| pair[1].address - pair[0].address == EXIDX_ENTRY_LEN as u64)
            .count();
        if run.len() >= FEWEST_INDEX_ENTRIES && outside && in_step * 2 <= run.len() {
            offset += run.len() * EXIDX_ENTRY_LEN;
            runs.push(run);
        } else {
            offset += 4;
        }
    }
    keep_whole_indexes(runs)
}

/// The runs that are whole indexes, longest first, their entries in one
/// list.
///
/// A table near the index can read as a shorter run whose functions fall
/// between those the index names: on tinyxml2 for Thumb-2, 17 such entries
/// came just before the index and split `XMLPrinter::PushAttribute`. A
/// second index, of another image, names functions of its own range, so a
/// run whose targets fall inside a longer run's range, but are not its
/// entries, is dropped.
fn keep_whole_indexes(mut runs: Vec<Vec<IndexEntry>>) -> Vec<IndexEntry> {
    runs.sort_by_key(|run| core::cmp::Reverse(run.len()));
    let mut kept: Vec<Vec<IndexEntry>> = Vec::new();
    for run in runs {
        let interleaves = kept.iter().any(|index| {
            let (first, last) = (index[0].address, index[index.len() - 1].address);
            run.iter().any(|entry| {
                (first..=last).contains(&entry.address)
                    && index.binary_search_by_key(&entry.address, |known| known.address).is_err()
            })
        });
        if !interleaves {
            kept.push(run);
        }
    }
    let mut found: Vec<IndexEntry> = kept.into_iter().flatten().collect();
    found.sort_by_key(|entry| entry.address);
    found
}

/// Read function addresses from the unwind index.
///
/// The architecture names the section, and reports `None` when its ABI has no
/// such table, which skips this source entirely.
///
/// The entry format read here is the one ARM EHABI defines: eight bytes, a
/// `PREL31` offset to the function then one word describing how to unwind it,
/// where `PREL31` is a signed 31-bit offset from the place the field itself
/// sits. An architecture whose table is laid out differently needs this parser
/// moved behind the trait as well; until one exists, the format stays here
/// with the rest of the scanning.
///
/// In a relocatable object the field holds the target directly, because the
/// relocation that would make it relative has not been applied. Both readings
/// are tried, and the one that lands inside a code section wins.
/// The address ranges that entries which list their function exactly cover:
/// from each such entry to the next entry.
fn described_ranges(index: &[IndexEntry]) -> Vec<core::ops::Range<u64>> {
    let mut sorted = index.to_vec();
    sorted.sort_by_key(|entry| entry.address);
    sorted
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.unwinding == Unwinding::Listed)
        .filter_map(|(position, entry)| {
            let end = sorted.get(position + 1)?.address;
            (end > entry.address).then_some(entry.address..end)
        })
        .collect()
}

/// The range that holds `address` among `ranges`, which are in order and do
/// not overlap. An index of a kernel gives tens of thousands.
fn range_around(ranges: &[core::ops::Range<u64>], address: u64) -> Option<&core::ops::Range<u64>> {
    let after = ranges.partition_point(|range| range.start <= address);
    ranges[..after].last().filter(|range| range.contains(&address))
}

/// The address ranges that entries with a short description cover, from each
/// such entry to the next: one function each, but where a linker merged the
/// entries of neighbours with the same description.
fn mergeable_ranges(index: &[IndexEntry]) -> Vec<core::ops::Range<u64>> {
    let mut sorted = index.to_vec();
    sorted.sort_by_key(|entry| entry.address);
    sorted
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.unwinding == Unwinding::Described)
        .filter_map(|(position, entry)| {
            let end = sorted.get(position + 1)?.address;
            (end > entry.address).then_some(entry.address..end)
        })
        .collect()
}

/// The address ranges that entries which cannot unwind cover: from each such
/// entry to the next entry, or to the end of the address space.
fn cannot_unwind_ranges(index: &[IndexEntry]) -> Vec<core::ops::Range<u64>> {
    let mut sorted = index.to_vec();
    sorted.sort_by_key(|entry| entry.address);

    sorted
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.unwinding == Unwinding::CannotUnwind)
        .map(|(position, entry)| {
            let end = sorted.get(position + 1).map_or(u64::MAX, |next| next.address);
            entry.address..end
        })
        .collect()
}

fn exception_index(file: &object::File<'_>, arch: &dyn Recovery) -> Vec<IndexEntry> {
    let Some(name) = arch.unwind_section() else { return Vec::new() };
    let Some(section) = file.section_by_name(name) else { return Vec::new() };
    let Ok(data) = section.data() else { return Vec::new() };

    let code_ranges: Vec<(u64, u64)> = file
        .sections()
        .filter(|candidate| candidate.kind() == SectionKind::Text && candidate.size() > 0)
        .map(|candidate| (candidate.address(), candidate.address() + candidate.size()))
        .collect();

    let in_code = |address: u64| code_ranges.iter().any(|(lo, hi)| address >= *lo && address < *hi);

    // An executable or shared object has had its relocations applied. A
    // relocatable object has not, so its `PREL31` fields still hold targets.
    let relocated = !matches!(file.kind(), object::ObjectKind::Relocatable);

    // The index is data, so BE8 keeps it big endian.
    let order = arch.data_order();
    let mut out = Vec::new();
    for (index, entry) in data.as_chunks::<EXIDX_ENTRY_LEN>().0.iter().enumerate() {
        let raw = order.read_word([entry[0], entry[1], entry[2], entry[3]]);
        let unwinding = match order.read_word([entry[4], entry[5], entry[6], entry[7]]) {
            EXIDX_CANTUNWIND => Unwinding::CannotUnwind,
            description if description & EXIDX_INLINE != 0 => Unwinding::Described,
            _ => Unwinding::DescribedApart,
        };

        // The top bit marks a "cannot unwind" entry, not part of the offset.
        let offset = sign_extend_31(raw & 0x7fff_ffff);
        let field_address = section.address() + (index * EXIDX_ENTRY_LEN) as u64;

        let relative = field_address.wrapping_add(offset as u64);
        let direct = u64::from(raw & 0x7fff_ffff);

        // A linked image holds a true `PREL31` offset, so the relative
        // reading is right, and it is the only one taken. A relocatable
        // object has not had its relocations applied, so the field still
        // holds the target itself, with the relative reading as a fallback
        // for an object that does not fit that pattern.
        //
        // A linked image gets no fallback because its last entry is a
        // sentinel the linker places at the end of the code, just outside
        // it. Read as a plain number instead, that field landed inside a
        // function of Lua built as an ARM shared library, and split it at a
        // different place in each release.
        let address = if relocated {
            in_code(relative).then_some(relative)
        } else if in_code(direct) {
            Some(direct)
        } else {
            in_code(relative).then_some(relative)
        };

        if let Some(address) = address {
            out.push(IndexEntry { address, unwinding });
        }
    }

    out
}

/// Sign extend a 31-bit value to a signed 64-bit one.
fn sign_extend_31(value: u32) -> i64 {
    const SIGN_BIT: u32 = 1 << 30;
    if value & SIGN_BIT != 0 { i64::from(value) - (1 << 31) } else { i64::from(value) }
}

/// Collect the addresses where a sequence opens that only a function entry
/// runs.
///
/// A function reached only through a pointer or the global offset table has
/// no call to name it, and one after a call that does not return, such as
/// `_Unwind_Resume`, follows no return. Measured on tinyxml2 for MIPS, both
/// joined two functions into one.
fn function_entries(arch: &dyn Recovery, region: &Region<'_>) -> Vec<u64> {
    arch.function_entries(&region.insns)
        .into_iter()
        .map(|address| arch.entered_function(region.code, region.base, address))
        .collect()
}

/// Collect the addresses that calls jump to.
///
/// Anything called is a function. This misses a function nothing calls, such
/// as an entry point or a handler reached through a table.
///
/// A call that points at itself is discarded. In a relocatable object the
/// linker has not filled in the target yet, so every such call encodes the
/// placeholder `bl .-8`, which reads back as the call site. Believing those
/// would make a function start at every call.
fn call_targets(arch: &dyn Recovery, region: &Region<'_>) -> Vec<u64> {
    region.called.get_or_init(|| read_call_targets(arch, region)).clone()
}

fn read_call_targets(arch: &dyn Recovery, region: &Region<'_>) -> Vec<u64> {
    direct_calls(arch, region)
        .into_iter()
        // A call out of this section goes somewhere this pass cannot see.
        .filter(|&target| region.contains(target))
        .chain(region.called_from_others.iter().copied())
        .filter(|&target| !pops_a_frame_it_did_not_make(arch, &region.insns, target))
        .collect()
}

/// The targets of the calls in `region`, and of the jumps that only a tail
/// call can be, inside `region` or not: see [`call_targets`].
fn direct_calls(arch: &dyn Recovery, region: &Region<'_>) -> Vec<u64> {
    let (base, code, insns) = (region.base, region.code, region.insns.as_slice());
    let end = base + code.len() as u64;

    // A pool word that decodes as a call names a target made of data bits.
    let regions = [(base, code)];
    let pool = data_words(arch, &Memory::new(&regions), base..end, insns);

    // A string decodes as instructions too, and on ARM it often reads as a
    // conditional call: `blvs` is `k` in its top byte. Measured on Lua for
    // ARM as a raw image, the text "ON\0k" in `.rodata` "called" the middle
    // of `luaopen_base` and split it. A real call word is almost never text.
    let is_text = |insn: &Insn| {
        usize::try_from(insn.address - base)
            .ok()
            .and_then(|offset| code.get(offset..offset + insn.bytes_len))
            .is_some_and(crate::raw::is_text)
    };

    // A tail call jumps to a PLT stub that nothing may call, and a stub is
    // plain to see: measured on zlib 1.2.12 built by GCC for ARM as a raw
    // image, `crc32_combine_gen64@plt` was reached only by `b`, and joined the
    // stub before it.
    let is_stub = |target: u64| {
        usize::try_from(target.wrapping_sub(base))
            .ok()
            .and_then(|offset| code.get(offset..))
            .is_some_and(|stub| arch.stub_slot(stub, target).is_some())
    };

    // Data decodes as conditional calls far more often than as plain ones.
    // In the ARM kernel of Arch Linux ARM for Linux 7.3.11, a lone
    // conditional call reached 2,636 places inside functions, and 29 starts
    // of functions. So where nothing tests the condition, it proves a start
    // only where another function ends.
    let proves_start = |index: usize, target: u64| {
        !arch.is_doubtful_call(insns, index) || follows_an_end(arch, insns, &pool, target)
    };

    insns
        .iter()
        .enumerate()
        .filter(|(_, insn)| !pool.contains(&insn.address) && !is_text(insn))
        .filter_map(|(index, insn)| match insn.kind {
            // A call to the next instruction only reads its own address, as
            // `call $+5` of 32-bit x86 PIC does: no function starts there.
            InsnKind::Call { target: Some(target) }
                if target == insn.address + insn.bytes_len as u64 =>
            {
                None
            }
            InsnKind::Call { target: Some(target) } => {
                proves_start(index, target).then_some((insn.address, target))
            }
            // An x86 compiler drops a jump to the next instruction, so only
            // the linker leaves one, in its long form: a tail call to the
            // function it put next. Measured on a static musl build, `recv`
            // ends with `jmp recvfrom` and `recvfrom` follows it. The short
            // form is written by hand, as NASM code of libjpeg-turbo does
            // to a label of its own.
            InsnKind::Jump { target: Some(target) }
                if arch.instruction_width() == 1
                    && insn.bytes_len == X86_LONG_JUMP_LEN
                    && target == insn.address + insn.bytes_len as u64 =>
            {
                Some((insn.address, target))
            }
            InsnKind::Jump { target: Some(target) } if is_stub(target) => {
                Some((insn.address, target))
            }
            _ => None,
        })
        .filter(|(address, target)| target != address)
        .filter(|&(address, target)| !is_inline_thunk(insns, address, target))
        .map(|(_, target)| target)
        .chain(arch.far_jump_targets(insns))
        .collect()
}

/// The length of an x86 `jmp rel32`.
const X86_LONG_JUMP_LEN: usize = 5;

/// Whether the call at `call` reaches a thunk inside its own function: a
/// short call forward, to code that the jump right before it skips.
///
/// NASM's `get_GOT` macro of libjpeg-turbo for i386 reads its own address
/// so:
///
/// ```text
/// call geteip
/// add  ebx, GOT - $
/// jmp  done
/// geteip:
/// mov  ebx, [esp]
/// ret
/// done:
/// ```
///
/// As a function, the thunk cut each SIMD function of libjpeg-turbo in
/// two: the code after it read as a function of its own.
fn is_inline_thunk(insns: &[Insn], call: u64, target: u64) -> bool {
    /// Farther than this, a call reaches past the setup of its address.
    const NEAR: u64 = 32;
    if target <= call || target - call > NEAR {
        return false;
    }
    let Ok(index) = insns.binary_search_by_key(&target, |insn| insn.address) else {
        return false;
    };
    let Some(InsnKind::Jump { target: Some(done) }) =
        index.checked_sub(1).map(|before| insns[before].kind)
    else {
        return false;
    };
    // The thunk ends with a return right before where the jump lands.
    done > target
        && insns[index..]
            .iter()
            .take_while(|insn| insn.address < done)
            .last()
            .is_some_and(|last| last.kind == InsnKind::Return)
}

/// Whether `insn` makes a frame, or saves the return address in one.
fn makes_a_frame(arch: &dyn Recovery, insn: &Insn) -> bool {
    arch.is_prologue(insn) || arch.saves_return_address(insn)
}

/// Whether `insns` leave a frame before they make one, so that they are the
/// end of a function and not the start of one.
///
/// Clang writes an epilogue after a call that never returns too, as after
/// the call to `luaD_throw` that ends `luaG_errormsg` of Lua.
fn leaves_a_frame_it_did_not_make(arch: &dyn Recovery, insns: &[Insn]) -> bool {
    let ends = |kind| matches!(kind, InsnKind::Return | InsnKind::Jump { .. });
    let restores = insns
        .iter()
        .take_while(|insn| !ends(insn.kind) && !makes_a_frame(arch, insn))
        .any(|insn| arch.restores_return_address(insn));
    restores
        || insns
            .first()
            .is_some_and(|first| pops_a_frame_it_did_not_make(arch, insns, first.address))
}

/// Whether the code at `target` reaches a return that pops `pc` before it
/// makes a frame of its own.
///
/// No function pops a frame it did not push, so such code is the epilogue
/// of the function around it. A `b` of ARMv6-M reaches only 2 KiB, so clang
/// jumps farther inside a function with `bl`, as to the shared epilogue of
/// `deflate` in zlib for Cortex-M0.
fn pops_a_frame_it_did_not_make(arch: &dyn Recovery, insns: &[Insn], target: u64) -> bool {
    /// Longer than any epilogue.
    const MOST_INSTRUCTIONS: usize = 16;
    let Ok(start) = insns.binary_search_by_key(&target, |insn| insn.address) else {
        return false;
    };
    for insn in insns[start..].iter().take(MOST_INSTRUCTIONS) {
        if makes_a_frame(arch, insn) {
            return false;
        }
        match insn.kind {
            InsnKind::Return => return arch.pops_return_address(insn),
            InsnKind::Normal | InsnKind::Unknown => {}
            _ => return false,
        }
    }
    false
}

/// Whether the code at `start` takes a return address back from the stack
/// before it saves one, on the way to its first return or jump.
///
/// Such code is a path of the function before it, which the scan found no
/// branch to. A kernel turns a `nop` into a jump to it as it runs: in the
/// ARM kernel of Arch Linux ARM, `security_unix_may_send` has 8 such paths.
fn restores_what_it_did_not_save(arch: &dyn Recovery, insns: &[Insn], start: u64) -> bool {
    /// More than a path that ends a function holds.
    const MOST_INSTRUCTIONS: usize = 32;
    let first = insns.partition_point(|insn| insn.address < start);
    insns[first..]
        .iter()
        .take(MOST_INSTRUCTIONS)
        .take_while(|insn| !makes_a_frame(arch, insn))
        .find_map(|insn| match insn.kind {
            _ if arch.restores_return_address(insn) || arch.pops_return_address(insn) => Some(true),
            InsnKind::Return | InsnKind::Jump { .. } => Some(false),
            _ => None,
        })
        .unwrap_or(false)
}

/// Guess that code following a return starts a new function.
///
/// The weakest source, and the one that invents boundaries. Two things keep it
/// from inventing too many.
///
/// Padding between functions is stepped over, so an address is only offered
/// when the bytes there decode into something real.
///
/// A return in the middle of a function is ignored. Most functions return from
/// more than one place — a guard clause, an early exit — and treating each as
/// the end of a function cuts one function into several. A branch that starts
/// at or before the return and lands after it proves control flows across it,
/// which marks it internal. Measured on a stripped kernel object, this drops
/// the count from ten recovered functions to the four that exist, missing
/// none. On a vendor firmware image it removes 104 of 144 candidate
/// boundaries.
#[cfg(test)]
fn starts_after_returns(arch: &dyn Recovery, code: &[u8], base: u64) -> Vec<u64> {
    let regions = [(base, code)];
    let region = Region::decode(arch, base, code);
    starts_after_returns_in(arch, &region, &Memory::new(&regions), &Linked::default())
}

/// `starts_after_returns`, where `memory` holds what else the binary loads.
fn starts_after_returns_in(
    arch: &dyn Recovery,
    region: &Region<'_>,
    memory: &Memory<'_>,
    linked: &Linked,
) -> Vec<u64> {
    let (base, code, insns) = (region.base, region.code, region.insns.as_slice());
    let end = base + code.len() as u64;

    // Pool words are data. Read as code they are a random return or branch,
    // which moves with their values from one release to the next.
    let pool = data_words(arch, memory, base..end, insns);
    let is_code = |insn: &&Insn| !pool.contains(&insn.address);

    let jumps_over_fill = |insn: &Insn| {
        usize::try_from(insn.address - base)
            .ok()
            .and_then(|offset| code.get(offset..))
            .is_some_and(|code| arch.is_jump_over_fill(code))
    };

    // Every branch, as (from, to, how). A jump through a table picks one
    // case by a value, as a conditional branch picks one of two ways, and
    // it never reaches another function either.
    let direct = insns.iter().filter(is_code).filter_map(|insn| match insn.kind {
        InsnKind::Branch { target: Some(target) } => {
            Some((insn.address, target, Transfer::Conditional))
        }
        InsnKind::Jump { target: Some(target) } if !jumps_over_fill(insn) => {
            Some((insn.address, target, Transfer::Always))
        }
        _ => None,
    });
    let tables = arch.jump_tables(memory, base..end, insns);
    let table_jumps: BTreeSet<u64> = tables.iter().map(|table| table.jump).collect();
    let through_tables = tables.into_iter().flat_map(|table| {
        table.targets.into_iter().map(move |target| (table.jump, target, Transfer::Conditional))
    });
    let mut all_branches: Vec<(u64, u64, Transfer)> = direct.chain(through_tables).collect();
    all_branches.sort_unstable_by_key(|&(from, to, _)| (from, to));

    // Branches that stay inside this region, as (from, to), in order of
    // `from`. A function can return from several places — an early exit, a
    // guard clause — and each of those returns is followed by more of the
    // same function.
    let branches: Vec<(u64, u64)> = all_branches
        .iter()
        .filter(|&&(_, target, _)| target >= base && target < end)
        .map(|&(from, to, _)| (from, to))
        .collect();

    // Where each branch lands, and every place it comes from.
    let mut sources_of: BTreeMap<u64, Vec<(u64, Transfer)>> = BTreeMap::new();
    for &(from, to, transfer) in &all_branches {
        sources_of.entry(to).or_default().push((from, transfer));
    }

    // Addresses sure to start a function: what is called, what opens with an
    // entry sequence, and what opens a frame. A branch inside a function never crosses the start of another.
    //
    // A frame that a conditional branch runs into is made late, on the path
    // that needs it, as `luaC_linkupval` in Lua for MIPS does after its
    // early return. It is inside a function, so it is no sure start.
    let sure_starts: BTreeSet<u64> =
        call_targets(arch, region).into_iter().chain(function_entries(arch, region)).collect();
    let is_sure_start = |address: u64| sure_starts.contains(&address);
    let mut never_returns = calls_that_never_return(arch, insns, memory, &linked.slot_names);
    never_returns.extend(arch.calls_that_end_functions(insns));
    let before_starts: BTreeSet<u64> =
        calls_before_starts(arch, region, &pool, &sure_starts).into_iter().collect();
    let may_open = |address: u64| {
        usize::try_from(address - base)
            .ok()
            .and_then(|offset| code.get(offset..))
            .is_some_and(|word| arch.may_open_function(word))
    };
    // The block a prologue sits in, and whether a conditional branch reaches
    // it. Code reaches another function only by a call or an unconditional
    // jump, so such a block is inside a function, and so is its frame: GCC
    // at `-Os` returns early with `bxle lr` and makes the frame after, in
    // `aux_upvalue` of Lua.
    //
    // Nor is a frame on one path of a conditional branch: walking back over
    // plain code and early returns, the first other control word is such a
    // branch, whose other path is the rest of the function. Clang does this
    // on MIPS in `lua_gettable`, after `bnez` and its delay slot.
    let is_inside_a_function = |index: usize| {
        let mut start = index;
        while start > 0 && is_code(&&insns[start - 1]) && !arch.is_dead_end(&insns[start - 1]) {
            match insns[start - 1].kind {
                InsnKind::Normal | InsnKind::Unknown | InsnKind::Branch { target: None } => {
                    start -= 1;
                }
                InsnKind::Branch { target: Some(_) } => return true,
                // The block starts after the delay slots of what ends the
                // one before it.
                _ => {
                    start = (start + arch.delay_slots(&insns[start - 1])).min(index);
                    break;
                }
            }
        }
        // A branch lands past the padding that can open a block, as GCC
        // puts one word after the jump through a table.
        while start < index && arch.is_padding(&insns[start]) {
            start += 1;
        }
        // No code runs into a frame made right after a pool, and a function
        // makes its frame first: a pool inside a function sits after a
        // jump, before more of the body. Clang for ARM puts `codebinexpval`
        // of Lua after the pool of `luaK_posfix`, which reaches it by a tail
        // call.
        // A conditional branch still never comes from another function: GCC
        // for Thumb-2 puts a pool after a call to `__assert_fail` in the
        // middle of libtiff's `TIFFWriteDirectorySec`, and a `bne.w` from
        // far before reaches the code after it.
        let after_pool = start == index && index > 0 && !is_code(&&insns[index - 1]);
        // A conditional branch never comes from another function, and nor
        // does any branch from after the last sure start: a tail call comes
        // from the function before. Clang on MIPS jumps with `b` to the late
        // frame of `lua_setmetatable`, which opens with an entry sequence.
        let block = insns[start].address;
        let last_sure_start = sure_starts.range(..=block).next_back().copied();
        sources_of.get(&block).is_some_and(|sources| {
            sources.iter().any(|&(from, transfer)| {
                transfer == Transfer::Conditional
                    || !after_pool
                        && last_sure_start.is_some_and(|start| from >= start && from < block)
            })
        })
    };
    let anchors: BTreeSet<u64> = insns
        .iter()
        .enumerate()
        .filter(|(index, insn)| {
            is_code(insn) && arch.is_prologue(insn) && !is_inside_a_function(*index)
        })
        .map(|(_, insn)| insn.address)
        .chain(sure_starts.iter().copied())
        .collect();

    // A branch that starts at or before a return and lands after it proves
    // control flows across that return, so the return is inside a function
    // rather than at the end of one. Only a branch from the same function
    // counts, which is one with no sure start between it and the return. In
    // a raw image, data before the code decodes as branches that cross
    // every return: measured on zlib for MIPS, these hid 48 of 123 functions.
    //
    // The same holds for where it lands: a branch to the next sure start or
    // past it leaves the function, as a tail call does. Measured on tinyxml2
    // for ARM as a raw image, `b` to a PLT stub past the end of `.text`
    // otherwise crossed the return of every function after it.
    let spans = Spans::of(&branches, &anchors);
    let is_internal = |address: u64| spans.cross(address);

    // The jumps through a register that are neither a table the scan read
    // nor a tail call: what they reach is unknown.
    let unread_jumps: Vec<u64> = insns
        .iter()
        .filter(|insn| {
            is_code(insn)
                && insn.kind == (InsnKind::Jump { target: None })
                && !table_jumps.contains(&insn.address)
                && !arch.is_tail_call(insn)
        })
        .map(|insn| insn.address)
        .collect();
    let all_jumps_read = |start: Option<u64>, end: u64| {
        let Some(start) = start else { return false };
        let first = unread_jumps.partition_point(|&address| address < start);
        arch.table_jumps() == TableJumps::Distinct
            && unread_jumps.get(first).is_none_or(|&address| address >= end)
    };

    let mut out = Vec::new();
    // The last return before the current instruction. The code after it is
    // the function the current instruction is in, or the start of it.
    // The functions other than the one around `end` whose unconditional
    // jumps reach `address`, the code right after `end`. A tail call comes
    // from another function, but a cold part of the function can jump back
    // into it too, so only two of them prove a start.
    //
    // Counting only the functions that something calls kept the Thumb-2
    // half of the `mixed` releases, read as A32, from 3 wrong starts, but
    // cost the OpenWrt kernels 25 right pairs.
    let tail_callers = |end: u64, address: u64| {
        let start = anchors.range(..=end).next_back().copied().unwrap_or(base);
        let next_start = anchors.range(address + 1..).next().copied().unwrap_or(u64::MAX);
        sources_of.get(&address).map_or(0, |sources| {
            sources
                .iter()
                .filter(|&&(from, transfer)| {
                    transfer == Transfer::Always && (from < start || from >= next_start)
                })
                .map(|&(from, _)| anchors.range(..=from).next_back().copied())
                .collect::<BTreeSet<_>>()
                .len()
        })
    };
    // Whether the function of the call at `call` goes on at `following`: one of
    // its branches crosses the call, or a later one goes back there on a
    // condition. Go for MIPS calls `runtime.panicBounds` 2,843 times, and
    // where the call is not the last word of its function, the next path of
    // the same function follows.
    let goes_on_after = |call: u64, following: u64| {
        let next_start = sure_starts.range(following + 1..).next().copied().unwrap_or(u64::MAX);
        is_internal(call)
            || sources_of.get(&following).is_some_and(|sources| {
                sources.iter().any(|&(from, transfer)| {
                    transfer == Transfer::Conditional && (following..next_start).contains(&from)
                })
            })
    };
    let mut previous_return = None;
    for (index, insn) in insns.iter().enumerate() {
        // A call that does not return, as to `exit`, is followed by the next
        // function, where its prologue comes next and no branch reaches it.
        // A call that returns is followed by more of its own function, which
        // does not open a frame. Measured on the releases built for the tests,
        // as Lua's `os_getenv` after `os_exit`, this found 8 more function
        // starts and invented none.
        //
        // Nor does code run past an instruction that is a dead end, which has
        // no delay slot.
        let slots = match insn.kind {
            InsnKind::Call { .. } => Some(arch.delay_slots(insn)),
            _ => arch.is_dead_end(insn).then_some(0),
        };
        if let Some(slots) = slots
            && is_code(&insn)
        {
            // The pool of the function, or padding, can come between: clang
            // for ARM puts the pool word of the message after the call to
            // `luaG_typeerror` that ends `luaV_objlen`, before `luaV_div`.
            let mut next = index + 1 + slots;
            let mut past_pool = false;
            // No code runs into fill that traps, so a call before it does
            // not return either: Go ends `internal/abi.(*Kind).String` for
            // x86-64 with a call to `runtime.panicwrap`, `nop` and `int3`.
            let mut past_fill = false;
            while insns.get(next).is_some_and(|insn| {
                pads_after(arch, insns.get(next - 1), &insns[next..]) || !is_code(&insn)
            }) {
                past_pool |= !is_code(&&insns[next]);
                past_fill |= arch.is_trap_fill(&insns[next]);
                next += 1;
            }
            // A branch can reach it only where the call is followed by data,
            // which proves it does not return: then the branch is a tail
            // call from another function, as `b luaV_div` in Lua for ARM.
            // Measured on the OpenWrt MIPS kernels, allowing such a branch
            // after any call left 19 to 34 more changed bytes unreported.
            // A callee the linker names as one that never returns, as
            // `__assert_fail`, ends its caller even where a leaf with no
            // frame comes next, as `errorProcessor` of expat for MIPS does.
            // So does a jump from another function, past the data: GCC for
            // Thumb-2 tail calls libpng's `png_write_IEND` from far before,
            // after `png_error` and the pool that end `png_write_PLTE`, and
            // `png_write_IEND` loads from its pool before its frame.
            //
            // With no pool to prove that the call does not return, tail
            // calls from two other functions do: GCC for MIPS reaches zstd's
            // `HUF_decompress1X1_usingDTable_internal.constprop.0` so, after
            // the call to `__stack_chk_fail` that ends the function before.
            let ends_here = never_returns.contains(&insn.address);
            let tail_called = |following: &Insn| {
                let callers = tail_callers(insn.address, following.address);
                callers >= 2 || ((past_pool || ends_here) && callers >= 1)
            };
            // Other calls to the same callee end their functions, and nothing
            // shows that this one does not.
            let ends_before = |following: &Insn| {
                before_starts.contains(&insn.address)
                    && !goes_on_after(insn.address, following.address)
                    && may_open(following.address)
                    && !is_zero_fill(code, base, following)
                    && !leaves_a_frame_it_did_not_make(arch, &insns[next..])
            };
            let opens = |following: &Insn| {
                start_with_frame(insns, next, arch).is_some()
                    || ends_here
                    || ends_before(following)
                    || past_fill
                    || tail_called(following)
            };
            if let Some(following) = insns.get(next)
                && opens(following)
                && (past_pool
                    || past_fill
                    || tail_called(following)
                    || ends_before(following)
                    || !sources_of.contains_key(&following.address))
                && may_open(following.address)
                && !is_inside_a_function(next)
            {
                out.push(start_with_frame(insns, next, arch).unwrap_or(following.address));
            }
        }
        // Only code that does not fall through can be followed by a new
        // function. Everything else continues the one it is in.
        if !matches!(insn.kind, InsnKind::Return | InsnKind::Jump { .. }) || !is_code(&insn) {
            continue;
        }
        let since = previous_return;
        let function_start = anchors.range(..=insn.address).next_back().copied();
        // A tail call ends a function as a return does: a jump to the start
        // of another function, or through a register the ABI calls through.
        // Measured on the releases built for the tests, where
        // `XMLText::Accept` for ARM ends with `bx r3` and `XMLUtil::ToStr`
        // with `b` to `snprintf`, this found 125 more function starts of
        // 27500 and invented 16.
        let ends = match insn.kind {
            InsnKind::Return => true,
            InsnKind::Jump { target: None } => {
                arch.is_tail_call(insn) && !table_jumps.contains(&insn.address)
            }
            // A jump out of the region leaves too, where it lands in what the
            // binary loads, as a jump to a PLT stub does. Data and bytes read
            // in the wrong order decode as jumps that land anywhere, mostly
            // where nothing is loaded.
            InsnKind::Jump { target: Some(target) } if target < base || target >= end => {
                memory.bytes(target, arch.instruction_width()).is_some()
                    && !arch.comes_back(insn, memory)
            }
            // Inside it, only a jump to the start of another function is a
            // tail call. The kernel's exception fixups jump back into the
            // middle of the function they serve.
            //
            // A jump back into this function, after its start, closes a loop,
            // and nothing falls through it either. Where padding follows, the
            // function ends there: a compiler pads between functions. Where
            // a jump through a table is an instruction of its own, and the
            // scan read each in the function so far, it ends there too, as
            // the checks below ask whether a branch reaches what follows.
            // Else what follows may be reached only through an unread table,
            // as on MIPS. Measured on the stripped releases, where the cases
            // of a GCC `tbb` table for Thumb-2 each end with `b` back to the
            // loop, as in expat, this found 117 more function starts and
            // invented 1 more.
            InsnKind::Jump { target: Some(target) } => {
                let closes_a_loop =
                    function_start.is_some_and(|start| start <= target && target < insn.address);
                // The pool of a function sits at its end as padding does.
                // A pool in the middle, which branches jump over, still
                // stays inside by the checks below.
                let padded = insns
                    .get(index + 1 + arch.delay_slots(insn))
                    .is_some_and(|next| arch.is_padding(next) || !is_code(&next));
                // Where tail calls from two other functions reach what
                // follows, it is a function, as zstd's
                // `HUF_decompress1X2_usingDTable_internal.constprop.0` for
                // MIPS is after a loop of the function before.
                let tail_called = insns
                    .get(index + 1 + arch.delay_slots(insn))
                    .is_some_and(|next| tail_callers(insn.address, next.address) >= 2);
                // No code runs into fill that traps, as Go's `int3` after
                // `jmp cmpbody` that ends `runtime.cmpstring`.
                let trap_filled = insns
                    .get(index + 1 + arch.delay_slots(insn))
                    .is_some_and(|next| arch.is_trap_fill(next));
                // Nothing falls through a jump to itself, as the `b .` that
                // ends each function of Go for A32. A vector table holds a
                // run of jumps, `b .` among them, as the decompressor of the
                // OpenWrt ARM kernels does, and stays one block.
                let hangs = target == insn.address
                    && !insns
                        .get(index + 1 + arch.delay_slots(insn))
                        .is_some_and(|next| matches!(next.kind, InsnKind::Jump { .. }));
                (anchors.contains(&target)
                    && Some(target) != function_start
                    && (padded || !arch.comes_back(insn, memory)))
                    || trap_filled
                    || jumps_over_fill(insn)
                    || hangs
                    || (closes_a_loop
                        && (padded || tail_called || all_jumps_read(function_start, insn.address)))
            }
            _ => false,
        };
        if ends {
            previous_return = Some(insn.address);
        }

        // No branch lands on data, so a word that a branch from this
        // function reaches is code, and a literal pool cannot hold it. Only
        // a branch from after the last return counts: in a raw image, data
        // decodes as branches too, and these land anywhere. Measured on zlib
        // for MIPS, a word of `.rodata` "branched" to the start of
        // `inflateMark`, 126 KiB away.
        // A branch of this function comes from after its start, the last sure
        // start before here, or after the last return where no sure start is
        // known. A function can return more than once, so the last return
        // alone would miss a branch from before an early one.
        let reached_by = |address: u64, accepted: &[Transfer]| {
            sources_of.get(&address).is_some_and(|sources| {
                sources.iter().any(|&(from, transfer)| {
                    let of_this_function = match function_start {
                        Some(start) => from >= start,
                        None => since.is_none_or(|since| from > since),
                    };
                    // The terminator itself counts: a jump through a table
                    // can land right after itself, on its first case.
                    from <= insn.address && of_this_function && accepted.contains(&transfer)
                })
            })
        };
        let reached_here =
            |address: u64| reached_by(address, &[Transfer::Conditional, Transfer::Always]);

        // Step over the delay slot, which belongs to the terminator rather
        // than to what follows, and then over any padding the linker put
        // between functions and the pool the function ends with.
        let after_end = index + 1 + arch.delay_slots(insn);
        let mut next = after_end;
        while insns.get(next).is_some_and(|insn| {
            pads_after(arch, insns.get(next - 1), &insns[next..]) || !is_code(&insn)
        }) {
            next += 1;
        }
        next = arch.start_in_padding(insns, after_end.min(next)..next);
        // A linker fills the gap before an aligned section with zeros, which
        // ARM reads as `andeq r0, r0, r0`: measured on smallvec for ARM as a
        // raw image, one such word before `.plt` joined the PLT header to the
        // last function of `.text`. A zero word is also a constant in a pool
        // no load names, so only a prologue past the fill counts.
        let past_fill = next
            + insns[next.min(insns.len())..]
                .iter()
                .take_while(|insn| is_zero_fill(code, base, insn))
                .count();
        if past_fill > next && insns.get(past_fill).is_some_and(|insn| arch.is_prologue(insn)) {
            next = past_fill;
        }

        let Some(following) = insns.get(next) else { continue };

        // Code reaches another function by a call or by an unconditional
        // tail jump, never on a condition. So what a conditional branch of
        // this function reaches is more of it, even a prologue: a compiler
        // that returns early, before it makes a frame, puts the frame on the
        // path the branch takes, as `gzgetc` in zlib for ARM does after its
        // `bx lr`.
        if reached_by(following.address, &[Transfer::Conditional]) {
            continue;
        }
        // So is what a conditional branch from later in it reaches, as a
        // loop at the end of a function reaches back past an early return.
        // Later in it is before the next sure start.
        let next_start =
            sure_starts.range(following.address + 1..).next().copied().unwrap_or(u64::MAX);
        let reached_from_later = sources_of.get(&following.address).is_some_and(|sources| {
            sources.iter().any(|&(from, transfer)| {
                transfer == Transfer::Conditional && from > following.address && from < next_start
            })
        });
        if reached_from_later {
            continue;
        }

        // Go for A32 ends a function with `b .`, a jump to itself that
        // guards against running on, and then its pool. A pool is never
        // the first thing of a function, so the guard belongs to the
        // function before.
        let guards_a_pool = following.kind == (InsnKind::Jump { target: Some(following.address) })
            && insns.get(next + 1).is_some_and(|after| !is_code(&after));
        if guards_a_pool {
            continue;
        }

        // Otherwise a prologue is a function start whatever precedes it. This
        // is the stronger signal, so it is not subject to the spanning test:
        // an error path that jumps backwards over the end of its own function
        // would otherwise hide the function that follows.
        if let Some(start) = start_with_frame(insns, next, arch) {
            out.push(start);
            continue;
        }

        // A compiler can drop a literal pool between two functions. Its words
        // are constants, but they still decode as instructions — often valid
        // ones — so the code right after a terminator is not the next
        // function's prologue. A prologue a few words past the pool is still a
        // function start, and a function reached only through a pointer has no
        // call or branch to name it, so this is the one source that can find
        // it. Look a short way ahead, stopping at any further terminator so the
        // scan cannot cross into real control flow.
        if let Some(prologue) = prologue_past_pool(
            insns,
            next,
            &reached_here,
            &|address| pool.contains(&address),
            &is_sure_start,
            &may_open,
            arch,
        ) {
            out.push(prologue);
            continue;
        }

        // A new function never starts by branching into the middle of the
        // one before: a tail call goes to a function's start. So a first
        // block that branches back past the start of this function, to no
        // known start, is more of it, reached through a table the scan did
        // not read. Measured on the stripped releases, the cases after the
        // early return of expat's `prologTok` for MIPS and the like read as
        // 24 invented functions, and none was missed for it.
        //
        // Nor does it jump into the middle of a function farther back, where
        // no function ends before the target. An AArch64 kernel built with
        // GCC puts the slow path of each atomic operation after all the
        // functions of its file, and each goes back so.
        //
        // Past a word that decodes as no instruction, such a branch proves
        // nothing: `_start` of `ubusd` is MIPS32 code in a MIPS16e program.
        //
        // Nor does a function restore the return address from a frame that it
        // did not make. The kernel puts the code of each tracepoint after the
        // return of the function that it traces, and only a table of patches
        // names it.
        //
        // Past the first branch, a jump to a function that nothing calls is
        // likely, and only what precedes the target tells the two apart.
        let is_in_a_body = |target: u64| !follows_an_end(arch, insns, &pool, target);
        let joins_distant = arch.distant_block() == DistantBlock::PartOfFunction;
        let continues = function_start.is_some_and(|start| {
            let mut block = insns[next..].iter();
            let mut ended = false;
            // Past a word that decodes as no instruction, only the first
            // branch or call counts, and only within this function.
            let mut decodes = true;
            let mut in_first_block = true;
            let goes_back = block
                .by_ref()
                .map_while(|insn| {
                    let go = !ended;
                    decodes &= insn.kind != InsnKind::Unknown;
                    ended |= match insn.kind {
                        InsnKind::Return | InsnKind::Jump { .. } => true,
                        InsnKind::Branch { .. } | InsnKind::Call { .. } => !decodes,
                        InsnKind::Normal | InsnKind::Unknown => false,
                    };
                    let is_first = in_first_block;
                    in_first_block &= matches!(insn.kind, InsnKind::Normal | InsnKind::Unknown);
                    go.then_some((insn, decodes, is_first))
                })
                .any(|(insn, decodes, is_first)| match insn.kind {
                    InsnKind::Branch { target: Some(target) }
                    | InsnKind::Jump { target: Some(target) }
                        if (base..following.address).contains(&target) =>
                    {
                        let can_join = match start < target {
                            true => is_first || is_in_a_body(target),
                            false => {
                                target < start && joins_distant && decodes && is_in_a_body(target)
                            }
                        };
                        can_join && !anchors.contains(&target)
                    }
                    _ => false,
                });
            goes_back || leaves_a_frame_it_did_not_make(arch, &insns[next..])
        });

        // Otherwise only a return that nothing branches across ends a
        // function. A jump without a prologue after it is a tail call or a
        // loop, which stays inside.
        let goes_on = next == index + 1 && arch.may_go_on_after(insn);
        let opens = may_open(following.address)
            && !goes_on
            && arch.fits_alignment(following.address, &sure_starts);
        if ends
            && !is_internal(insn.address)
            && opens
            && !continues
            && !arch.continues_function(insns, next)
        {
            out.push(following.address);
        }
    }

    out.retain(|&start| !restores_what_it_did_not_save(arch, insns, start));
    out
}

/// The branches of a region, for the question whether one of them crosses
/// an address inside its own function.
///
/// A kernel read as one region holds spans of a million branches with no
/// sure start, so a walk of the branches for each return took a minute.
struct Spans {
    /// For each branch, in order: where it is, and the furthest that the
    /// branches of its function up to it land, short of the next function.
    furthest: Vec<(u64, u64)>,
}

impl Spans {
    /// The spans of `branches`, each as (from, to) and in order of `from`,
    /// where `starts` are the functions known.
    fn of(branches: &[(u64, u64)], starts: &BTreeSet<u64>) -> Self {
        let furthest = branches
            .iter()
            .scan((0, 0), |(next_start, furthest), &(from, to)| {
                if from >= *next_start {
                    *next_start = starts.range(from + 1..).next().copied().unwrap_or(u64::MAX);
                    *furthest = 0;
                }
                if to < *next_start {
                    *furthest = to.max(*furthest);
                }
                Some((from, *furthest))
            })
            .collect();
        Self { furthest }
    }

    /// Whether a branch at or before `address` lands after it, both in the
    /// function that holds `address`.
    fn cross(&self, address: u64) -> bool {
        // A branch of the function before lands short of this one, so it
        // cannot land after `address`.
        let before = self.furthest.partition_point(|&(from, _)| from <= address);
        before > 0 && self.furthest[before - 1].1 > address
    }
}

/// Report whether every byte of `insn` is zero.
fn is_zero_fill(code: &[u8], base: u64, insn: &Insn) -> bool {
    usize::try_from(insn.address - base)
        .ok()
        .and_then(|offset| code.get(offset..offset.checked_add(insn.bytes_len)?))
        .is_some_and(|bytes| bytes.iter().all(|&byte| byte == 0))
}

/// The words of a region that are data among the code: literal pools, and
/// the tables that jumps go through.
fn data_words(
    arch: &dyn Recovery,
    memory: &Memory<'_>,
    code: core::ops::Range<u64>,
    insns: &[Insn],
) -> BTreeSet<u64> {
    let tables = arch.jump_tables(memory, code, insns);
    let table_words =
        tables.iter().flat_map(|table| table.words.clone().step_by(arch.instruction_width()));
    arch.literal_pool_words(insns).into_iter().chain(table_words).collect()
}

/// Whether a branch always moves control, or only on a condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transfer {
    Conditional,
    Always,
}

/// The address a function really starts at, given where its prologue sits.
///
/// A prologue opens its function on most ABIs, but not all: MIPS PIC computes
/// the global pointer first, so the function begins a word or two before the
/// frame allocation. The architecture decides how far back to look, and the
/// instructions before `prologue` bound it, so a preamble can never reach past
/// the start of the slice.
fn start_of(insns: &[Insn], prologue: usize, arch: &dyn Recovery) -> u64 {
    // An architecture answers for its own ABI, and a wrong answer here would
    // move a boundary rather than fail. Clamping keeps a decoder bug from
    // reaching past the words this scan was given.
    let preamble = arch.preamble_before_prologue(&insns[..prologue]).min(prologue);
    insns[prologue - preamble].address
}

/// The start of the function whose frame the code from `index` on makes,
/// where the prologue is there, or only what the ABI puts before one comes
/// first.
fn start_with_frame(insns: &[Insn], index: usize, arch: &dyn Recovery) -> Option<u64> {
    /// More instructions than any ABI puts before a prologue.
    const MOST_BEFORE: usize = 32;
    let reach = match arch.preamble_proof() {
        PreambleProof::Alone => MOST_BEFORE,
        PreambleProof::NextToPrologue => 1,
    };
    let first = insns[index].address;
    insns[index..]
        .iter()
        .take(reach)
        .take_while(|insn| insn.kind == InsnKind::Normal)
        .position(|insn| arch.is_prologue(insn))
        .map(|before| start_of(insns, index + before, arch))
        .filter(|&start| start <= first)
}

/// Find a prologue that begins just past an inline literal pool.
///
/// A terminator can be followed by a literal pool rather than by the next
/// function's first instruction. Pool words are constants, but they decode as
/// instructions — sometimes valid, sometimes `Unknown` — so the word right
/// after the terminator is not the prologue, and a scan that judged only that
/// word would miss the function behind the pool.
///
/// The scan steps over up to a short run of such words and takes a prologue
/// found within it. It stops at any further terminator: past a second `bx lr`
/// or branch the scan would be in real control flow, where a prologue is
/// inside a function rather than after a pool. The bound keeps a pool — a
/// handful of words — from being confused with the body of a function.
///
/// A word a branch lands on is code, not a pool, so the scan stops there too.
/// Without this, a compiler that moves the frame allocation down to the one
/// path that calls, as `-Os` does, splits the function at it: measured on
/// zlib for MIPS, `_tr_align` split in two after an internal `b`.
///
/// `reached` says whether a branch of the function lands on an address.
/// Returns the prologue address, or `None` when no prologue sits within the
/// window.
fn prologue_past_pool(
    insns: &[Insn],
    from: usize,
    reached: &dyn Fn(u64) -> bool,
    is_pool: &dyn Fn(u64) -> bool,
    is_sure_start: &dyn Fn(u64) -> bool,
    may_open: &dyn Fn(u64) -> bool,
    arch: &dyn Recovery,
) -> Option<u64> {
    /// The most words not known to be pool data to step over before a
    /// prologue. A literal pool between two functions holds a few constants;
    /// a longer run is a function body, not a pool, and its first
    /// prologue-shaped word is not a function start.
    const MOST_POOL_WORDS: usize = 8;

    let mut next = from;
    let mut guessed = 0;
    while guessed < MOST_POOL_WORDS {
        let insn = insns.get(next)?;
        // A word a load names is pool data for certain, so it does not count
        // against the limit. The words it cannot name, such as the doubles
        // that VFP `vldr` loads in Lua's `luaopen_math`, still do.
        if is_pool(insn.address) {
            next += 1;
            continue;
        }
        guessed += 1;
        // A call target or an entry sequence starts a function for certain,
        // pool or no pool.
        if is_sure_start(insn.address) {
            return Some(insn.address);
        }
        if arch.is_prologue(insn) {
            // Where no pool can sit between functions, every word before the
            // prologue is this function's: a compiler schedules work before
            // the frame allocation. Measured on the VR200 kernel, a `lui`
            // before `addiu sp, sp, -0x40` otherwise put the start one word
            // late and left that word a function of its own.
            //
            // Elsewhere, a preamble before this prologue belongs to the
            // function, but only as far back as the pool scan began: earlier
            // words are the pool, not this function's opening.
            return Some(match arch.data_among_code() {
                DataAmongCode::Never => insns[from].address,
                // The words just before the prologue that could open a
                // function, and are no known pool, are this function's: a
                // compiler schedules work before the frame, as GCC puts
                // `add ip, r0, 4096` before the `push` of `_tr_stored_block`.
                DataAmongCode::LiteralPools => {
                    let mut start = next;
                    while start > from
                        && !is_pool(insns[start - 1].address)
                        && may_open(insns[start - 1].address)
                    {
                        start -= 1;
                    }
                    if start == next {
                        start_of(&insns[from..], next - from, arch)
                    } else {
                        insns[start].address
                    }
                }
            });
        }
        // Only pool data may sit between the terminator and the prologue. A
        // pool word carries no control flow: it decodes as a plain `Normal`
        // instruction or as `Unknown`. Any branch, call, jump or return means
        // the scan has entered a function body, where a `push` is a mid-body
        // save rather than a prologue, so stop before claiming it.
        if !matches!(insn.kind, InsnKind::Normal | InsnKind::Unknown) || reached(insn.address) {
            return None;
        }
        next += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use hereticus_il::arch::Decoder as _;
    use hereticus_il::arch::aarch64::Aarch64;
    use hereticus_il::arch::arm32::Arm32;

    fn starts_of_powerpc64(words: &[u32], contents: Regions) -> Vec<u64> {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let regions = [(0x1000, code.as_slice())];
        let arch = &hereticus_il::arch::powerpc::PowerPc::LITTLE64;
        let memory = Memory::new(&regions);
        recover_in_memory(&regions, &[], &Linked::default(), contents, arch, &memory)
            .iter()
            .map(|function| function.address)
            .collect()
    }

    /// A call to the second entry of an ELFv2 function starts no other one.
    #[test]
    fn a_call_past_the_first_entry_starts_one_function() {
        let words = [
            0x4800_0011, // 1000: bl 0x1010
            0x4e80_0020, // 1004: blr
            0x3c4c_0002, // 1008: addis r2, r12, 2
            0x3842_8000, // 100c: addi r2, r2, -0x8000
            0x3860_0000, // 1010: li r3, 0
            0x4e80_0020, // 1014: blr
        ];
        for contents in [Regions::CodeOnly, Regions::CodeAndData] {
            assert_eq!(starts_of_powerpc64(&words, contents), [0x1000, 0x1008]);
        }
    }

    /// GCC with `-mprofile-kernel` calls `_mcount` after the global entry. The
    /// call opens the same function, and with no TOC it opens one alone.
    #[test]
    fn the_call_of_a_traced_function_starts_one_function() {
        let words = [
            0x3860_0000, // 1000: li r3, 0
            0x4e80_0020, // 1004: blr
            0x3c4c_0002, // 1008: addis r2, r12, 2
            0x3842_8000, // 100c: addi r2, r2, -0x8000
            0x7c08_02a6, // 1010: mflr r0
            0x4bff_ffed, // 1014: bl 0x1000
            0x7c08_02a6, // 1018: mflr r0
            0xf801_0010, // 101c: std r0, 16(r1)
            0xf821_ffd1, // 1020: stdu r1, -48(r1)
            0x4bff_fffc, // 1024: b 0x1020
            0x7c08_02a6, // 1028: mflr r0
            0x4bff_ffd5, // 102c: bl 0x1000
            0x4e80_0020, // 1030: blr
        ];
        assert_eq!(starts_of_powerpc64(&words, Regions::CodeOnly), [0x1000, 0x1008, 0x1028]);
    }

    /// The saves before a frame open the function that follows a loop,
    /// however many registers it saves.
    #[test]
    fn the_saves_before_a_frame_open_a_function() {
        /// `std r31, -8(r1)`, and the step to the save of the register before.
        const STD_R31: u32 = 0xfbe1_fff8;
        const STEP: u32 = 0x20_0008;
        let after_a_loop = |opening: Vec<u32>| {
            let words: Vec<u32> = [
                0x3863_0001, // 1000: addi r3, r3, 1
                0x4bff_fffc, // 1004: b 0x1000
            ]
            .into_iter()
            .chain(opening)
            .chain([
                0xf821_ff51, // stdu r1, -176(r1)
                0x4e80_0020, // blr
            ])
            .collect();
            starts_of_powerpc64(&words, Regions::CodeOnly)
        };
        let saves = || (0..12).map(|register| STD_R31 - register * STEP);
        let mflr = 0x7c08_02a6;
        assert_eq!(after_a_loop([mflr].into_iter().chain(saves()).collect()), [0x1000, 0x1008]);

        // Work after the link register is read belongs there too. With no
        // such read, it is a body with a frame made late.
        let work = 0x3884_0001; // addi r4, r4, 1
        assert_eq!(after_a_loop([[mflr; 1].as_slice(), &[work; 12]].concat()), [0x1000, 0x1008]);
        assert_eq!(after_a_loop(vec![work; 13]), [0x1000]);
    }

    /// A call among words that do not decode names no function in a raw
    /// image. The section of an object that holds code holds no such words.
    #[test]
    fn a_call_in_the_data_of_a_raw_image_starts_no_function() {
        let words = [
            0x3860_0000, // 1000: li r3, 0
            0x3880_0000, // 1004: li r4, 0
            0x3880_0001, // 1008: li r4, 1
            0x0000_0041, // 100c: data
            0x4bff_fff9, // 1010: bl 0x1008
        ];
        assert_eq!(starts_of_powerpc64(&words, Regions::CodeAndData), [0x1000]);
        assert_eq!(starts_of_powerpc64(&words, Regions::CodeOnly), [0x1000, 0x1008]);
    }

    /// A raw image lists the first entry of its PLT, each stub and the end
    /// of the last, as GNU `ld` wrote them for zlib on ARM, after a word of
    /// other code.
    #[test]
    fn the_data_runs_leave_the_code_between_them() {
        let image = [0_u8; 0x40];
        let runs = [0x1010..0x1018, 0x1020..0x1040];
        let parts: Vec<(u64, usize)> = without_data(0x1000, &image, &runs)
            .into_iter()
            .map(|(base, code)| (base, code.len()))
            .collect();
        assert_eq!(parts, [(0x1000, 0x10), (0x1018, 0x8)]);
        assert_eq!(without_data(0x1000, &image, &[]), [(0x1000, &image[..])]);
    }

    #[test]
    fn a_run_of_data_leaves_out_the_functions_known_in_it() {
        let known = BTreeSet::from([0x3000, 0x3100]);
        let runs = vec![0x1000..0x9000, 0xa000..0xb000];
        let expected = [0x1000..0x3000, 0x4100..0x9000, 0xa000..0xb000];
        assert_eq!(outside_known(runs, &known), expected);
    }

    /// Two parts of code of one raw image, with data between them. The first
    /// calls into the second, which holds no other sign of a start.
    #[test]
    fn a_call_past_the_data_starts_a_function() {
        const DATA: usize = 0x20_000;
        let arch = &hereticus_il::arch::x86::X86::BITS64;
        let mut first = vec![0x90_u8; 0x1000];
        first[..5].copy_from_slice(&[0xe8, 0, 0, 0, 0]);
        let mut image = [first, vec![0; DATA], vec![0x90; 0x2000]].concat();
        // `mov eax, 1` then `mov eax, 2`, with no end between the two.
        let callee = image.len() - 0x100;
        image[callee - 5..callee].copy_from_slice(&[0xb8, 1, 0, 0, 0]);
        image[callee..callee + 5].copy_from_slice(&[0xb8, 2, 0, 0, 0]);
        image[callee + 5] = 0xc3;
        let distance = callee as u32 - 5;
        image[1..5].copy_from_slice(&distance.to_le_bytes());

        let regions = [(0x10_0000, image.as_slice())];
        let found = recover_in_memory(
            &regions,
            &[],
            &Linked::default(),
            Regions::CodeAndData,
            arch,
            &Memory::new(&regions),
        );
        let callee = 0x10_0000 + callee as u64;
        assert!(found.iter().any(|function| function.address == callee));
        assert!(found.iter().all(|function| function.code.len() < DATA));
    }

    /// The answer of [`Spans`] is that of a walk of every branch.
    #[test]
    fn a_span_crosses_as_a_walk_of_the_branches_says() {
        bolero::check!().with_type::<(Vec<(u8, u8)>, Vec<u8>, u8)>().for_each(
            |(branches, starts, address)| {
                let mut branches: Vec<(u64, u64)> =
                    branches.iter().map(|&(from, to)| (from.into(), to.into())).collect();
                branches.sort_unstable();
                let starts: BTreeSet<u64> = starts.iter().map(|&start| start.into()).collect();
                let address = u64::from(*address);
                let start = starts.range(..=address).next_back().copied().unwrap_or(0);
                let next_start = starts.range(address + 1..).next().copied().unwrap_or(u64::MAX);
                let walked = branches.iter().any(|&(from, to)| {
                    (start..=address).contains(&from) && address < to && to < next_start
                });
                assert_eq!(Spans::of(&branches, &starts).cross(address), walked);
            },
        );
    }

    #[test]
    fn a_raw_image_lists_the_entries_of_its_plt() {
        let first = [0xe52d_e004_u32, 0xe59f_e004, 0xe08f_e00e, 0xe5be_f008, 0x0002_eb70];
        let stub = [0xe28f_c600_u32, 0xe28c_ca2e, 0xe5bc_fb70];
        let words = [&[0xe12f_ff1e][..], &first, &stub, &stub, &[0xe12f_ff1e]].concat();
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let listed = |address| IndexEntry { address, unwinding: Unwinding::Listed };
        assert_eq!(
            raw_plt_index(&code, 0x147c, &Arm32),
            [
                listed(0x1480),
                listed(0x1494),
                listed(0x14a0),
                IndexEntry { address: 0x14ac, unwinding: Unwinding::CannotUnwind },
            ]
        );
        assert!(raw_plt_index(&code[..24], 0x147c, &Arm32).is_empty(), "no stub");
    }

    /// Thumb-2 halfwords as little-endian bytes.
    fn halfwords(halfwords: &[u16]) -> Vec<u8> {
        halfwords.iter().flat_map(|halfword| halfword.to_le_bytes()).collect()
    }

    /// The padding GCC puts after a Thumb-2 function, `nop` and zero
    /// halfwords, is stepped over to the next function.
    #[test]
    fn a_start_steps_past_padding() {
        use hereticus_il::arch::thumb::Thumb2;
        // bx lr, nop, two zero halfwords, then push {r4, lr}.
        let code = halfwords(&[0x4770, 0xbf00, 0x0000, 0x0000, 0xb510]);
        let regions = [(0x100, code.as_slice())];
        assert_eq!(past_padding(&regions, 0x102, &Thumb2), Some(0x108));
        assert_eq!(past_padding(&regions, 0x100, &Thumb2), Some(0x100), "no padding");
        assert_eq!(past_padding(&regions, 0x200, &Thumb2), None, "outside the region");
        let padding = halfwords(&[0xbf00, 0x0000]);
        assert_eq!(past_padding(&[(0x100, padding.as_slice())], 0x100, &Thumb2), None);
    }

    /// A guess that holds only padding makes no function; a fact does.
    #[test]
    fn a_guess_of_only_padding_makes_no_function() {
        use hereticus_il::arch::thumb::Thumb2;
        // bx lr, then a nop and two zero halfwords up to 0x108.
        let code = halfwords(&[0x4770, 0xbf00, 0x0000, 0x0000]);
        let regions = [(0x100, code.as_slice())];
        let starts = |source| BTreeSet::from([(0x100, Source::Symbol), (0x102, source)]);
        let found = build_functions(&starts(Source::AfterReturn), &regions, &Thumb2);
        assert_eq!(found.iter().map(|function| function.address).collect::<Vec<_>>(), [0x100]);
        let found = build_functions(&starts(Source::CallTarget), &regions, &Thumb2);
        assert_eq!(found.len(), 2, "something calls it");
    }

    /// A `pop` that loads `pc` returns from a frame, in its list form and
    /// alone; a `bx lr` pops no frame.
    #[test]
    fn a_pop_of_pc_in_either_form_pops_a_frame() {
        let pops = |word: u32| {
            let insns = crate::arch::decode_all(&Arm32, &word.to_le_bytes(), 0).0;
            pops_a_frame_it_did_not_make(&Arm32, &insns, 0)
        };
        assert!(pops(0xe8bd_8010), "pop {{r4, pc}}");
        assert!(pops(0xe49d_f004), "pop {{pc}}");
        assert!(!pops(0xe8bd_0010), "pop {{r4}}");
        assert!(!pops(0xe12f_ff1e), "bx lr");
    }

    /// A PIC call of MIPS32 through the slot at 0x10010, after the
    /// `_gp_disp` preamble.
    fn mips_call_through_slot() -> Vec<u8> {
        [
            0x3c1c_0002_u32, // lui gp, 0x2
            0x279c_8000,     // addiu gp, gp, -0x8000
            0x0399_e021,     // addu gp, gp, t9: gp is 0x18000
            0x8f99_8010,     // lw t9, -0x7ff0(gp)
            0x0320_f809,     // jalr t9
            0x0000_0000,     // nop
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect()
    }

    #[test]
    fn a_call_to_a_callee_that_never_returns_is_found_by_its_slot() {
        let arch = &hereticus_il::arch::mips::Mips32::BIG;
        let code = mips_call_through_slot();
        let (insns, _) = decode_all(arch, &code, 0);
        let regions = [(0, code.as_slice())];
        let memory = Memory::new(&regions);
        let named = |name: &str| BTreeMap::from([(0x10010, name.to_string())]);

        let exit = calls_that_never_return(arch, &insns, &memory, &named("exit"));
        assert_eq!(exit, BTreeSet::from([0x10]));
        assert!(calls_that_never_return(arch, &insns, &memory, &named("puts")).is_empty());
        assert!(calls_that_never_return(arch, &insns, &memory, &BTreeMap::new()).is_empty());
    }

    #[test]
    fn call_frame_ranges_of_mips16_lose_bit_0() {
        let ranges = [0x6fd1..0x7095, 0x7095..0x70a1, 0x70b1..0x70c1];
        let entry = |address, unwinding| IndexEntry { address, unwinding };
        assert_eq!(
            index_from_ranges(&ranges, &hereticus_il::arch::mips16::Mips16::LITTLE),
            [
                entry(0x6fd0, Unwinding::Listed),
                entry(0x7094, Unwinding::Listed),
                entry(0x70a0, Unwinding::CannotUnwind),
                entry(0x70b0, Unwinding::Listed),
                entry(0x70c0, Unwinding::CannotUnwind),
            ]
        );
        let mips32 = index_from_ranges(
            core::slice::from_ref(&(0x100..0x110)),
            &hereticus_il::arch::mips::Mips32::LITTLE,
        );
        assert_eq!(
            mips32,
            [entry(0x100, Unwinding::Listed), entry(0x110, Unwinding::CannotUnwind)]
        );
    }

    /// A two-byte Thumb instruction at `address` that moves control as `kind`.
    fn thumb_insn(address: u64, kind: InsnKind) -> Insn {
        Insn::new(address, &[0; 2], kind, hereticus_il::arch::Opcode::None)
    }

    /// Instructions from 0x1000 up to 0x1100, all but `branches` plain.
    fn body_with(branches: &[(u64, InsnKind)]) -> Vec<Insn> {
        (0x1000..0x1100)
            .step_by(2)
            .map(|address| {
                let kind = branches
                    .iter()
                    .find(|(at, _)| *at == address)
                    .map_or(InsnKind::Normal, |&(_, kind)| kind);
                thumb_insn(address, kind)
            })
            .collect()
    }

    #[test]
    fn a_label_that_branches_cross_both_ways_lies_inside_a_body() {
        let insns = body_with(&[
            (0x1010, InsnKind::Branch { target: Some(0x1060) }),
            (0x1080, InsnKind::Jump { target: Some(0x1020) }),
        ]);
        assert!(lies_inside_a_body(&insns, 0x1050));
    }

    #[test]
    fn a_start_that_branches_cross_one_way_does_not_lie_inside_a_body() {
        let forward = body_with(&[(0x1010, InsnKind::Branch { target: Some(0x1060) })]);
        assert!(!lies_inside_a_body(&forward, 0x1050));
        let backward = body_with(&[(0x1080, InsnKind::Jump { target: Some(0x1020) })]);
        assert!(!lies_inside_a_body(&backward, 0x1050));
    }

    #[test]
    fn short_tail_calls_both_ways_do_not_make_a_body() {
        // Small functions that tail call their neighbours, as zlib's
        // `crc32_combine` and `crc32_combine64` do.
        let insns = body_with(&[
            (0x1010, InsnKind::Jump { target: Some(0x1060) }),
            (0x1080, InsnKind::Jump { target: Some(0x1020) }),
        ]);
        assert!(!lies_inside_a_body(&insns, 0x1050));
    }

    #[test]
    fn long_branches_do_not_make_a_body() {
        let mut insns = body_with(&[(0x1080, InsnKind::Jump { target: Some(0x1020) })]);
        insns.insert(0, thumb_insn(0x0e00, InsnKind::Branch { target: Some(0x1400) }));
        assert!(!lies_inside_a_body(&insns, 0x1050));
    }

    #[test]
    fn no_instructions_make_no_body() {
        assert!(!lies_inside_a_body(&[], 0x1050));
    }

    #[test]
    fn a_text_up_to_a_nul_is_text() {
        let bytes = b"xhello\0";
        let regions = [(0x100, &bytes[..])];
        assert!(points_at_text(&Memory::new(&regions), 0x101));
    }

    #[test]
    fn what_is_not_a_text_is_not_text() {
        let regions: [(u64, &[u8]); 4] =
            [(0x100, b"a\0"), (0x200, b"\x01\x02\0"), (0x300, b"no end"), (0x400, b"\0")];
        let memory = Memory::new(&regions);
        assert!(!points_at_text(&memory, 0x100), "one byte is too short");
        assert!(!points_at_text(&memory, 0x200), "control bytes are not printable");
        assert!(!points_at_text(&memory, 0x300), "a text ends with a NUL");
        assert!(!points_at_text(&memory, 0x400), "an empty text is not one");
        assert!(!points_at_text(&memory, 0x500), "nothing is loaded there");
    }

    #[test]
    fn a_text_too_long_for_a_message_is_not_text() {
        let mut bytes = vec![b'a'; 300];
        bytes.push(0);
        let regions = [(0x100, bytes.as_slice())];
        assert!(!points_at_text(&Memory::new(&regions), 0x100));
    }

    #[test]
    fn an_address_lies_in_the_range_around_it() {
        let ranges = [0x10..0x20, 0x20..0x30, 0x40..0x50];
        for (address, expected) in [
            (0x0f, None),
            (0x10, Some(&ranges[0])),
            (0x20, Some(&ranges[1])),
            (0x30, None),
            (0x4f, Some(&ranges[2])),
            (0x50, None),
        ] {
            assert_eq!(range_around(&ranges, address), expected, "{address:#x}");
        }
        assert_eq!(range_around(&[], 0), None);
    }

    /// An entry with a description covers the code to the next entry, as a
    /// linker can merge the entries of neighbours; the other kinds do not
    /// count.
    #[test]
    fn the_ranges_of_described_entries_run_to_the_next_entry() {
        let entry = |address, unwinding| IndexEntry { address, unwinding };
        let index = [
            entry(0x3000, Unwinding::Described),
            entry(0x1000, Unwinding::Described),
            entry(0x2000, Unwinding::CannotUnwind),
            entry(0x4000, Unwinding::Listed),
            entry(0x5000, Unwinding::DescribedApart),
            entry(0x6000, Unwinding::Described),
        ];
        assert_eq!(mergeable_ranges(&index), [0x1000..0x2000, 0x3000..0x4000]);
        assert!(mergeable_ranges(&[]).is_empty());
    }

    /// A start follows a return or a jump, past padding and a literal pool.
    #[test]
    fn a_start_follows_an_end_past_a_pool() {
        let arch = &hereticus_il::arch::arm32::Arm32;
        let insn =
            |address, kind| Insn::new(address, &[0; 4], kind, hereticus_il::arch::Opcode::None);
        let body = [
            insn(0x1000, InsnKind::Normal),
            insn(0x1004, InsnKind::Return),
            insn(0x1008, InsnKind::Normal),
            insn(0x100c, InsnKind::Normal),
        ];
        let pool = BTreeSet::from([0x1008]);
        assert!(follows_an_end(arch, &body, &pool, 0x100c));
        assert!(!follows_an_end(arch, &body, &BTreeSet::new(), 0x100c));
        assert!(follows_an_end(arch, &body, &BTreeSet::new(), 0x1008));
        assert!(!follows_an_end(arch, &body, &pool, 0x1004));
        assert!(!follows_an_end(arch, &body, &pool, 0x2000));
    }

    /// A run of words into the code is a table of functions where at
    /// least half of its targets already start one, and a run of labels
    /// is not.
    #[test]
    fn a_table_of_functions_names_its_targets_where_most_start_one() {
        let arch = &hereticus_il::arch::mips::Mips32::LITTLE;
        let words = |values: &[u32]| -> Vec<u8> {
            values.iter().flat_map(|value| value.to_le_bytes()).collect()
        };
        let code = 0x1000..0x2000;
        let known = BTreeSet::from([0x1100, 0x1200]);
        // Two of three targets start a function: 0x1300 is one too.
        let table = words(&[0, 0x1100, 0x1300, 0x1200, 0]);
        let found = function_tables(arch, &[(0x4000, &table[..])], code.clone(), &known);
        assert_eq!(found, [0x1100, 0x1200, 0x1300]);
        // One of three targets starts a function: labels of a `switch`.
        let labels = words(&[0x1100, 0x1304, 0x1308]);
        let found = function_tables(arch, &[(0x4000, &labels[..])], code.clone(), &known);
        assert!(found.is_empty());
        // One word alone is no table, and a word outside the code ends a run.
        let alone = words(&[0x1300, 0x9000, 0x1100]);
        let found = function_tables(arch, &[(0x4000, &alone[..])], code, &known);
        assert!(found.is_empty());
    }

    /// MIPS code at `base`, one word after another.
    fn mips(base: u64, words: &[u32]) -> (Vec<u8>, Vec<Insn>) {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&hereticus_il::arch::mips::Mips32::LITTLE, &code, base);
        (code, insns)
    }

    /// `jr ra` and its delay slot.
    const RETURN: [u32; 2] = [0x03e0_0008, 0];
    const MOVE_A0_V0: u32 = 0x0040_2025;
    /// `addiu sp, sp, -0x18`.
    const FRAME: u32 = 0x27bd_ffe8;
    /// `break 12`, as `BUG()` in the kernel.
    const BUG: u32 = 0x000c_000d;

    /// The `nop` in a delay slot reads as padding, and the branch before it
    /// still ends its function. After a `nop` that nothing branches over,
    /// code runs on.
    #[rstest::rstest]
    #[case::filled_slot(&[0x1000_ffff, MOVE_A0_V0], true)] // b .
    #[case::empty_slot(&[0x1000_ffff, 0], true)]
    #[case::padded(&[0x1000_ffff, MOVE_A0_V0, 0, 0], true)]
    #[case::conditional(&[0x1440_ffff, 0], false)] // bnez v0, .
    #[case::no_branch(&[MOVE_A0_V0, 0], false)]
    fn an_end_with_an_empty_delay_slot_is_an_end(#[case] before: &[u32], #[case] ends: bool) {
        let (_, insns) = mips(0x1000, &[before, &[MOVE_A0_V0]].concat());
        let address = 0x1000 + 4 * before.len() as u64;
        let arch = &hereticus_il::arch::mips::Mips32::LITTLE;
        assert_eq!(follows_an_end(arch, &insns, &BTreeSet::new(), address), ends);
    }

    /// A word that names code counts where none beside it does. A word that
    /// names data, here zeros and a word that does not decode, is not beside
    /// it in that sense.
    #[rstest::rstest]
    #[case::alone(&[0, 0x1008, 0], &[0x1008])]
    #[case::first_and_last(&[0x1008], &[0x1008])]
    #[case::beside_data(&[0x1010, 0x1008, 0x9000], &[0x1008])]
    #[case::beside_code(&[0x1000, 0x1008, 0], &[])]
    #[case::run(&[0x1008, 0x1008, 0x1008], &[])]
    #[case::unaligned(&[0, 0x1009, 0], &[])]
    #[case::none(&[], &[])]
    fn a_lone_word_names_a_function(#[case] table: &[u32], #[case] found: &[u64]) {
        let (code, _) =
            mips(0x1000, &[&RETURN[..], &[MOVE_A0_V0, 0x03e0_0008], &[0, 0xffff_ffff]].concat());
        let (table, _) = mips(0x4000, table);
        let arch = &hereticus_il::arch::mips::Mips32::LITTLE;
        let regions = [(0x4000, &table[..])];
        let region = Region::decode(arch, 0x1000, &code);
        assert_eq!(lone_pointers(arch, &regions, &region), found);
    }

    #[test]
    fn an_instruction_is_no_pointer() {
        let arch = &hereticus_il::arch::mips::Mips32::LITTLE;
        const SLL: u32 = 0x0002_3040; // sll a2, v0, 1
        let base = u64::from(SLL) - 8;
        let found = |around: [u32; 2]| {
            let words = [&RETURN[..], &[MOVE_A0_V0], &RETURN, &around, &[SLL], &around].concat();
            let (code, _) = mips(base, &words);
            lone_pointers(arch, &[(base, &code[..])], &Region::decode(arch, base, &code))
        };
        assert!(found(RETURN).is_empty(), "among code");
        assert_eq!(found([0xffff_ffff; 2]), [u64::from(SLL)], "among data");
    }

    /// Whatever the words are, each lone one names code in the region.
    #[test]
    fn lone_words_stay_in_the_code() {
        let arch = &hereticus_il::arch::mips::Mips32::LITTLE;
        bolero::check!().with_type::<(Vec<u8>, Vec<u8>)>().for_each(|(code, words)| {
            // The addresses are small, so that many words name code.
            let words: Vec<u8> = words.iter().flat_map(|&word| [word, 0, 0, 0]).collect();
            let regions = [(0x4000, &words[..])];
            let region = Region::decode(arch, 0, code);
            for address in lone_pointers(arch, &regions, &region) {
                assert!(address % 4 == 0 && address < code.len() as u64);
            }
        });
    }

    /// A callee that starts of functions follow does not return, so what
    /// follows its other calls starts a function too, with a frame or not.
    #[test]
    fn a_callee_that_functions_follow_never_returns() {
        const CALL_FAIL: [u32; 2] = [0x0c00_0002, 0]; // jal 0x8
        const CALL_LEAF: [u32; 2] = [0x0c00_0008, 0]; // jal 0x20
        let words = [
            &CALL_LEAF[..],
            &[BUG, 0], // 0x08: the callee that never returns
            &CALL_LEAF,
            &CALL_FAIL,
            &[MOVE_A0_V0], // 0x20: called
            &[MOVE_A0_V0],
            &CALL_FAIL,
            &[MOVE_A0_V0], // 0x30: nothing names it
            &RETURN,
        ]
        .concat();
        let arch = &hereticus_il::arch::mips::Mips32::LITTLE;
        let (code, _) = mips(0, &words);
        let region = Region::decode(arch, 0, &code);
        let once = BTreeSet::from([0x20]);
        assert!(
            calls_before_starts(arch, &region, &BTreeSet::new(), &once).is_empty(),
            "one can be chance"
        );
        let twice = BTreeSet::from([0x20, 0x30]);
        assert_eq!(calls_before_starts(arch, &region, &BTreeSet::new(), &twice), [0x18, 0x28]);
    }

    /// What follows the last call of a function starts one only where no
    /// branch crosses the call and no epilogue follows it.
    #[rstest::rstest]
    #[case::leaf(0, MOVE_A0_V0, &[0x28])]
    #[case::crossed(0x1040_0006, MOVE_A0_V0, &[])] // beqz v0, 0x2c
    #[case::epilogue(0, 0x8fbf_0014, &[])] // lw ra, 0x14(sp)
    fn code_after_a_last_call_starts_a_function(
        #[case] before: u32,
        #[case] after: u32,
        #[case] starts: &[u64],
    ) {
        const CALL_FAIL: [u32; 2] = [0x0c00_0003, 0]; // jal 0xc
        let words = [
            &[0x0c00_0015, 0][..], // 0x00: jal 0x54, a sure start
            &[MOVE_A0_V0, BUG],    // 0x0c: the callee that never returns
            &[before, 0],          // 0x10
            &CALL_FAIL,            // 0x18, crossed by `before`
            &CALL_FAIL,            // 0x20
            &[after, MOVE_A0_V0],  // 0x28
            &RETURN,
            &[0x0c00_0011, 0], // 0x38: jal 0x44
            &[MOVE_A0_V0],
            &[MOVE_A0_V0], // 0x44: called, after no call
            &CALL_FAIL,
            &[0],          // padding
            &[MOVE_A0_V0], // 0x54: called
            &CALL_FAIL,
            &[MOVE_A0_V0], // 0x60: called
            &RETURN,
            &[0x0c00_0018, 0], // jal 0x60
        ]
        .concat();
        let arch = &hereticus_il::arch::mips::Mips32::LITTLE;
        let found = starts_after_returns(arch, &mips(0, &words).0, 0);
        let near: Vec<u64> =
            found.into_iter().filter(|start| (0x21..0x38).contains(start)).collect();
        assert_eq!(near, starts);
    }

    #[test]
    fn a_frame_after_a_bug_starts_a_function() {
        let arch = &hereticus_il::arch::mips::Mips32::LITTLE;
        // A branch reaches the `break`, not the frame after it.
        let words = [&[0x1040_0003, 0][..], &RETURN, &[BUG, FRAME, 0xafbf_0014], &RETURN].concat();
        let (code, _) = mips(0, &words);
        assert_eq!(starts_after_returns(arch, &code, 0), [0x14]);
    }

    /// The code of a tracepoint sits after the return and ends in the
    /// epilogue of its function.
    #[test]
    fn code_that_restores_a_return_address_it_did_not_save_starts_nothing() {
        let arch = &hereticus_il::arch::mips::Mips32::LITTLE;
        let after = |restores: u32| {
            let words = [&[FRAME, 0xafbf_0014][..], &RETURN, &[MOVE_A0_V0, restores], &RETURN];
            starts_after_returns(arch, &mips(0, &words.concat()).0, 0)
        };
        assert!(after(0x8fbf_0014).is_empty(), "lw ra, 0x14(sp)");
        assert_eq!(after(0x8fb0_0014), [0x10], "lw s0, 0x14(sp)");
    }

    #[rstest::rstest]
    #[case::leaf(&[MOVE_A0_V0, 0x03e0_0008], true)]
    #[case::one_unread_word(&[MOVE_A0_V0, 0xffff_ffff, 0x03e0_0008], true)]
    #[case::unread_words(&[0xffff_ffff, 0xffff_ffff, 0x03e0_0008], false)]
    #[case::zeros(&[0; 80], false)]
    #[case::long(&[MOVE_A0_V0; 80], true)]
    #[case::empty(&[], false)]
    fn a_variable_does_not_read_as_a_function(#[case] words: &[u32], #[case] reads: bool) {
        let arch = &hereticus_il::arch::mips::Mips32::LITTLE;
        assert_eq!(holds_a_function(arch, &mips(0, words).0, 0), reads);
    }

    #[test]
    fn a_word_with_bit_0_set_tags_a_thumb_function() {
        let bytes = [0x01, 0x10, 0, 0, 0x00, 0x20, 0, 0];
        let regions = [(0x100, &bytes[..])];
        let tagged =
            tagged_functions(&hereticus_il::arch::thumb::Thumb2, &regions, &BTreeSet::new());
        assert_eq!(tagged, [0x1000]);
    }

    #[test]
    fn a_distance_word_tags_no_function() {
        let bytes = [0x01, 0x10, 0, 0];
        let regions = [(0x100, &bytes[..])];
        let distances = BTreeSet::from([0x100]);
        let tagged = tagged_functions(&hereticus_il::arch::thumb::Thumb2, &regions, &distances);
        assert!(tagged.is_empty());
    }

    #[test]
    fn the_tail_of_a_text_tags_no_function() {
        // `"ue"` of `"true"` reads as 0x6575, which has bit 0 set.
        let bytes = *b"\0\0tr\x75\x65\0\0";
        let regions = [(0x100, &bytes[..])];
        let tagged =
            tagged_functions(&hereticus_il::arch::thumb::Thumb2, &regions, &BTreeSet::new());
        assert!(tagged.is_empty());
    }

    /// Thumb code at 0x1000 that loads the pool word at 0x100c, returns,
    /// holds `between` up to the pool, then a second function at 0x1010.
    fn loads_over(between: &[u8]) -> Vec<u8> {
        let halfwords = |words: &[u16]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        // ldr r0, [pc, 8]; bx lr
        let mut code = halfwords(&[0x4802, 0x4770]);
        code.extend_from_slice(between);
        assert_eq!(code.len(), 0xc, "the pool sits at 0x100c");
        code.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        // movs r0, 1; bx lr
        code.extend(halfwords(&[0x2001, 0x4770]));
        code
    }

    fn pool_span_survivors(code: &[u8], starts: &[(u64, Source)]) -> Vec<u64> {
        let regions = [(0x1000, code)];
        let arch = &hereticus_il::arch::thumb::Thumb2;
        let kept = outside_pool_spans(
            starts.iter().copied().collect(),
            arch,
            &[Region::decode(arch, 0x1000, code)],
            &Memory::new(&regions),
        );
        kept.into_iter().map(|(address, _)| address).collect()
    }

    /// movs r0, 0; bx lr; nop; nop
    const LANDING: [u8; 8] = [0x00, 0x20, 0x70, 0x47, 0x00, 0xbf, 0x00, 0xbf];

    #[test]
    fn a_guess_between_a_load_and_its_pool_is_dropped() {
        let code = loads_over(&LANDING);
        let starts = [
            (0x1000, Source::AfterReturn),
            (0x1004, Source::AfterReturn),
            (0x1010, Source::AfterReturn),
        ];
        assert_eq!(pool_span_survivors(&code, &starts), [0x1000, 0x1010]);
    }

    #[test]
    fn an_exact_start_between_a_load_and_its_pool_stays() {
        let code = loads_over(&LANDING);
        let starts = [(0x1004, Source::CallTarget)];
        assert_eq!(pool_span_survivors(&code, &starts), [0x1004]);
    }

    #[test]
    fn a_span_with_a_word_that_does_not_decode_drops_nothing() {
        // movs r0, 0; bx lr; then a word that is no T32 instruction.
        let code = loads_over(&[0x00, 0x20, 0x70, 0x47, 0xf0, 0xf7, 0x00, 0xa0]);
        let starts = [(0x1004, Source::AfterReturn)];
        assert_eq!(pool_span_survivors(&code, &starts), [0x1004]);
    }

    #[test]
    fn neon_between_a_load_and_its_pool_still_drops_the_guess() {
        // movs r0, 0; bx lr; then NEON `vmov.i32 q8, 0`, which stays opaque.
        let code = loads_over(&[0x00, 0x20, 0x70, 0x47, 0xc0, 0xef, 0x50, 0x00]);
        let starts = [(0x1004, Source::AfterReturn)];
        assert!(pool_span_survivors(&code, &starts).is_empty());
    }

    #[test]
    fn an_architecture_without_pool_loads_drops_nothing() {
        let code = loads_over(&LANDING);
        let regions = [(0x1000, code.as_slice())];
        let starts: BTreeSet<(u64, Source)> = [(0x1004, Source::AfterReturn)].into();
        let decoded = [Region::decode(&Arm32, 0x1000, &code)];
        let kept = outside_pool_spans(starts.clone(), &Arm32, &decoded, &Memory::new(&regions));
        assert_eq!(kept, starts);
    }

    /// A Thumb function at 0x1000 that ends with a loop, `b` back to
    /// 0x1004, then `between`, then a second function.
    fn loop_then(between: &[u16]) -> Vec<u8> {
        // push {r4, lr}; movs r0, 0; adds r0, 1; b 0x1004
        let mut halfwords = vec![0xb510, 0x2000, 0x3001, 0xe7fd];
        halfwords.extend_from_slice(between);
        // movs r0, 1; bx lr
        halfwords.extend([0x2001, 0x4770]);
        halfwords.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn padding_after_a_loop_back_ends_the_function() {
        let code = loop_then(&[0xbf00, 0xbf00]);
        let starts = starts_after_returns(&hereticus_il::arch::thumb::Thumb2, &code, 0x1000);
        assert!(starts.contains(&0x100c), "{starts:x?}");
    }

    #[test]
    fn where_no_jump_goes_unread_a_loop_back_ends_the_function() {
        let code = loop_then(&[]);
        let starts = starts_after_returns(&hereticus_il::arch::thumb::Thumb2, &code, 0x1000);
        assert!(starts.contains(&0x1008), "{starts:x?}");
    }

    /// An A32 function at 0x1000 that ends with a loop, `b` back to
    /// 0x1008, then `between`, then a second function.
    fn a32_loop_then(between: &[u32]) -> Vec<u8> {
        // push {r4, lr}; mov r0, 0; add r0, r0, 1; b 0x1008
        let mut words = vec![0xe92d_4010, 0xe3a0_0000, 0xe280_0001, 0xeaff_fffd];
        words.extend_from_slice(between);
        // mov r0, 1; bx lr
        words.extend([0xe3a0_0001, 0xe12f_ff1e]);
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn where_a_table_jump_looks_like_others_only_padding_ends_a_loop() {
        let bare = starts_after_returns(&Arm32, &a32_loop_then(&[]), 0x1000);
        assert!(!bare.contains(&0x1010), "{bare:x?}");
        let padded = starts_after_returns(&Arm32, &a32_loop_then(&[0xe320_f000]), 0x1000);
        assert!(padded.contains(&0x1014), "{padded:x?}");
    }

    #[test]
    fn after_an_unread_table_only_padding_ends_a_loop() {
        // push {r4, lr}; tbb [pc, r0] with no bound before it, then a loop.
        let code: Vec<u8> = [0xb510u16, 0xe8df, 0xf000, 0x2000, 0x3001, 0xe7fd, 0x2001, 0x4770]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let starts = starts_after_returns(&hereticus_il::arch::thumb::Thumb2, &code, 0x1000);
        assert!(!starts.contains(&0x100c), "{starts:x?}");
    }

    /// A32 code at 0x1000 that jumps through a table of byte offsets, as
    /// GCC does for ARMv5TE, whose first case makes a frame late, after a
    /// `mov r0, r0` filler.
    #[test]
    fn a_late_frame_on_the_first_case_of_a_table_starts_nothing() {
        let words = [
            0xe59f_2030u32, // ldr r2, [pc, 0x30]: the table, from 0x100c
            0xe08f_2002,    // add r2, pc, r2
            0xe353_0001,    // cmp r3, 1
            0x8a00_0007,    // bhi 0x1030
            0xe7d2_3003,    // ldrb r3, [r2, r3]
            0xe08f_f103,    // add pc, pc, r3, lsl 2
            0xe1a0_0000,    // mov r0, r0
            0xe92d_4010,    // case 0: push {r4, lr}
            0xebff_fff6,    // bl 0x1000
            0xe8bd_8010,    // pop {r4, pc}
            0xe3a0_0001,    // case 1: mov r0, 1
            0xe12f_ff1e,    // bx lr
            0xe3a0_0000,    // default: mov r0, 0
            0xe12f_ff1e,    // bx lr
            0x0000_0030,    // the pool word
            0x0000_0300,    // the table: case 0 at 0, case 1 at 3 words
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let starts = starts_after_returns(&Arm32, &code, 0x1000);
        for case in [0x1018, 0x101c, 0x1028, 0x1030] {
            assert!(!starts.contains(&case), "{case:x} in {starts:x?}");
        }
    }

    /// `bl` to a label inside a function, as ARMv6-M jumps far, calls
    /// nothing: the code there pops a frame it did not push.
    #[test]
    fn a_bl_to_an_epilogue_calls_nothing() {
        let halfwords = |words: &[u16]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        // push {r4, lr}; bl 0x100c; bl 0x1010; movs r0, 0;
        // 0x100c: add sp, 8; pop {r4, pc};
        // 0x1010: push {r4, lr}; pop {r4, pc}
        let code = halfwords(&[
            0xb510, 0xf000, 0xf803, 0xf000, 0xf803, 0x2000, 0xb002, 0xbd10, 0xb510, 0xbd10,
        ]);
        let targets = call_targets(
            &hereticus_il::arch::thumb::Thumb2,
            &Region::decode(&hereticus_il::arch::thumb::Thumb2, 0x1000, &code),
        );
        assert_eq!(targets, [0x1010], "the epilogue at 0x100c is no function");
    }

    #[test]
    fn words_follow_the_alignment_of_the_address_not_of_the_region() {
        // The region starts two bytes before a word boundary.
        let bytes = [0xff, 0xff, 0x01, 0x10, 0, 0];
        let regions = [(0x102, &bytes[..])];
        let tagged =
            tagged_functions(&hereticus_il::arch::thumb::Thumb2, &regions, &BTreeSet::new());
        assert_eq!(tagged, [0x1000]);
    }

    #[test]
    fn sign_extension_keeps_small_offsets() {
        assert_eq!(sign_extend_31(0), 0);
        assert_eq!(sign_extend_31(8), 8);
        assert_eq!(sign_extend_31(0x100), 0x100);
    }

    #[test]
    fn sign_extension_handles_negative_offsets() {
        // The top bit of a 31-bit field marks a negative offset.
        assert_eq!(sign_extend_31(0x7fff_ffff), -1);
        assert_eq!(sign_extend_31(0x7fff_fffe), -2);
    }

    /// A raw ARM image to load at 0x1000: `functions` functions of four
    /// words from 0, then `tail` at 0x200, then an index at 0x400 with an
    /// inline entry for each function and a last entry that cannot unwind,
    /// which names 0x200.
    fn image_with_index(functions: usize, tail: &[u32]) -> Vec<u8> {
        const TAIL: usize = 0x200;
        const TABLE: usize = 0x400;
        let body = [0xe92d_4010_u32, 0xe1a0_0000, 0xe1a0_0000, 0xe8bd_8010];

        let mut words = vec![0_u32; 0x600 / 4];
        for function in 0..functions {
            words[function * 4..function * 4 + 4].copy_from_slice(&body);
        }
        words[TAIL / 4..TAIL / 4 + tail.len()].copy_from_slice(tail);
        let prel31 = |from: usize, to: usize| (to as u32).wrapping_sub(from as u32) & 0x7fff_ffff;
        let targets = (0..functions).map(|function| (function * 16, 0x80b0_b0b0));
        for (entry, (target, unwinding)) in
            targets.chain(core::iter::once((TAIL, EXIDX_CANTUNWIND))).enumerate()
        {
            let at = TABLE + entry * EXIDX_ENTRY_LEN;
            words[at / 4] = prel31(at, target);
            words[at / 4 + 1] = unwinding;
        }
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn reads_an_index_in_a_raw_image() {
        let image = image_with_index(20, &[0xe52d_e004]);
        let index = find_exception_index(&image, 0x1000, &Arm32);
        assert_eq!(index.len(), 21);
        assert_eq!(index[0], IndexEntry { address: 0x1000, unwinding: Unwinding::Described });
        assert_eq!(index[20], IndexEntry { address: 0x1200, unwinding: Unwinding::CannotUnwind });
    }

    /// The last entry names the end of `.text`, and zero fill can come
    /// before the section after it: the entry then names what follows.
    #[test]
    fn the_last_entry_steps_over_zero_fill() {
        let image = image_with_index(20, &[0, 0, 0xe52d_e004]);
        let index = find_exception_index(&image, 0x1000, &Arm32);
        assert_eq!(index.last().map(|entry| entry.address), Some(0x1208));

        // Past the fill there must be code, or the entry is no entry.
        let image = image_with_index(20, &[0, 0, 0x0000_0010]);
        let index = find_exception_index(&image, 0x1000, &Arm32);
        assert_eq!(index.len(), 20, "the run ends before it");
    }

    /// A word with a clear top bit is the way to a description in a table of
    /// its own, and a linker merges no such entries.
    #[test]
    fn a_description_in_a_table_of_its_own_is_told_apart() {
        const SECOND_ENTRY: usize = 0x408;
        let mut image = image_with_index(20, &[0xe52d_e004]);
        image[SECOND_ENTRY + 4..][..4].copy_from_slice(&0x80_u32.to_le_bytes());
        let index = find_exception_index(&image, 0x1000, &Arm32);
        assert_eq!(index[0].unwinding, Unwinding::Described);
        assert_eq!(index[1].unwinding, Unwinding::DescribedApart);
        assert_eq!(mergeable_ranges(&index[..4]), [0x1000..0x1010, 0x1020..0x1030]);
    }

    /// A few entries can occur by chance, so too short a run is no index.
    #[test]
    fn a_short_run_is_no_index() {
        let image = image_with_index(10, &[0xe52d_e004]);
        assert!(find_exception_index(&image, 0x1000, &Arm32).is_empty());
    }

    #[test]
    fn an_exact_source_is_told_from_a_guess() {
        assert!(Source::Symbol.is_exact());
        assert!(Source::ExceptionIndex.is_exact());
        assert!(Source::CallTarget.is_exact());
        assert!(!Source::AfterReturn.is_exact());
    }

    /// The strongest source must sort first, so it wins for a shared address.
    #[test]
    fn sources_rank_strongest_first() {
        let mut sources =
            vec![Source::AfterReturn, Source::CallTarget, Source::Symbol, Source::ExceptionIndex];
        sources.sort();
        assert_eq!(
            sources,
            [Source::Symbol, Source::ExceptionIndex, Source::CallTarget, Source::AfterReturn]
        );
    }

    #[test]
    fn finds_nothing_in_bytes_that_are_not_an_object() {
        assert!(recover_functions(b"not an object", &Arm32).is_empty());
    }

    #[test]
    fn finds_nothing_in_an_empty_input() {
        assert!(recover_functions(&[], &Arm32).is_empty());
    }

    #[test]
    fn a_call_to_itself_is_not_a_function_start() {
        // bl .-8, the placeholder a linker has yet to fill in.
        let code = [0xfe, 0xff, 0xff, 0xeb];
        assert!(call_targets(&Arm32, &Region::decode(&Arm32, 0x1000, &code)).is_empty());
    }

    #[test]
    fn a_real_call_target_is_a_function_start() {
        // `bl` to the third word, then `bx lr`, then the function called. An
        // assembler emits a placeholder and a relocation for this, so the
        // encoding is written out directly. A zero offset field means "two
        // words ahead", because the encoding carries the pipeline bias.
        let code = [0x00, 0x00, 0x00, 0xeb, 0x1e, 0xff, 0x2f, 0xe1, 0x00, 0x00, 0x81, 0xe0];
        assert_eq!(
            call_targets(&Arm32, &Region::decode(&Arm32, 0, &code)),
            vec![0x8],
            "the call target starts a function"
        );
    }

    #[test]
    fn a_return_followed_by_code_starts_a_function() {
        // add, bx lr, add
        let code = [0x00, 0x00, 0x81, 0xe0, 0x1e, 0xff, 0x2f, 0xe1, 0x00, 0x00, 0x81, 0xe0];
        assert_eq!(starts_after_returns(&Arm32, &code, 0x1000), vec![0x1008]);
    }

    /// A return in the middle of a function must not start a new one.
    ///
    /// Most functions return from more than one place. Treating an early exit
    /// as the end of a function cut one function into several: a stripped
    /// kernel object recovered ten functions where four exist.
    #[test]
    fn a_return_branched_across_does_not_start_a_function() {
        // b +0x8 (past the return), bx lr, add
        let code = [
            0x00, 0x00, 0x00, 0xea, // b, two words forward
            0x1e, 0xff, 0x2f, 0xe1, // bx lr, inside the function
            0x00, 0x00, 0x81, 0xe0, // add, still the same function
        ];
        assert!(
            starts_after_returns(&Arm32, &code, 0).is_empty(),
            "a branch lands past this return, so control flows through it"
        );
    }

    /// A return nothing branches across still ends a function.
    #[test]
    fn a_return_nothing_crosses_starts_a_function() {
        // bx lr, add
        let code = [0x1e, 0xff, 0x2f, 0xe1, 0x00, 0x00, 0x81, 0xe0];
        assert_eq!(starts_after_returns(&Arm32, &code, 0), vec![0x4]);
    }

    /// Zero fill after a return is the linker's, and the code after it
    /// starts a function, as the PLT header does after `.text`.
    #[test]
    fn a_return_then_zero_fill_starts_a_function_after_the_fill() {
        let code = [
            0x1e, 0xff, 0x2f, 0xe1, // bx lr
            0x00, 0x00, 0x00, 0x00, // zero fill, `andeq r0, r0, r0`
            0x04, 0xe0, 0x2d, 0xe5, // str lr, [sp, -0x4]!: the PLT header
        ];
        assert_eq!(starts_after_returns(&Arm32, &code, 0x1000), vec![0x1008]);
    }

    /// A prologue starts a function whatever comes before it.
    ///
    /// An error path can jump backwards over the end of its own function, and
    /// that jump would otherwise hide the function that follows. Measured on a
    /// kernel object: `objpool_free` sits after `b` rather than after a
    /// return, and was lost until the prologue was trusted on its own.
    #[test]
    fn a_prologue_starts_a_function_after_a_jump() {
        // b backwards, then push {r4, lr}
        let code = [
            0xfe, 0xff, 0xff, 0xea, // b, to itself
            0x10, 0x40, 0x2d, 0xe9, // push {r4, lr}
        ];
        assert_eq!(
            starts_after_returns(&Arm32, &code, 0),
            vec![0x4],
            "a saved link register opens a function"
        );
    }

    #[test]
    fn a_return_at_the_end_starts_nothing() {
        let code = [0x00, 0x00, 0x81, 0xe0, 0x1e, 0xff, 0x2f, 0xe1];
        assert!(starts_after_returns(&Arm32, &code, 0).is_empty());
    }

    /// A prologue behind a literal pool still starts a function.
    ///
    /// A compiler can place pool constants between two functions. Those words
    /// decode as `Unknown`, and a scan that stopped at the first one lost the
    /// prologue behind them. Measured on a kernel image: functions reached
    /// only through a pointer (`0x801df80c`, `0x80267d5c`) sit after their
    /// predecessor's pool, and were the two boundaries Ghidra found that this
    /// missed.
    /// A prologue behind a literal pool still starts a function.
    ///
    /// The three pool words here are real addresses taken from a firmware
    /// image at `0x801df800`; they decode as valid-looking instructions, not
    /// as `Unknown`, which is exactly why judging only the word after the
    /// terminator missed the prologue two words on. The `push` is the wide
    /// register save that opens `0x801df80c`, a function reached only through
    /// a pointer.
    #[test]
    fn a_prologue_behind_a_literal_pool_starts_a_function() {
        let code = [
            0xed, 0xff, 0xff, 0xea, // b, ends the function
            0x0a, 0x00, 0x70, 0x00, // 0x00700000, a pool constant, not code
            0xe8, 0xc0, 0xa1, 0x80, // 0x80a1c0e8, a stored address
            0x80, 0x04, 0xaa, 0x80, // 0x80aa0480, a stored address
            0xf0, 0x4f, 0x2d, 0xe9, // push {r4-r8, sb, sl, fp, lr}, the prologue
        ];
        assert_eq!(
            starts_after_returns(&Arm32, &code, 0),
            vec![0x10],
            "a prologue past the pool is a function start"
        );
    }

    /// A prologue far past a terminator is not read as a function start.
    ///
    /// Beyond a short pool the scan is in a function body, where a wide
    /// register save is not a prologue. The bound keeps the pool scan from
    /// walking that far.
    #[test]
    fn a_prologue_far_past_a_terminator_is_not_claimed() {
        let mut code = vec![0xed, 0xff, 0xff, 0xea]; // b, ends the function
        // Ten pool-looking words: longer than a real inter-function pool.
        for _ in 0..10 {
            code.extend_from_slice(&[0x80, 0x04, 0xaa, 0x80]);
        }
        code.extend_from_slice(&[0xf0, 0x4f, 0x2d, 0xe9]); // push, too far to be a start
        assert!(
            starts_after_returns(&Arm32, &code, 0).is_empty(),
            "a prologue past a long run is not claimed"
        );
    }

    /// A second terminator ends the pool scan before a later prologue.
    ///
    /// Past a return the scan is in real control flow, so a prologue there is
    /// inside a function, not after a pool.
    #[test]
    fn a_prologue_after_a_second_terminator_is_not_claimed() {
        let code = [
            0xed, 0xff, 0xff, 0xea, // b, ends the function
            0x80, 0x04, 0xaa, 0x80, // one pool word
            0x1e, 0xff, 0x2f, 0xe1, // bx lr, a second terminator: pool is over
            0xf0, 0x4f, 0x2d, 0xe9, // push, but now inside real code
        ];
        // The second terminator itself starts a scan, and the push right after
        // it is a genuine start; what must not happen is the FIRST scan
        // reaching across the bx lr to claim the push.
        assert_eq!(
            starts_after_returns(&Arm32, &code, 0),
            vec![0xc],
            "only the prologue right after the second terminator is a start"
        );
    }

    /// Code after a return that branches back into the middle of the
    /// function before is more of it, reached through a table not read.
    #[test]
    fn a_block_that_branches_back_continues_its_function() {
        let words = |last: u32| {
            arm_code(&[
                0xe92d_4010, // 0x00 push {r4, lr}
                0xe1a0_4000, // 0x04 mov r4, r0
                0xe354_0000, // 0x08 cmp r4, #0
                0xe8bd_8010, // 0x0c pop {r4, pc}
                0xe59d_0000, // 0x10 ldr r0, [sp]
                last,        // 0x14
            ])
        };
        let back = words(0xeaff_fffa); // b 0x04
        assert!(!starts_after_returns(&Arm32, &back, 0).contains(&0x10));
        let leaves = words(0xe12f_ff1e); // bx lr
        assert!(starts_after_returns(&Arm32, &leaves, 0).contains(&0x10));
    }

    /// A call that does not return can be followed by the pool word it
    /// loads, and then by the next function, which a tail jump from
    /// another function may reach, as `b luaV_div` does in Lua for ARM.
    #[test]
    fn a_prologue_past_the_pool_after_a_call_starts_a_function() {
        let code = arm_code(&[
            0xe92d_4010, // 0x00 push {r4, lr}
            0xe59f_0000, // 0x04 ldr r0, [pc]: the word at 0x0c
            0xeb00_003c, // 0x08 bl 0x100, which does not return
            0xfe8a_5c6a, // 0x0c pool word, `cdp2`
            0xe92d_4010, // 0x10 push {r4, lr}
            0xe8bd_8010, // 0x14 pop {r4, pc}
            0xe92d_4010, // 0x18 push {r4, lr}
            0xeaff_fffb, // 0x1c b 0x10, a tail call
        ]);
        assert!(starts_after_returns(&Arm32, &code, 0).contains(&0x10));
    }

    /// A leaf with no frame past the pool after such a call starts a
    /// function too, where a jump from another function reaches it.
    #[test]
    fn a_leaf_past_the_pool_that_a_tail_call_reaches_starts_a_function() {
        let code = arm_code(&[
            0xe92d_4010, // 0x00 push {r4, lr}
            0xe59f_0000, // 0x04 ldr r0, [pc]: the word at 0x0c
            0xeb00_003c, // 0x08 bl 0x100, which does not return
            0xfe8a_5c6a, // 0x0c pool word, `cdp2`
            0xe590_0000, // 0x10 ldr r0, [r0]
            0xe12f_ff1e, // 0x14 bx lr
            0xe92d_4010, // 0x18 push {r4, lr}
            0xeaff_fffb, // 0x1c b 0x10, a tail call
        ]);
        assert!(starts_after_returns(&Arm32, &code, 0).contains(&0x10));
    }

    /// What a conditional branch of the function reaches past the pool is
    /// more of the function, even where it makes a frame.
    #[test]
    fn a_frame_past_the_pool_that_a_conditional_branch_reaches_stays_inside() {
        let code = arm_code(&[
            0xe92d_4010, // 0x00 push {r4, lr}
            0xe350_0000, // 0x04 cmp r0, 0
            0x1a00_0002, // 0x08 bne 0x18
            0xe59f_0000, // 0x0c ldr r0, [pc]: the word at 0x14
            0xeb00_003a, // 0x10 bl 0x100, which does not return
            0xfe8a_5c6a, // 0x14 pool word, `cdp2`
            0xe92d_4010, // 0x18 push {r4, lr}
            0xe8bd_8010, // 0x1c pop {r4, pc}
        ]);
        assert!(!starts_after_returns(&Arm32, &code, 0).contains(&0x18));
    }

    /// What follows a loop that closes with a jump, or a call with no pool
    /// after it, starts a function where tail calls from two other functions
    /// reach it. From one, it may be the cold part of the function jumping
    /// back.
    #[rstest::rstest]
    #[case::loop_two_callers(0xeaff_fffc, 0xeaff_fff9, true)] // b 0x04; b 0x10
    #[case::loop_one_caller(0xeaff_fffc, 0xe8bd_8010, false)] // b 0x04; pop {r4, pc}
    #[case::call_two_callers(0xeb00_003b, 0xeaff_fff9, true)] // bl 0x100; b 0x10
    #[case::call_one_caller(0xeb00_003b, 0xe8bd_8010, false)] // bl 0x100; pop {r4, pc}
    fn code_that_two_tail_calls_reach_starts_a_function(
        #[case] end: u32,
        #[case] last: u32,
        #[case] starts: bool,
    ) {
        let code = arm_code(&[
            0xe92d_4010, // 0x00 push {r4, lr}
            0xe250_0001, // 0x04 subs r0, r0, 1
            0x1aff_fffd, // 0x08 bne 0x04
            end,         // 0x0c
            0xe3a0_0001, // 0x10 mov r0, 1
            0xe12f_ff1e, // 0x14 bx lr
            0xe92d_4010, // 0x18 push {r4, lr}
            0xeaff_fffb, // 0x1c b 0x10
            0xe92d_4010, // 0x20 push {r4, lr}
            last,        // 0x24
        ]);
        assert_eq!(starts_after_returns(&Arm32, &code, 0).contains(&0x10), starts);
    }

    /// `b .` before the pool of the function is its guard, but without a
    /// pool after it, as a handler of firmware that only hangs, it is a
    /// function of its own.
    #[rstest::rstest]
    #[case::guard(0xe59f_0004, 0x1234_5678, false)] // ldr r0, [pc, 4]: the word at 0x0c
    #[case::handler(0xe3a0_0000, 0xe3a0_0001, true)] // mov r0, 0; mov r0, 1
    fn a_jump_to_itself_before_a_pool_is_a_guard(
        #[case] first: u32,
        #[case] after: u32,
        #[case] starts: bool,
    ) {
        let code = arm_code(&[
            first,       // 0x00
            0xe12f_ff1e, // 0x04 bx lr
            0xeaff_fffe, // 0x08 b .
            after,       // 0x0c
            0xe12f_ff1e, // 0x10 bx lr
        ]);
        assert_eq!(starts_after_returns(&Arm32, &code, 0).contains(&0x08), starts);
    }

    /// Nothing falls through a jump to itself, so after it and the pool,
    /// a function starts.
    #[test]
    fn a_jump_to_itself_ends_a_function() {
        let code = arm_code(&[
            0xe59f_0008, // 0x00 ldr r0, [pc, 8]: the word at 0x10
            0xe350_0000, // 0x04 cmp r0, 0
            0xeaff_fffc, // 0x08 b 0x00
            0xeaff_fffe, // 0x0c b .
            0x1234_5678, // 0x10 the pool word
            0xe3a0_0001, // 0x14 mov r0, 1
            0xe12f_ff1e, // 0x18 bx lr
        ]);
        assert!(starts_after_returns(&Arm32, &code, 0).contains(&0x14));
    }

    /// Padding between functions must not be mistaken for their start.
    #[test]
    fn padding_after_a_return_is_stepped_over() {
        // bx lr, nop, add
        let code = [0x1e, 0xff, 0x2f, 0xe1, 0x00, 0xf0, 0x20, 0xe3, 0x00, 0x00, 0x81, 0xe0];
        assert_eq!(starts_after_returns(&Arm32, &code, 0), vec![0x8], "the nop is padding");
    }

    /// A function that nothing calls, whose address the code takes, starts
    /// where that address points, when the regions hold only code.
    #[test]
    fn a_function_whose_address_is_taken_starts_there() {
        let code = arm_code(&[
            0xe59f_0004, // 0x00 ldr r0, [pc, 0x4]: the word at 0x0c
            0xe08f_0000, // 0x04 add r0, pc, r0: 0x0c + 0x4
            0xeaff_fffc, // 0x08 b 0x0
            0x0000_0004, // 0x0c the distance to 0x10
            0xe3a0_0001, // 0x10 mov r0, 1
            0xe12f_ff1e, // 0x14 bx lr
        ]);
        let regions = [(0, code.as_slice())];
        let starts = |contents: Regions| -> Vec<u64> {
            recover_in_memory(
                &regions,
                &[],
                &Linked::default(),
                contents,
                &Arm32,
                &Memory::new(&regions),
            )
            .iter()
            .map(|found| found.address)
            .collect()
        };
        assert_eq!(starts(Regions::CodeOnly), [0x0, 0x10]);
        assert_eq!(starts(Regions::CodeAndData), [0x0], "an address in a raw image can be data");
    }

    /// A relocated pointer to a T32 function has bit 0 set, and still
    /// names where the function starts.
    #[test]
    fn a_relocated_pointer_to_a_t32_function_starts_it() {
        use hereticus_il::arch::thumb::Thumb2;

        let code: Vec<u8> = [
            0xb510_u16, // 0x00 push {r4, lr}
            0x4801,     // 0x02 ldr r0, [pc, 4]: the word at 0x08
            0xbd10,     // 0x04 pop {r4, pc}
            0xbf00,     // 0x06 nop
            0x0000,     // 0x08 the pool word
            0x0000, 0x6800, // 0x0c ldr r0, [r0]
            0x4770, // 0x0e bx lr
        ]
        .iter()
        .flat_map(|halfword| halfword.to_le_bytes())
        .collect();
        let regions = [(0x1000, code.as_slice())];
        // The code after the return starts a function anyway, but only as a
        // guess: the pointer makes it a fact.
        let starts = |pointers: Vec<u64>| -> Vec<(u64, Source)> {
            let linked = Linked { pointers: vec![pointers], ..Linked::default() };
            recover_in_memory(
                &regions,
                &[],
                &linked,
                Regions::CodeOnly,
                &Thumb2,
                &Memory::new(&regions),
            )
            .iter()
            .map(|found| (found.address, found.source))
            .collect()
        };
        assert_eq!(
            starts(vec![0x100d]),
            [(0x1000, Source::AfterReturn), (0x100c, Source::CallTarget)]
        );
        assert_eq!(starts(vec![]), [(0x1000, Source::AfterReturn), (0x100c, Source::AfterReturn)]);
    }

    /// An x86 jump to the next instruction in its long form is a tail call
    /// the linker resolved to the function it put next. The short form is
    /// written by hand, to a label of the same function.
    #[rstest::rstest]
    #[case::long(&[0xe9, 0x00, 0x00, 0x00, 0x00], true)]
    #[case::short(&[0xeb, 0x00], false)]
    fn an_x86_long_jump_to_the_next_instruction_starts_a_function(
        #[case] jump: &[u8],
        #[case] starts: bool,
    ) {
        use hereticus_il::arch::x86::X86;

        let mut code = vec![0x45, 0x31, 0xc9]; // xor r9d, r9d
        code.extend(jump);
        let next = 0x1000 + code.len() as u64;
        code.extend([0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]); // mov eax, 1; ret
        let found: Vec<u64> = recover_from_regions(&[(0x1000, code.as_slice())], &[], &X86::BITS64)
            .iter()
            .map(|found| found.address)
            .collect();
        assert_eq!(found.contains(&next), starts, "{found:x?}");
    }

    /// A zero word at the end of a function is padding, but for a pool word
    /// that its code loads.
    #[rstest::rstest]
    #[case::loaded(0xe59f_0000, 12)] // ldr r0, [pc]: the word at 0x08
    #[case::padding(0xe3a0_0000, 8)] // mov r0, 0
    fn a_zero_word_the_code_loads_stays(#[case] first: u32, #[case] length: usize) {
        let code = arm_code(&[
            first,       // 0x00
            0xe12f_ff1e, // 0x04 bx lr
            0x0000_0000, // 0x08
        ]);
        let found = recover_from_regions(&[(0, code.as_slice())], &[], &Arm32);
        assert_eq!(found.iter().map(|found| found.code.len()).collect::<Vec<_>>(), [length]);
    }

    /// The stubs that GNU `ld` puts among AArch64 functions for the erratum
    /// 843419 start no function, where a return ends the code before them
    /// or where a range of call frame information does.
    #[rstest::rstest]
    #[case::after_a_return(Vec::new())]
    #[case::after_a_range(index_from_ranges(&[0x1000..0x1004, 0x1020..0x1028], &Aarch64))]
    fn an_island_of_linker_stubs_starts_no_function(#[case] index: Vec<IndexEntry>) {
        let code: Vec<u8> = [
            0xd65f_03c0_u32, // 0x1000 ret
            0x1400_0007,     // 0x1004 b 0x1020, over the island
            0xd503_201f,     // 0x1008 nop
            0xf940_0022,     // 0x100c ldr x2, [x1]
            0x17ff_fffc,     // 0x1010 b 0x1000, back
            0x0000_0000,     // 0x1014
            0x0000_0000,     // 0x1018
            0x0000_0000,     // 0x101c
            0xa9bf_7bfd,     // 0x1020 stp x29, x30, [sp, #-0x10]!
            0xd65f_03c0,     // 0x1024 ret
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let found: Vec<u64> = recover_from_regions(&[(0x1000, code.as_slice())], &index, &Aarch64)
            .iter()
            .map(|found| found.address)
            .collect();
        assert_eq!(found, [0x1000, 0x1020]);
    }

    /// No code runs into `int3` fill, so the code after it starts a
    /// function, whatever ends the code before it, and a `nop` after the
    /// fill is its first work.
    #[rstest::rstest]
    #[case::nop_after_fill(
        &[
            0xc3, //             0x1000 ret
            0xcc, 0xcc, 0xcc, // 0x1001 int3
            0x90, //             0x1004 nop
            0x31, 0xc0, //       0x1005 xor eax, eax
            0xc3, //             0x1007 ret
        ],
        0x1004
    )]
    #[case::jump_before_fill(
        &[
            0x31, 0xc0, //       0x1000 xor eax, eax
            0xeb, 0x10, //       0x1002 jmp 0x1014
            0xcc, 0xcc, //       0x1004 int3
            0x31, 0xc9, //       0x1006 xor ecx, ecx
            0xc3, //             0x1008 ret
            0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 0x1009 int3
            0xc3, //             0x1010 ret, a function another calls
            0xcc, 0xcc, 0xcc, // 0x1011 int3
            0xc3, //             0x1014 ret, where the jump goes
            0xe8, 0xf6, 0xff, 0xff, 0xff, // 0x1015 call 0x1010
        ],
        0x1006
    )]
    #[case::call_before_fill(
        &[
            0xe8, 0x0b, 0x00, 0x00, 0x00, // 0x1000 call 0x1010
            0xcc, 0xcc, 0xcc, //             0x1005 int3
            0x31, 0xc0, //                   0x1008 xor eax, eax
            0xc3, //                         0x100a ret
            0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // 0x100b int3
            0xc3, //                         0x1010 ret
        ],
        0x1008
    )]
    fn code_after_int3_fill_starts_a_function(#[case] code: &[u8], #[case] start: u64) {
        use hereticus_il::arch::x86::X86;

        let found: Vec<u64> = recover_from_regions(&[(0x1000, code)], &[], &X86::BITS64)
            .iter()
            .map(|found| found.address)
            .collect();
        assert!(found.contains(&start), "{found:x?}");
    }

    /// Old GNU `as` jumps over the fill between two functions.
    #[test]
    fn a_function_starts_past_a_jump_over_fill() {
        use hereticus_il::arch::x86::X86;

        let code = [&[0xc3, 0xeb, 0x0d][..], &[0x90; 13], &[0x31, 0xc9, 0xc3]].concat();
        let found = recover_from_regions(&[(0x1000, &code)], &[], &X86::BITS32);
        assert!(found.iter().any(|found| found.address == 0x1010));
    }

    /// Clang for a Linux kernel puts 16 bytes of `nop` between the fill and
    /// each function, and the function starts after them.
    #[test]
    fn a_function_starts_past_the_nops_after_fill() {
        use hereticus_il::arch::x86::X86;

        let code =
            [&[0x31, 0xc0, 0xc3][..], &[0xcc; 13], &[0x90; 16], &[0x31, 0xc9, 0xc3]].concat();
        let found: Vec<u64> = recover_from_regions(&[(0x1000, &code)], &[], &X86::BITS64)
            .iter()
            .map(|found| found.address)
            .collect();
        assert_eq!(found, [0x1000, 0x1020]);
    }

    /// A thunk inside a function, which a short call reaches and the jump
    /// before it skips, starts no function, and nor does the code after it.
    #[test]
    fn an_inline_thunk_starts_no_function() {
        use hereticus_il::arch::x86::X86;

        let code = [
            0x53, //                               0x1000 push ebx
            0xe8, 0x08, 0x00, 0x00, 0x00, //       0x1001 call 0x100e
            0x81, 0xc3, 0x62, 0x67, 0x03, 0x00, // 0x1006 add ebx, 0x36762
            0xeb, 0x04, //                         0x100c jmp 0x1012
            0x8b, 0x1c, 0x24, //                   0x100e mov ebx, [esp]
            0xc3, //                               0x1011 ret
            0x5b, //                               0x1012 pop ebx
            0xc3, //                               0x1013 ret
        ];
        let found: Vec<u64> = recover_from_regions(&[(0x1000, code.as_slice())], &[], &X86::BITS32)
            .iter()
            .map(|found| found.address)
            .collect();
        assert_eq!(found, [0x1000]);
    }

    /// A table of A32 labels, each after the jump that ends the case
    /// before, names no function. A table of functions, each after a
    /// return, names each.
    #[rstest::rstest]
    #[case::labels(0xe1a0_f003, &[])] // mov pc, r3
    #[case::functions(0xe12f_ff1e, &[0x0c, 0x14, 0x1c, 0x24])] // bx lr
    fn a_table_of_labels_names_no_function(#[case] end: u32, #[case] named: &[u64]) {
        let code = arm_code(&[
            0xe92d_4010, // 0x00 push {r4, lr}
            0xe792_3103, // 0x04 ldr r3, [r2, r3, lsl 2]
            end,         // 0x08
            0xe280_0001, // 0x0c add r0, r0, 1
            end,         // 0x10
            0xe280_0002, // 0x14 add r0, r0, 2
            end,         // 0x18
            0xe280_0003, // 0x1c add r0, r0, 3
            end,         // 0x20
            0xe280_0004, // 0x24 add r0, r0, 4
            0xe8bd_8010, // 0x28 pop {r4, pc}
        ]);
        let regions = [(0, code.as_slice())];
        let linked = Linked { pointers: vec![vec![0x0c, 0x14, 0x1c, 0x24]], ..Linked::default() };
        let found: Vec<u64> = recover_in_memory(
            &regions,
            &[],
            &linked,
            Regions::CodeOnly,
            &Arm32,
            &Memory::new(&regions),
        )
        .iter()
        .filter(|found| found.source == Source::CallTarget)
        .map(|found| found.address)
        .collect();
        assert_eq!(found, named);
    }

    /// MIPS PIC calls a function of its own through a slot of the global
    /// offset table, and the slot holds its address.
    #[test]
    fn a_function_called_through_a_slot_starts_there() {
        use hereticus_il::arch::mips::Mips32;

        let code: Vec<u8> = [
            0x3c02_0000_u32, // 0x00 lui v0, 0
            0x2442_7ff0,     // 0x04 addiu v0, v0, 0x7ff0: gp is 0x7ff0
            0x0059_8821,     // 0x08 addu s1, v0, t9
            0x8e39_9000,     // 0x0c lw t9, -0x7000(s1): the slot at 0xff0
            0x0320_f809,     // 0x10 jalr t9
            0x0000_0000,     // 0x14 nop
            0x1000_fff9,     // 0x18 b 0x0
            0x0000_0000,     // 0x1c nop
            0x03e0_0008,     // 0x20 jr ra: the callee
            0x0000_0000,     // 0x24 nop
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let slot = 0x20_u32.to_be_bytes();
        let regions = [(0, code.as_slice())];
        let starts = |memory: &[(u64, &[u8])]| -> Vec<u64> {
            let memory = Memory::new(memory);
            recover_in_memory(
                &regions,
                &[],
                &Linked::default(),
                Regions::CodeAndData,
                &Mips32::BIG,
                &memory,
            )
            .iter()
            .map(|found| found.address)
            .collect()
        };
        assert_eq!(starts(&[(0, code.as_slice()), (0xff0, slot.as_slice())]), [0x0, 0x20]);
        assert_eq!(starts(&[(0, code.as_slice())]), [0x0], "the slot is not loaded");
    }

    /// Code after a return that a conditional branch from later in the
    /// function reaches is more of it, as a loop at its end reaches back.
    #[test]
    fn a_branch_back_past_a_return_keeps_the_function_whole() {
        let code = arm_code(&[
            0xe92d_4010, // 0x00 push {r4, lr}
            0xe8bd_8010, // 0x04 pop {r4, pc}
            0xe3a0_0001, // 0x08 mov r0, 1
            0xe251_1001, // 0x0c subs r1, r1, 1
            0x1aff_fffc, // 0x10 bne 0x08
            0xe8bd_8010, // 0x14 pop {r4, pc}
        ]);
        assert!(!starts_after_returns(&Arm32, &code, 0).contains(&0x8));
    }

    /// A call that does not return, as to `exit`, ends its function where a
    /// prologue follows it.
    #[test]
    fn a_prologue_after_a_call_starts_a_function() {
        let code = arm_code(&[
            0xe92d_4010, // 0x00 push {r4, lr}
            0xebff_fffe, // 0x04 bl 0x4: exit, which does not return
            0xe92d_4010, // 0x08 push {r4, lr}
            0xe8bd_8010, // 0x0c pop {r4, pc}
        ]);
        assert!(starts_after_returns(&Arm32, &code, 0).contains(&0x8));
    }

    /// `bx` through a register other than `lr` is a tail call, so a leaf
    /// with no prologue after it starts a function.
    #[test]
    fn an_indirect_tail_call_ends_a_function() {
        let code = arm_code(&[
            0xe1a0_3001, // 0x0 mov r3, r1
            0xe12f_ff13, // 0x4 bx r3
            0xe3a0_0001, // 0x8 mov r0, 1
            0xe12f_ff1e, // 0xc bx lr
        ]);
        assert_eq!(starts_after_returns(&Arm32, &code, 0), vec![0x8]);
    }

    /// A jump to the start of another function is a tail call. A jump into
    /// the middle of one is not, as an exception fixup of the kernel jumps
    /// back into the function it serves.
    #[test]
    fn only_a_jump_to_a_start_is_a_tail_call() {
        let with_jump = |jump: u32| {
            arm_code(&[
                0xe92d_4010, // 0x00 push {r4, lr}
                0xe3a0_0001, // 0x04 mov r0, 1
                0xe8bd_8010, // 0x08 pop {r4, pc}
                0xe3a0_0003, // 0x0c mov r0, 3
                0xe12f_ff1e, // 0x10 bx lr
                0xe92d_4010, // 0x14 push {r4, lr}
                0xe8bd_8010, // 0x18 pop {r4, pc}
                0xe3e0_000d, // 0x1c mvn r0, 13
                jump,        // 0x20 b
                0xe3a0_0002, // 0x24 mov r0, 2
                0xe12f_ff1e, // 0x28 bx lr
            ])
        };
        let to_a_start = starts_after_returns(&Arm32, &with_jump(0xeaff_fff6), 0); // b 0x0
        assert!(to_a_start.contains(&0x24), "{to_a_start:x?}");
        let to_a_middle = starts_after_returns(&Arm32, &with_jump(0xeaff_fff7), 0); // b 0x4
        assert!(!to_a_middle.contains(&0x24), "{to_a_middle:x?}");
    }

    /// Little-endian MIPS code from words.
    fn mips_code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    /// `-Os` can make the frame only on the path that calls. The code
    /// between the jump and that frame is a branch target, so it is not a
    /// pool, and the frame does not start a function.
    #[test]
    fn a_frame_made_late_does_not_split_its_function() {
        use hereticus_il::arch::mips::Mips32;

        let with_first = |first: u32| {
            mips_code(&[
                first,           // 0x00
                0x0000_0000,     // 0x04 nop
                0x2402_0001,     // 0x08 addiu v0, zero, 1
                0x1000_0002,     // 0x0c b 0x18
                0x0000_0000,     // 0x10 nop
                0x2402_0002,     // 0x14 addiu v0, zero, 2
                0x27bd_fff8,     // 0x18 addiu sp, sp, -8
                0x03e0_0008,     // 0x1c jr ra
                0x27bd_0008_u32, // 0x20 addiu sp, sp, 8
            ])
        };

        // beq a0, zero, 0x14: the word after the jump is code.
        let branched = with_first(0x1080_0004);
        assert!(starts_after_returns(&Mips32::LITTLE, &branched, 0).is_empty());

        // addiu v0, zero, 3: nothing shows the word is code of this
        // function, and MIPS keeps no pool, so the function after the jump
        // starts right after its slot, with the word before its frame.
        let not_branched = with_first(0x2402_0003);
        assert_eq!(starts_after_returns(&Mips32::LITTLE, &not_branched, 0), vec![0x14]);
    }

    /// Little-endian ARM code from words.
    fn arm_code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    /// An early `bx lr` before the frame is made, as `gzgetc` in zlib has.
    /// The frame after it is on the path of a conditional branch, so it is
    /// more of the same function.
    #[test]
    fn a_frame_after_an_early_return_does_not_start_a_function() {
        let with_second = |second: u32| {
            arm_code(&[
                0xe350_0000, // 0x00 cmp r0, 0
                second,      // 0x04
                0xe3a0_0001, // 0x08 mov r0, 1
                0xe12f_ff1e, // 0x0c bx lr
                0xe92d_4010, // 0x10 push {r4, lr}
                0xe8bd_8010, // 0x14 pop {r4, pc}
            ])
        };

        // beq 0x10
        assert!(starts_after_returns(&Arm32, &with_second(0x0a00_0001), 0).is_empty());
        // mov r1, r1: nothing of this function reaches the frame.
        assert_eq!(starts_after_returns(&Arm32, &with_second(0xe1a0_1001), 0), vec![0x10]);
    }

    /// Text decodes as a conditional call often enough to split functions.
    /// "ON\0k", from `_VERSION` in Lua, reads as `blvs` to 0x13948.
    #[test]
    fn a_call_that_is_text_names_no_function() {
        const MOV_R0_R0: u32 = 0xe1a0_0000;
        let with_word_at_4 = |word: u32| {
            let mut words = vec![MOV_R0_R0; 0x13950 / 4];
            words[1] = word;
            arm_code(&words)
        };

        let text = with_word_at_4(u32::from_le_bytes(*b"ON\0k"));
        assert_eq!(
            Arm32.decode(&text, 4, 0).map(|insn| insn.kind),
            Ok(InsnKind::Call { target: Some(0x13948) })
        );
        assert!(call_targets(&Arm32, &Region::decode(&Arm32, 0, &text)).is_empty());

        // bl 0x13948: the same target, from a word that is not text.
        let call = with_word_at_4(0xeb00_4e4f);
        assert_eq!(call_targets(&Arm32, &Region::decode(&Arm32, 0, &call)), vec![0x13948]);
    }

    /// A branch crosses a return inside its own function only. One from
    /// before a prologue is of another function, or is data, and it must
    /// not hide the leaf function after the return.
    #[test]
    fn a_branch_from_before_a_prologue_does_not_cross_a_return() {
        use hereticus_il::arch::mips::Mips32;

        // The branch is in the function before, which returns at 0x08.
        let with_frame = |frame: u32| {
            mips_code(&[
                0x1080_000a,     // 0x00 beq a0, zero, 0x2c
                0x0000_0000,     // 0x04 nop
                0x03e0_0008,     // 0x08 jr ra
                0x0000_0000,     // 0x0c nop
                frame,           // 0x10
                0x27bd_0008,     // 0x14 addiu sp, sp, 8
                0x03e0_0008,     // 0x18 jr ra
                0x0000_0000,     // 0x1c nop
                0x2402_0001,     // 0x20 addiu v0, zero, 1
                0x03e0_0008,     // 0x24 jr ra
                0x0000_0000,     // 0x28 nop
                0x0000_0000_u32, // 0x2c nop
            ])
        };

        // addiu sp, sp, -8: a function starts between the branch and the
        // return, so the branch does not cross it.
        assert_eq!(
            starts_after_returns(&Mips32::LITTLE, &with_frame(0x27bd_fff8), 0),
            vec![0x10, 0x20]
        );
        // addiu v0, zero, 2: the branch can be of this function.
        assert!(starts_after_returns(&Mips32::LITTLE, &with_frame(0x2402_0002), 0).is_empty());
    }

    /// The cases of a `switch` table each end with a return, and only the
    /// table reaches them. They are more of the function with the table.
    #[test]
    fn the_cases_of_a_jump_table_do_not_start_functions() {
        let code = arm_code(&[
            0xe92d_4010, // 0x00 push {r4, lr}
            0xe28f_1004, // 0x04 adr r1, pc, 0x4: the table is at 0x10
            0xe791_0100, // 0x08 ldr r0, [r1, r0, lsl 2]
            0xe081_f000, // 0x0c add pc, r1, r0
            0x0000_0008, // 0x10 case 0 at 0x18
            0x0000_0010, // 0x14 case 1 at 0x20
            0xe3a0_0001, // 0x18 mov r0, 1
            0xe8bd_8010, // 0x1c pop {r4, pc}
            0xe3a0_0002, // 0x20 mov r0, 2
            0xe8bd_8010, // 0x24 pop {r4, pc}
        ]);
        assert!(starts_after_returns(&Arm32, &code, 0).is_empty());
    }

    /// A frame made after a branch skips it is inside the function, as in
    /// `luaC_linkupval`, so the branch still crosses the return after it.
    #[test]
    fn a_frame_made_on_one_path_is_no_sure_start() {
        use hereticus_il::arch::mips::Mips32;

        let code = mips_code(&[
            0x1080_0006,     // 0x00 beq a0, zero, 0x1c
            0x0000_0000,     // 0x04 nop
            0x27bd_fff8,     // 0x08 addiu sp, sp, -8: runs on from the slot
            0x27bd_0008,     // 0x0c addiu sp, sp, 8
            0x03e0_0008,     // 0x10 jr ra
            0x0000_0000,     // 0x14 nop
            0x2402_0001,     // 0x18 addiu v0, zero, 1
            0x03e0_0008,     // 0x1c jr ra
            0x0000_0000_u32, // 0x20 nop
        ]);
        assert!(starts_after_returns(&Mips32::LITTLE, &code, 0).is_empty());
    }

    /// A called word is a function start, so the search for a prologue past
    /// a pool stops there rather than cutting that function short.
    #[test]
    fn the_search_for_a_prologue_stops_at_a_called_word() {
        let with_call = |call: u32| {
            arm_code(&[
                call,        // 0x00
                0xe12f_ff1e, // 0x04 bx lr
                0x0000_0010, // 0x08 a pool word
                0x11a0_1000, // 0x0c movne r1, r0
                0xe92d_4010, // 0x10 push {r4, lr}
                0xe8bd_8010, // 0x14 pop {r4, pc}
            ])
        };

        // bl 0x0c
        assert_eq!(starts_after_returns(&Arm32, &with_call(0xeb00_0001), 0), vec![0x0c]);
        // mov r0, r0: nothing calls 0x0c, and a conditional word cannot open
        // a function, so the prologue starts it.
        assert_eq!(starts_after_returns(&Arm32, &with_call(0xe1a0_0000), 0), vec![0x10]);
    }

    /// The `_gp_disp` preamble opens a function even after a call that does
    /// not return, and even with no frame.
    #[test]
    fn a_mips_entry_sequence_starts_a_function() {
        use hereticus_il::arch::mips::Mips32;

        let code = mips_code(&[
            0x0320_f809,     // 0x00 jalr t9, as to _Unwind_Resume
            0x0000_0000,     // 0x04 nop
            0x3c1c_0002,     // 0x08 lui gp, 0x2
            0x279c_8000,     // 0x0c addiu gp, gp, -0x8000
            0x0399_e021,     // 0x10 addu gp, gp, t9
            0x03e0_0008,     // 0x14 jr ra
            0x0000_0000_u32, // 0x18 nop
        ]);
        let region = Region::decode(&Mips32::LITTLE, 0, &code);
        assert_eq!(function_entries(&Mips32::LITTLE, &region), vec![0x08]);
        let starts: Vec<u64> = recover_from_regions(&[(0, &code)], &[], &Mips32::LITTLE)
            .iter()
            .map(|found| found.address)
            .collect();
        assert_eq!(starts, [0x00, 0x08]);
    }

    /// GCC schedules work before the frame. The unconditional word before
    /// the `push` opens the function; the pool word before it does not.
    #[test]
    fn an_unconditional_word_before_a_frame_opens_the_function() {
        let code = arm_code(&[
            0xe12f_ff1e, // 0x00 bx lr
            0x0000_0010, // 0x04 a pool word
            0xe28d_c601, // 0x08 add ip, sp, 0x100000
            0xe92d_4010, // 0x0c push {r4, lr}
            0xe8bd_8010, // 0x10 pop {r4, pc}
        ]);
        assert_eq!(starts_after_returns(&Arm32, &code, 0), vec![0x08]);
    }

    /// A branch from before the last return is not of this function. In a
    /// raw image such a "branch" is often data, and it must not hide a
    /// function start.
    #[test]
    fn a_branch_from_an_earlier_function_does_not_block_a_start() {
        use hereticus_il::arch::mips::Mips32;

        let code = mips_code(&[
            0x1080_0006,     // 0x00 beq a0, zero, 0x1c
            0x0000_0000,     // 0x04 nop
            0x03e0_0008,     // 0x08 jr ra
            0x0000_0000,     // 0x0c nop
            0x2402_0001,     // 0x10 addiu v0, zero, 1
            0x03e0_0008,     // 0x14 jr ra
            0x0000_0000,     // 0x18 nop
            0x2402_0002,     // 0x1c addiu v0, zero, 2
            0x27bd_fff8_u32, // 0x20 addiu sp, sp, -8
        ]);
        assert_eq!(starts_after_returns(&Mips32::LITTLE, &code, 0), vec![0x1c]);
    }

    /// A delay slot belongs to the instruction before it, not to the function
    /// after it.
    ///
    /// MIPS unwinds the frame in the slot after `jr ra`, so reading that
    /// unwind as a function start invents a one-instruction function at the
    /// end of every real one. Measured on a stripped MIPS kernel, this cut
    /// nineteen recovered functions out of twenty-six, and the seven it
    /// removed were all the same stray `addiu sp, sp, N`.
    #[test]
    fn a_delay_slot_does_not_start_a_function() {
        use hereticus_il::arch::mips::Mips32;

        // jr ra, then the frame unwind in its delay slot, then a real
        // function that opens by saving the return address.
        let mut code = Vec::new();
        for word in [
            0x03e0_0008u32, // jr ra
            0x27bd_0028,    // addiu sp, sp, 0x28, in the delay slot
            0x27bd_ffd0,    // addiu sp, sp, -0x30, the next function's prologue
            0xafbf_002c,    // sw ra, 0x2c(sp)
        ] {
            code.extend_from_slice(&word.to_le_bytes());
        }

        // The delay slot holds `addiu sp, sp, 0x28`, which releases the frame
        // rather than making one, so it is not a prologue either. What matters
        // is that 0x4 is not offered at all.
        let starts = starts_after_returns(&Mips32::LITTLE, &code, 0);
        assert!(!starts.contains(&0x4), "the delay slot is part of the return, got {starts:?}");
        assert_eq!(starts, vec![0x8], "the function past the slot is the start");
    }

    /// A PIC function starts at its `_gp_disp` pair, not at its frame
    /// allocation.
    ///
    /// Measured on a stripped PIC object of eight functions, without this five
    /// starts landed 8 bytes late, because the two preamble words open the
    /// function and the prologue follows them.
    #[test]
    fn a_pic_function_starts_at_its_global_pointer_setup() {
        use hereticus_il::arch::mips::Mips32;

        let mut code = Vec::new();
        for word in [
            0x03e0_0008u32, // jr ra
            0x27bd_0028,    // addiu sp, sp, 0x28, in the delay slot
            0x3c02_0000,    // lui v0, 0x0, where the next function opens
            0x2442_0000,    // addiu v0, v0, 0x0
            0x27bd_ffd8,    // addiu sp, sp, -0x28, the prologue
            0xafbf_0024,    // sw ra, 0x24(sp)
        ] {
            code.extend_from_slice(&word.to_le_bytes());
        }

        assert_eq!(
            starts_after_returns(&Mips32::LITTLE, &code, 0),
            vec![0x8],
            "the function opens at the lui, two words before its prologue"
        );
    }

    /// The preamble rule must not reach back over words that are not one.
    ///
    /// Two ordinary instructions before a prologue belong to the function
    /// before it, so the start stays at the prologue itself.
    #[test]
    fn a_prologue_without_a_preamble_starts_where_it_sits() {
        use hereticus_il::arch::mips::Mips32;

        let mut code = Vec::new();
        for word in [
            0x03e0_0008u32, // jr ra
            0x27bd_0028,    // addiu sp, sp, 0x28, in the delay slot
            0x0085_1021,    // addu v0, a0, a1, not a preamble
            0x0085_1021,    // addu v0, a0, a1, nor this
            0x27bd_ffd8,    // addiu sp, sp, -0x28, the prologue
        ] {
            code.extend_from_slice(&word.to_le_bytes());
        }

        // The two `addu` words are a function of their own, found at 0x8 by the
        // return before them. What matters is that the prologue at 0x10 does
        // not drag the start back over them.
        let starts = starts_after_returns(&Mips32::LITTLE, &code, 0);
        assert!(!starts.contains(&0xc), "a plain instruction is not a preamble, got {starts:?}");
    }

    /// Without a prologue to point at, the start is the instruction after the
    /// delay slot rather than the slot itself.
    #[test]
    fn a_start_after_a_delay_slot_skips_the_slot() {
        use hereticus_il::arch::mips::Mips32;

        let mut code = Vec::new();
        for word in [
            0x03e0_0008u32, // jr ra
            0x27bd_0028,    // addiu sp, sp, 0x28, in the delay slot
            0x0085_1021,    // addu v0, a0, a1, the next function
        ] {
            code.extend_from_slice(&word.to_le_bytes());
        }

        assert_eq!(
            starts_after_returns(&Mips32::LITTLE, &code, 0),
            vec![0x8],
            "the start is past the slot, not at it"
        );
    }

    fn entries(addresses: &[u64]) -> Vec<IndexEntry> {
        addresses
            .iter()
            .map(|&address| IndexEntry { address, unwinding: Unwinding::Described })
            .collect()
    }

    /// The starts in the raw A32 image `words` at 0x1000 that has `index`.
    fn starts_in_image(words: &[u32], index: &[IndexEntry]) -> Vec<u64> {
        let code = arm_code(words);
        recover_from_regions(&[(0x1000, &code)], index, &Arm32)
            .iter()
            .map(|function| function.address)
            .collect()
    }

    /// One entry of the index for the whole image, as a linker leaves where
    /// each function has the same description.
    fn merged_entry(words: &[u32]) -> [IndexEntry; 2] {
        let end = 0x1000 + 4 * words.len() as u64;
        [
            IndexEntry { address: 0x1000, unwinding: Unwinding::Described },
            IndexEntry { address: end, unwinding: Unwinding::CannotUnwind },
        ]
    }

    #[test]
    fn a_merged_entry_holds_each_function_after_a_return() {
        let words = [
            0xe92d_4010, // 0x1000 push {r4, lr}
            0xe8bd_8010, // 0x1004 pop {r4, pc}
            0xe92d_4010, // 0x1008 push {r4, lr}
            0xe8bd_8010, // 0x100c pop {r4, pc}
        ];
        assert_eq!(starts_in_image(&words, &merged_entry(&words)), [0x1000, 0x1008]);
    }

    /// A path that nothing seems to reach pops the frame of the function.
    #[test]
    fn code_that_pops_a_frame_it_did_not_make_starts_no_function() {
        let words = [
            0xe92d_4010, // 0x1000 push {r4, lr}
            0xe8bd_8010, // 0x1004 pop {r4, pc}
            0xe3a0_0001, // 0x1008 mov r0, 1
            0xe8bd_4010, // 0x100c pop {r4, lr}
            0xe12f_ff13, // 0x1010 bx r3
        ];
        assert_eq!(starts_in_image(&words, &merged_entry(&words)), [0x1000]);
    }

    /// Only a word of the data, at 0x1018, names the leaf at 0x1010, which
    /// follows a jump back. A pointer to `udf` or beside one to the middle
    /// of the same function names a label.
    #[rstest::rstest]
    #[case::a_handler(0xe590_0004, 0, &[0x1000, 0x1010])]
    #[case::a_trap(0xe7f0_01f2, 0, &[0x1000])]
    #[case::a_jump_label(0xe590_0004, 0x1008, &[0x1000])]
    fn a_pointer_in_the_data_names_a_function(
        #[case] opens: u32,
        #[case] beside: u32,
        #[case] expected: &[u64],
    ) {
        let words = [
            0xe92d_4010, // 0x1000 push {r4, lr}
            0xe3a0_0000, // 0x1004 mov r0, 0
            0xe280_0001, // 0x1008 add r0, r0, 1
            0xeaff_fffc, // 0x100c b 0x1004
            opens,       // 0x1010
            0xe12f_ff1e, // 0x1014 bx lr
            0x0000_1010, // 0x1018
            beside,      // 0x101c
        ];
        let mut index = merged_entry(&words);
        index[1].address = 0x1018;
        let starts: Vec<u64> =
            starts_in_image(&words, &index).into_iter().filter(|&start| start < 0x1018).collect();
        assert_eq!(starts, expected);
    }

    /// Data decodes as `blne` into the middle of a function. One to code
    /// after a return still counts.
    #[rstest::rstest]
    #[case::into_a_body(0x1b00_0000, &[])]
    #[case::past_a_return(0x1b00_0002, &[0x1014])]
    #[case::always(0xeb00_0000, &[0x100c])]
    fn a_conditional_call_needs_an_end_before_its_target(
        #[case] call: u32,
        #[case] expected: &[u64],
    ) {
        let code = arm_code(&[
            0xe3a0_0000, // 0x1000 mov r0, 0
            call,        // 0x1004
            0xe3a0_0001, // 0x1008 mov r0, 1
            0xe3a0_0002, // 0x100c mov r0, 2
            0xe12f_ff1e, // 0x1010 bx lr
            0xe3a0_0003, // 0x1014 mov r0, 3
        ]);
        assert_eq!(call_targets(&Arm32, &Region::decode(&Arm32, 0x1000, &code)), expected);
    }

    /// `callers` functions that each end with a call to 0x1004, where a
    /// `bl` names all but the last. The last code is a leaf.
    fn functions_that_end_with_a_call(callers: usize) -> Vec<u32> {
        let mut words = vec![0xe12f_ff1e, 0xeaff_fffe]; // bx lr; b .
        let calls_start = words.len() + 2 * callers + 2;
        for caller in 0..callers {
            words.push(0xe3a0_0000); // mov r0, 0
            words.push(0xeb00_0000 | ((-(2 * caller as i32 + 2) - 2) as u32 & 0x00ff_ffff));
        }
        words.extend([0xe280_0001, 0xe12f_ff1e]); // add r0, r0, 1; bx lr
        for caller in 0..callers {
            let distance = (2 + 2 * caller) as i32 - (calls_start + caller) as i32 - 2;
            words.push(0xeb00_0000 | (distance as u32 & 0x00ff_ffff));
        }
        words
    }

    #[rstest::rstest]
    #[case::enough_calls(6, true)]
    #[case::too_few_calls(2, false)]
    fn a_callee_that_ends_many_functions_never_returns(
        #[case] callers: usize,
        #[case] expected: bool,
    ) {
        let code = arm_code(&functions_that_end_with_a_call(callers));
        let leaf = 0x1000 + 4 * (2 + 2 * callers as u64);
        assert_eq!(starts_after_returns(&Arm32, &code, 0x1000).contains(&leaf), expected);
    }

    /// GCC for Cortex-A15 saves `lr` apart from the instruction that makes the
    /// frame, and after other work.
    #[test]
    fn a_function_that_saves_lr_late_starts_after_a_return() {
        let code = arm_code(&[
            0xe3a0_0000, // 0x1000 mov r0, 0
            0xe12f_ff1e, // 0x1004 bx lr
            0xe3a0_1044, // 0x1008 mov r1, 0x44
            0xe52d_4008, // 0x100c str r4, [sp, -8]!
            0xe58d_e004, // 0x1010 str lr, [sp, 4]
            0xebff_fff9, // 0x1014 bl 0x1000
            0xe59d_4000, // 0x1018 ldr r4, [sp]
            0xe28d_d004, // 0x101c add sp, sp, 4
            0xe49d_f004, // 0x1020 pop {pc}
        ]);
        assert_eq!(starts_after_returns(&Arm32, &code, 0x1000), [0x1008]);
    }

    /// The function around the last call branches past it, so the leaf is
    /// another path of that function.
    #[test]
    fn a_branch_past_such_a_call_keeps_the_function_whole() {
        let callers = 6;
        let mut words = functions_that_end_with_a_call(callers);
        words[2 * callers] = 0x1a00_0002; // bne, past the call to the `bx lr`
        let leaf = 0x1000 + 4 * (2 + 2 * callers as u64);
        let starts = starts_after_returns(&Arm32, &arm_code(&words), 0x1000);
        assert!(!starts.contains(&leaf), "{starts:x?}");
    }

    /// Code after a return that goes back into the middle of a function is a
    /// slow path of it. A jump to the start of one is a tail call.
    #[rstest::rstest]
    #[case::to_the_middle(0xeaff_fffb, false)]
    #[case::to_the_start(0xeaff_fffa, true)]
    fn a_block_that_goes_back_into_a_body_starts_no_function(
        #[case] back: u32,
        #[case] expected: bool,
    ) {
        let code = arm_code(&[
            0xe92d_4010, // 0x1000 push {r4, lr}
            0xe3a0_0000, // 0x1004 mov r0, 0
            0xe8bd_8010, // 0x1008 pop {r4, pc}
            0xe3a0_0001, // 0x100c mov r0, 1
            back,        // 0x1010
        ]);
        let starts = starts_after_returns(&Arm32, &code, 0x1000);
        assert_eq!(starts.contains(&0x100c), expected, "{starts:x?}");
    }

    /// Code of another instruction set decodes as branches to anywhere, and
    /// as words of no instruction before them.
    #[test]
    fn a_branch_past_a_word_that_does_not_decode_proves_nothing() {
        let code = |word: u32| {
            arm_code(&[
                0xe92d_4010, // 0x1000 push {r4, lr}
                0xe3a0_0000, // 0x1004 mov r0, 0
                0xe8bd_8010, // 0x1008 pop {r4, pc}
                0xe92d_4010, // 0x100c push {r4, lr}
                0xe8bd_8010, // 0x1010 pop {r4, pc}
                word,        // 0x1014
                0xeaff_fff9, // 0x1018 b 0x1004
            ])
        };
        let starts_with =
            |word: u32| starts_after_returns(&Arm32, &code(word), 0x1000).contains(&0x1014);
        assert!(starts_with(0xe600_0010), "no instruction");
        assert!(!starts_with(0xe3a0_0001), "mov r0, 1");
    }

    /// `functions` functions for AArch64 from 0 on that open with two `nop`s,
    /// then a call to each.
    fn traced_functions(functions: usize) -> Vec<u8> {
        const FUNCTION: [u32; 4] = [0xd503_201f, 0xd503_201f, 0x5280_0000, 0xd65f_03c0];
        let bodies = FUNCTION.repeat(functions);
        let calls = (0..functions).map(|function| {
            let distance = 4 * function as i32 - (bodies.len() + function) as i32;
            0x9400_0000 | (distance as u32 & 0x03ff_ffff)
        });
        bodies.iter().copied().chain(calls).flat_map(u32::to_le_bytes).collect()
    }

    /// The compiler of a kernel can leave two `nop`s in each function for
    /// tracing. A guess that steps over them moves back to the first.
    #[rstest::rstest]
    #[case::a_habit(32, 0x10)]
    #[case::too_few_to_tell(31, 0x18)]
    fn a_guess_moves_back_to_the_nops_for_tracing(#[case] functions: usize, #[case] expected: u64) {
        let code = traced_functions(functions);
        let regions = [Region::decode(&Aarch64, 0, &code)];
        let starts = BTreeSet::from([(0x18, Source::AfterReturn), (0x28, Source::Symbol)]);
        assert_eq!(
            at_patch_sites(starts, &Aarch64, &regions).into_iter().collect::<Vec<_>>(),
            [(expected, Source::AfterReturn), (0x28, Source::Symbol)]
        );
    }

    /// In an image that loads below its own length, an offset can read as an
    /// address, so its words name no function.
    #[rstest::rstest]
    #[case::high(0x1000, &[0x1008])]
    #[case::low(0x10, &[])]
    fn a_word_names_a_function_where_no_offset_reads_as_one(
        #[case] base: u32,
        #[case] expected: &[u64],
    ) {
        let code = arm_code(&[
            0xe92d_4010, // push {r4, lr}
            0xe8bd_8010, // pop {r4, pc}
            0xe3a0_0000, // mov r0, 0
            0xe12f_ff1e, // bx lr
            base + 8,
        ]);
        let region = Region::decode(&Arm32, u64::from(base), &code);
        assert_eq!(pointers_in_data(&Arm32, &region, &BTreeSet::new()), expected);
    }

    /// The end of a range of the unwind index is padding, and a `nop` that a
    /// call names is the start of a function.
    #[rstest::rstest]
    #[case::called(Source::CallTarget, false)]
    #[case::end_of_a_range(Source::ExceptionIndex, true)]
    fn only_a_name_makes_padding_a_part_of_the_function(
        #[case] source: Source,
        #[case] expected: bool,
    ) {
        let code = arm_code(&[0xe320_f000, 0xe3a0_0000, 0xe12f_ff1e]); // nop; mov; bx lr
        let starts = BTreeSet::from([(0x1000, source), (0x1004, Source::AfterReturn)]);
        let found = build_functions(&starts, &[(0x1000, &code)], &Arm32);
        assert_eq!(found.iter().any(|function| function.address == 0x1004), expected);
    }

    /// A kernel puts a `nop` that it can turn into a jump first in a
    /// function. A call names the function, so it starts there.
    #[test]
    fn a_called_function_can_open_with_a_nop() {
        let words = [
            0xeb00_0000, // 0x1000 bl 0x1008
            0xe12f_ff1e, // 0x1004 bx lr
            0xe320_f000, // 0x1008 nop
            0xe3a0_0000, // 0x100c mov r0, 0
            0xe12f_ff1e, // 0x1010 bx lr
        ];
        assert_eq!(starts_in_image(&words, &[]), [0x1000, 0x1008]);
    }

    #[test]
    fn only_a_symbol_starts_a_function_inside_a_replacement() {
        let starts = BTreeSet::from([
            (0x10, Source::AfterReturn),
            (0x14, Source::ExceptionIndex),
            (0x14, Source::Symbol),
            (0x20, Source::AfterReturn),
            (0x3c, Source::AfterReturn),
        ]);
        let kept = outside_replacements(starts, &[0x10..0x20, 0x30..0x40]);
        assert_eq!(
            kept.into_iter().collect::<Vec<_>>(),
            [(0x14, Source::Symbol), (0x20, Source::AfterReturn)]
        );
    }

    /// A short run whose targets fall between those of the index is a
    /// table that reads as one; a run of its own range is another index.
    #[test]
    fn a_run_inside_the_range_of_an_index_is_dropped() {
        let index = entries(&[0x100, 0x140, 0x180, 0x1c0]);
        let between = entries(&[0x122, 0x162]);
        let elsewhere = entries(&[0x400, 0x440]);
        let found = keep_whole_indexes(vec![between, index.clone(), elsewhere.clone()]);
        let expected: Vec<IndexEntry> = index.into_iter().chain(elsewhere).collect();
        assert_eq!(found, expected);
        // An entry the index names too is no conflict.
        let repeated = entries(&[0x140, 0x180]);
        assert_eq!(keep_whole_indexes(vec![entries(&[0x100, 0x140, 0x180]), repeated]).len(), 5);
    }

    /// The search by the furthest end agrees with a look at every range,
    /// where ranges overlap, touch and hold nothing.
    #[test]
    fn a_start_inside_any_export_is_dropped() {
        bolero::check!().with_type::<(Vec<(u8, u8)>, Vec<u8>)>().for_each(|(ranges, starts)| {
            let exported: Vec<core::ops::Range<u64>> = ranges
                .iter()
                .map(|&(start, size)| u64::from(start)..u64::from(start) + u64::from(size))
                .collect();
            let starts: BTreeSet<(u64, Source)> =
                starts.iter().map(|&start| (u64::from(start), Source::CallTarget)).collect();
            let expected: BTreeSet<(u64, Source)> = starts
                .iter()
                .copied()
                .filter(|&(address, _)| {
                    !exported.iter().any(|range| range.start < address && address < range.end)
                })
                .collect();
            assert_eq!(within_exports(starts, &exported), expected);
        });
    }
}
