//! Read one image of a dyld shared cache, as macOS and iOS keep most of
//! their libraries.
//!
//! The builder of a cache joins about two thousand libraries into one
//! address space, and changes each of them:
//!
//! * A call to another image goes to the callee, to a stub whose slot the
//!   builder bound, or to a jump that it added where the callee is far.
//! * Each pointer is a link of a chain: see the `mapping` module.
//! * The texts of the selectors of Objective-C are in one image for all, and
//!   code that loaded one from a slot forms its address.
//! * The names of the local symbols are in a table of the whole cache.
//!
//! So an image on its own names little of what it calls. [`SharedCache`]
//! follows each reference out of an image and gives it the name of what it
//! reaches, which stays the same in a cache with another layout.
//!
//! A cache is one file or more. [`SharedCache::companions`] gives the names
//! of the others from the main file, and [`SharedCache::parse`] reads them all.

mod follow;
mod mapping;
#[cfg(test)]
mod sample;
mod symbols;
#[cfg(test)]
mod tests;

use core::ops::Range;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use hereticus_arch::Arch;
use hereticus_memory::{AddressSpace, Function};
use hereticus_recovery::arch::{CallTarget, Memory, decode_all};
use object::read::macho::{DyldCache, DyldCacheImage, MachHeader as _, Segment as _};
use object::{Endianness, Object, ObjectSection, SectionFlags, SectionKind, macho};
use rayon::prelude::*;

use crate::links::CachedLinks;
use crate::macho::{MachO, add_name, data_in_code, function_starts, functions_of, indirect_names};
use crate::obj::exported_functions;
use crate::{Binary, Isa, Links, ObjError};
use follow::{Code, CodeAndPointers, Destination, follow};
use mapping::Mapping;
use symbols::{LocalSymbols, Names, kept_symbols};

const LITTLE: Endianness = Endianness::Little;

/// How the file of the local symbols is named after the main file.
const SYMBOLS_FILE: &str = ".symbols";

/// The segment that holds the symbols. The images of a cache share one.
const LINKEDIT: &[u8] = b"__LINKEDIT";

/// Why a cache, or an image in it, could not be read.
#[derive(Debug)]
pub enum CacheError {
    /// The files are not a cache this crate can read.
    Parse(object::Error),
    /// A file of the cache is cut off, or its header is wrong.
    BadFile(&'static str),
    /// No image has this name.
    NoImage(String),
    /// More than one image ends in this name; the paths of them all.
    ManyImages(String, Vec<String>),
    /// The image is there, but not one this crate can read.
    Image(ObjError),
}

impl core::fmt::Display for CacheError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Parse(error) => write!(f, "cannot parse the dyld shared cache: {error}"),
            Self::BadFile(what) => write!(f, "cannot parse the dyld shared cache: {what}"),
            Self::NoImage(name) => write!(f, "the cache holds no image `{name}`"),
            Self::ManyImages(name, paths) => {
                write!(f, "`{name}` names {} images: {}", paths.len(), paths.join(", "))
            }
            Self::Image(error) => write!(f, "cannot read the image: {error}"),
        }
    }
}

impl core::error::Error for CacheError {}

impl From<object::Error> for CacheError {
    fn from(error: object::Error) -> Self {
        Self::Parse(error)
    }
}

/// A library in a cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CachedImage<'data> {
    /// Where the library was on the disk, as `/usr/lib/libobjc.A.dylib`.
    pub path: &'data str,
    /// The address of its Mach-O header.
    pub address: u64,
}

/// A dyld shared cache, read from the bytes of its files.
pub struct SharedCache<'data> {
    cache: DyldCache<'data, Endianness>,
    /// In order of their addresses.
    mappings: Vec<Mapping<'data>>,
    images: Vec<CachedImage<'data>>,
    locals: LocalSymbols<'data>,
    /// The first address, from which the table of the local symbols counts.
    base: u64,
    /// Which image each segment belongs to, by its index, in order of the
    /// addresses.
    owners: Vec<(Range<u64>, usize)>,
    /// The names of each image, read where something first needs them.
    names: Vec<OnceLock<Names>>,
    /// All the addresses of the cache.
    space: AddressSpace,
}

impl<'data> SharedCache<'data> {
    /// Whether `file` is the main file of a cache, by its first bytes.
    pub fn is_cache(file: &[u8]) -> bool {
        file.starts_with(b"dyld_v")
    }

    /// The ends of the names of the other files of a cache, as `.1` or
    /// `.symbols`, from its main file. Each comes after the whole name of
    /// the main file.
    pub fn companions(main: &[u8]) -> Result<Vec<String>, CacheError> {
        Ok(DyldCache::<Endianness>::subcache_suffixes(main)?)
    }

    /// Whether a cache reads without the companion `suffix`: only the names
    /// of the local symbols are lost without theirs.
    pub fn is_optional(suffix: &str) -> bool {
        suffix == SYMBOLS_FILE
    }

    /// Bytes that stand for the `.symbols` file of the cache of `main` where
    /// it is missing: a file with no symbols.
    pub fn no_symbols(main: &[u8]) -> Result<Vec<u8>, CacheError> {
        const UUID: usize = core::mem::offset_of!(macho::DyldCacheHeader<Endianness>, uuid);
        let header = macho::DyldCacheHeader::<Endianness>::parse(main)?;
        let mut file = vec![0; size_of::<macho::DyldCacheHeader<Endianness>>()];
        file[..header.magic.len()].copy_from_slice(&header.magic);
        file[UUID..UUID + header.symbol_file_uuid.len()].copy_from_slice(&header.symbol_file_uuid);
        Ok(file)
    }

    /// Read a cache from its main file and its `companions`, in the order
    /// that [`Self::companions`] gives.
    pub fn parse(main: &'data [u8], companions: &[&'data [u8]]) -> Result<Self, CacheError> {
        let cache = DyldCache::<Endianness>::parse(main, companions)?;
        if !cache.is_little_endian() {
            return Err(CacheError::BadFile("it is big endian"));
        }
        let mut mappings = Vec::new();
        for file in core::iter::once(&main).chain(companions) {
            mappings.extend(Mapping::all_of(file)?);
        }
        mappings.sort_unstable_by_key(|mapping| mapping.address);
        let base = Mapping::all_of(main)?
            .iter()
            .map(|mapping| mapping.address)
            .min()
            .ok_or(CacheError::BadFile("it maps nothing"))?;
        let end = mappings.iter().map(|mapping| mapping.range().end).max().unwrap_or(base);

        let with_symbols = companions.last().copied().unwrap_or(main);
        let locals = match LocalSymbols::of(with_symbols, main)? {
            none if none.is_empty() => LocalSymbols::of(main, main)?,
            found => found,
        };
        let images: Vec<CachedImage<'data>> = cache
            .images()
            .filter_map(|image| {
                Some(CachedImage {
                    path: image.path().ok()?,
                    address: image.info().address.get(LITTLE),
                })
            })
            .collect();
        let mut owners: Vec<(Range<u64>, usize)> = cache
            .images()
            .enumerate()
            .flat_map(|(index, image)| {
                segments_of(&image).into_iter().map(move |segment| (segment, index))
            })
            .collect();
        owners.sort_unstable_by_key(|(range, index)| (range.start, *index));
        let names = cache.images().map(|_| OnceLock::new()).collect();
        let space = AddressSpace::from_ranges(core::iter::once(base..end));
        Ok(Self { cache, mappings, images, locals, base, owners, names, space })
    }

    /// The images of the cache, in its order.
    pub fn images(&self) -> &[CachedImage<'data>] {
        &self.images
    }

    /// Read the image `name`, as [`Binary::parse`] reads a file: its path, or
    /// the last part of it, as `libobjc.A.dylib` or `ImageIO`.
    pub fn image(&self, name: &str) -> Result<Binary, CacheError> {
        let is_whole = |path: &str| path == name;
        let is_last = |path: &str| path.rsplit('/').next() == Some(name);
        let paths = || self.images.iter().map(|image| image.path);
        let path = match paths().find(|path| is_whole(path)) {
            Some(path) => path,
            None => {
                let found: BTreeSet<&str> = paths().filter(|path| is_last(path)).collect();
                match (found.len(), found.first().copied()) {
                    (1, Some(path)) => path,
                    (0, _) | (_, None) => return Err(CacheError::NoImage(name.to_string())),
                    _ => {
                        let paths = found.into_iter().map(str::to_string).collect();
                        return Err(CacheError::ManyImages(name.to_string(), paths));
                    }
                }
            }
        };
        let image = self
            .cache
            .images()
            .find(|image| image.path().is_ok_and(is_whole_path(path)))
            .ok_or_else(|| CacheError::NoImage(name.to_string()))?;
        self.read(&image).map_err(CacheError::Image)
    }

    /// Read `image` and what the rest of the cache says of it.
    fn read(&self, image: &DyldCacheImage<'data, '_, Endianness>) -> Result<Binary, ObjError> {
        let object = image.parse_object()?;
        let isa = Isa::of_file(&object)
            .ok_or_else(|| ObjError::UnsupportedArch(object.architecture()))?;
        let object::File::MachO64(file) = &object else {
            return Err(ObjError::UnsupportedArch(object.architecture()));
        };
        let code = match isa {
            Isa::Aarch64 => Code::Aarch64,
            Isa::X86_64 => Code::X86_64,
            Isa::Arm32
            | Isa::Thumb2
            | Isa::Arm32Be8
            | Isa::Thumb2Be8
            | Isa::Arm32Be32
            | Isa::Thumb2Be32
            | Isa::Mips32
            | Isa::Mips32Be
            | Isa::Mips16
            | Isa::Mips16Be
            | Isa::X86
            | Isa::PowerPc
            | Isa::PowerPcLe
            | Isa::PowerPc64
            | Isa::PowerPc64Le
            | Isa::RiscV32
            | Isa::RiscV64
            | Isa::Mips64
            | Isa::Mips64Be
            | Isa::MipsN32
            | Isa::MipsN32Be => return Err(ObjError::UnsupportedArch(object.architecture())),
        };
        let header = image.info().address.get(LITTLE);
        let linkedit = self.linkedit_of(file);

        let mut code_sections = Vec::new();
        let mut stub_sections = Vec::new();
        for section in file.sections().filter(|section| section.kind() == SectionKind::Text) {
            let Some(bytes) = self.bytes_in(section.address(), section.size()) else { continue };
            if is_stub_section(&section) {
                stub_sections.push(section.address()..section.address() + bytes.len() as u64);
            } else {
                code_sections.push((section.address(), bytes));
            }
        }
        let mut names = BTreeMap::new();
        let in_code = |address: u64| {
            code_sections.iter().any(|&(start, bytes)| {
                address.checked_sub(start).is_some_and(|offset| offset < bytes.len() as u64)
            })
        };
        let locals = self.locals.of_image(header.wrapping_sub(self.base));
        for (address, name) in kept_symbols(file).chain(locals) {
            if in_code(address) {
                add_name(&mut names, address, name);
            }
        }
        let starts = function_starts(file, linkedit);
        let tables = data_in_code(file, linkedit);
        let (functions, found_by) =
            functions_of(&names, starts, &code_sections, &tables).ok_or(ObjError::NoFunctions)?;

        let memory = self.memory_of(image);
        let links = self.links_of(file, linkedit, isa.arch(), code, &functions, memory);
        Ok(Binary {
            isa,
            functions,
            found_by,
            // An image points at the others as at itself.
            addresses: self.space.clone(),
            links,
            abi: hereticus_arch::Abi::Unix,
            calls: OnceLock::new(),
            exported: exported_functions(&object),
            other_set: BTreeSet::new(),
        })
    }

    /// The segments of `image` as loaded, with each pointer as the address
    /// it holds.
    fn memory_of(&self, image: &DyldCacheImage<'data, '_, Endianness>) -> Vec<(u64, Vec<u8>)> {
        // The segments of a real image never overlap. Those of a hostile
        // one could each ask for the whole cache.
        let mut taken: Vec<Range<u64>> = Vec::new();
        let mut memory = Vec::new();
        for segment in segments_of(image) {
            let overlaps =
                taken.iter().any(|range| range.start < segment.end && segment.start < range.end);
            let Some(mapping) = self.mapping_of(segment.start).filter(|_| !overlaps) else {
                continue;
            };
            let Some(bytes) = self.bytes_in(segment.start, segment.end - segment.start) else {
                continue;
            };
            let mut bytes = bytes.to_vec();
            for (address, target) in mapping.pointers_in(segment.clone()) {
                let offset = (address - segment.start) as usize;
                if let Some(word) = bytes.get_mut(offset..offset + 8) {
                    word.copy_from_slice(&target.to_le_bytes());
                }
            }
            memory.push((segment.start, bytes));
            taken.push(segment);
        }
        memory
    }

    /// What names the references of the image `file`: see the module.
    fn links_of(
        &self,
        file: &MachO<'data>,
        linkedit: &[u8],
        arch: &dyn Arch,
        code: Code,
        functions: &[Function],
        memory: Vec<(u64, Vec<u8>)>,
    ) -> Links {
        let (indirect_stubs, slots) = indirect_names(file, linkedit);
        let own = Links::of_cached_image(CachedLinks { memory, slots, ..CachedLinks::default() });
        let references = References::of(arch, &self.space, &own, functions);

        let mut imported: BTreeMap<u64, &str> = BTreeMap::new();
        for (&stub, name) in &indirect_stubs {
            let name_of = imported.entry(self.callee_of(code, stub).address).or_insert(name);
            *name_of = (*name_of).min(name);
        }
        let mut stubs = BTreeMap::new();
        for &address in references.calls.iter().chain(indirect_stubs.keys()) {
            let callee = self.callee_of(code, address);
            // The image can import one of several names of a function, as
            // `_powl` for `_pow`. A call that goes past the stub, which the
            // builder made, is to that name too.
            let name = match imported.get(&callee.address) {
                Some(name) => Some(*name),
                None => self.name_at(callee.address),
            };
            if let Some(name) = name {
                stubs.insert(address, self.with_selector(name, callee));
            }
        }

        let mut slots = BTreeMap::new();
        let mut texts = Vec::new();
        for &address in &references.data {
            let own_word = own.bytes_at(address).and_then(|bytes| bytes.first_chunk());
            let target = match own_word {
                Some(word) => Some(u64::from_le_bytes(*word)),
                None => {
                    if let Some(name) = self.name_at(address) {
                        slots.insert(address, name.to_string());
                        continue;
                    }
                    if let Some(text) = self.text_range(address) {
                        texts.push(text);
                        continue;
                    }
                    self.pointer_at(address)
                }
            };
            let far = target.filter(|&target| own.bytes_at(target).is_none());
            if let Some(name) = far.and_then(|target| self.name_at(target)) {
                slots.insert(address, name.to_string());
            }
            texts.extend(far.and_then(|target| self.text_range(target)));
        }
        let named_slots = own.named_slots().map(|(slot, name)| (slot, name.to_string()));
        for (slot, name) in named_slots {
            slots.entry(slot).or_insert(name);
        }

        let headers = file.macho_header();
        let header_size =
            size_of_val(headers) as u64 + u64::from(headers.sizeofcmds(file.endian()));
        let header = self.header_of(file).unwrap_or_default();
        let read_only_starts = file
            .sections()
            .filter(|section| {
                matches!(section.kind(), SectionKind::ReadOnlyData | SectionKind::ReadOnlyString)
            })
            .map(|section| section.address())
            .collect();
        Links::of_cached_image(CachedLinks {
            memory: own.into_memory(),
            far: self.regions_of(texts),
            slots,
            stubs,
            read_only_starts,
            headers: header..header.saturating_add(header_size),
        })
    }

    /// The address of the header of `file`: the start of its `__TEXT`.
    fn header_of(&self, file: &MachO<'_>) -> Option<u64> {
        use object::ObjectSegment;
        file.segments()
            .find(|segment| segment.name().ok().flatten() == Some("__TEXT"))
            .map(|segment| segment.address())
    }

    /// The file that holds the `__LINKEDIT` segment of `file`. The offsets
    /// of its symbols are from the start of that file.
    fn linkedit_of(&self, file: &MachO<'data>) -> &'data [u8] {
        use object::ObjectSegment;
        file.segments()
            .find(|segment| segment.name_bytes().ok().flatten() == Some(LINKEDIT))
            .and_then(|segment| self.cache.data_and_offset_for_address(segment.address()))
            .map_or(file.data(), |(data, _)| data)
    }

    /// The function that a call to `address` reaches: the first code on the
    /// way that has a name. A function can be a lone jump to another, as
    /// `operator delete` to `free`, so a name ends the search.
    fn callee_of(&self, code: Code, address: u64) -> Destination {
        follow(self, code, address, |address| self.name_at(address).is_some())
    }

    /// `name`, of the callee `callee`, as the linker names the stub it
    /// writes for each selector: `_objc_msgSend$count`.
    fn with_selector(&self, name: &str, callee: Destination) -> String {
        let selector = callee
            .selector
            .filter(|_| name == "_objc_msgSend")
            .and_then(|selector| self.text_at(selector));
        match selector {
            Some(selector) => format!("{name}${selector}"),
            None => name.to_string(),
        }
    }

    /// The name of what is at `address`, as the image there names it.
    fn name_at(&self, address: u64) -> Option<&str> {
        let owner = self.owner_of(address)?;
        let names = self.names.get(owner)?.get_or_init(|| {
            let Some(image) = self.cache.images().nth(owner) else { return Names::default() };
            let header = image.info().address.get(LITTLE);
            match image.parse_object() {
                Ok(object::File::MachO64(file)) => {
                    Names::of(&file, self.locals.of_image(header.wrapping_sub(self.base)))
                }
                _ => Names::default(),
            }
        });
        names.at(address)
    }

    /// The index of the image that has a segment at `address`.
    fn owner_of(&self, address: u64) -> Option<usize> {
        let after = self.owners.partition_point(|(range, _)| range.start <= address);
        let (range, owner) = self.owners.get(after.checked_sub(1)?)?;
        range.contains(&address).then_some(*owner)
    }

    fn mapping_of(&self, address: u64) -> Option<&Mapping<'data>> {
        let after = self.mappings.partition_point(|mapping| mapping.address <= address);
        self.mappings
            .get(after.checked_sub(1)?)
            .filter(|mapping| mapping.range().contains(&address))
    }

    /// The bytes from `address` to the end of its mapping.
    fn bytes_at(&self, address: u64) -> Option<&'data [u8]> {
        self.mapping_of(address)?.bytes_at(address)
    }

    /// The `size` bytes at `address`, or the fewer that are mapped.
    fn bytes_in(&self, address: u64, size: u64) -> Option<&'data [u8]> {
        let rest = self.bytes_at(address)?;
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        Some(&rest[..rest.len().min(size)]).filter(|bytes| !bytes.is_empty())
    }

    /// The text at `address`, up to its NUL.
    fn text_at(&self, address: u64) -> Option<&'data str> {
        /// Longer than a view shows, and it keeps a stray pointer cheap.
        const LONGEST: usize = 256;
        let rest = self.bytes_at(address)?;
        let rest = &rest[..rest.len().min(LONGEST + 1)];
        let end = rest.iter().position(|&byte| byte == 0)?;
        let is_text = |byte: &u8| byte.is_ascii_graphic() || b" \t\n\r".contains(byte);
        let text = &rest[..end];
        (!text.is_empty() && text.iter().all(is_text))
            .then(|| core::str::from_utf8(text).ok())
            .flatten()
    }

    /// Where the text at `address` is, with what [`Links::text_at`] and
    /// [`Links::is_sure_text`] read around it: the NUL before it, and the
    /// start of the text after it.
    fn text_range(&self, address: u64) -> Option<Range<u64>> {
        const AFTER: u64 = 16;
        let text = self.text_at(address)?;
        let before = address.checked_sub(1)?;
        (self.bytes_at(before)?.first() == Some(&0))
            .then(|| before..address + text.len() as u64 + AFTER)
    }

    /// The bytes of `ranges`, joined where they meet.
    fn regions_of(&self, mut ranges: Vec<Range<u64>>) -> Vec<(u64, Vec<u8>)> {
        ranges.sort_unstable_by_key(|range| range.start);
        let mut joined: Vec<Range<u64>> = Vec::new();
        for range in ranges {
            match joined.last_mut() {
                Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
                _ => joined.push(range),
            }
        }
        joined
            .into_iter()
            .filter_map(|range| {
                Some((range.start, self.bytes_in(range.start, range.end - range.start)?.to_vec()))
            })
            .collect()
    }
}

impl CodeAndPointers for SharedCache<'_> {
    fn code_at(&self, address: u64) -> Option<&[u8]> {
        self.bytes_at(address)
    }

    fn pointer_at(&self, address: u64) -> Option<u64> {
        self.mapping_of(address)?.pointer_at(address)
    }
}

/// What the code of an image refers to.
#[derive(Default)]
struct References {
    /// The callees that are no function of the image.
    calls: BTreeSet<u64>,
    /// The addresses that the code forms or loads from.
    data: BTreeSet<u64>,
}

impl References {
    fn of(arch: &dyn Arch, space: &AddressSpace, links: &Links, functions: &[Function]) -> Self {
        let regions = links.regions();
        let memory = Memory::new(&regions);
        let is_function = |address: u64| {
            functions.binary_search_by_key(&address, |function| function.address).is_ok()
        };
        functions
            .par_iter()
            .map(|function| {
                let (insns, _) = decode_all(arch, &function.code, function.address);
                let calls = arch
                    .call_targets(&insns)
                    .into_iter()
                    .filter_map(|(_, target)| match target {
                        Some(CallTarget::Address(address)) => Some(address),
                        _ => None,
                    })
                    .filter(|&address| !is_function(address))
                    .collect();
                let data = arch
                    .formed_addresses(&function.code, &insns, space, &memory)
                    .into_iter()
                    .flatten()
                    .collect();
                Self { calls, data }
            })
            .reduce(Self::default, |mut all, mut some| {
                all.calls.append(&mut some.calls);
                all.data.append(&mut some.data);
                all
            })
    }
}

/// Where `image` has its segments, but for `__LINKEDIT`, which all share.
fn segments_of(image: &DyldCacheImage<'_, '_, Endianness>) -> Vec<Range<u64>> {
    let mut segments = Vec::new();
    let Ok((data, offset)) = image.image_data_and_offset() else { return segments };
    let Ok(header) = macho::MachHeader64::<Endianness>::parse(data, offset) else {
        return segments;
    };
    let Ok(mut commands) = header.load_commands(LITTLE, data, offset) else { return segments };
    while let Ok(Some(command)) = commands.next() {
        let Ok(Some((segment, _))) = command.segment_64() else { continue };
        let start = segment.vmaddr(LITTLE);
        let end = start.saturating_add(segment.vmsize(LITTLE));
        if segment.name() != LINKEDIT && start < end {
            segments.push(start..end);
        }
    }
    segments
}

/// Whether `section` holds the stubs that the linker writes, one for each
/// callee of another image or for each selector.
fn is_stub_section<'data, Section: ObjectSection<'data>>(section: &Section) -> bool {
    let is_stubs = matches!(
        section.flags(),
        SectionFlags::MachO { flags, .. } if flags.typ() == macho::S_SYMBOL_STUBS
    );
    is_stubs || matches!(section.name(), Ok("__objc_stubs" | "__stub_helper"))
}

fn is_whole_path(path: &str) -> impl Fn(&str) -> bool + '_ {
    move |other| other == path
}
