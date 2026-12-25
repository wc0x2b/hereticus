//! A small dyld shared cache of two libraries, for tests, which must not
//! hold a file of Apple. The tests of the command line read it too.
//!
//! `libcaller.dylib` calls `libcallee.dylib` past its stub and through it,
//! refers to a selector and a variable there, and has a local function whose
//! name only the `.symbols` file holds.

use object::Endianness;
use object::macho;
use object::pod::bytes_of;

/// Where each region loads.
const TEXT: u64 = 0x1_8000_0000;
const DATA: u64 = 0x1_8010_0000;
const LINKS: u64 = 0x1_8020_0000;
/// The regions of the second library, which a `bl` of the first one reaches.
const FAR_TEXT: u64 = 0x1_8400_0000;
const FAR_LINKS: u64 = 0x1_8410_0000;
const TEXT_SIZE: usize = 0x4000;
const REGION: usize = 0x1000;

/// Where the parts of the two images are.
pub(crate) const CALLER_HEADER: u64 = TEXT + 0x1000;
pub(crate) const CALLER_CODE: u64 = TEXT + 0x2000;
pub(crate) const HIDDEN: u64 = CALLER_CODE + 0x20;
pub(crate) const STUBS: u64 = TEXT + 0x2800;
pub(crate) const SLOT: u64 = DATA + 0x18;
pub(crate) const OWN_POINTER: u64 = DATA + 0x20;
pub(crate) const CALLEE_HEADER: u64 = FAR_TEXT + 0x1000;
pub(crate) const CALLEE: u64 = FAR_TEXT + 0x2000;
pub(crate) const VARIABLE: u64 = FAR_TEXT + 0x2010;
pub(crate) const SELECTOR: u64 = FAR_TEXT + 0x3001;
const UUIDS: [[u8; 16]; 5] = [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16]];

fn u32_of(value: u32) -> object::U32<Endianness> {
    object::U32::new(Endianness::Little, value)
}

fn u64_of(value: u64) -> object::U64<Endianness> {
    object::U64::new(Endianness::Little, value)
}

pub(crate) fn put(file: &mut [u8], offset: u64, bytes: &[u8]) {
    let offset = offset as usize;
    file[offset..offset + bytes.len()].copy_from_slice(bytes);
}

fn put_words(file: &mut [u8], offset: u64, words: &[u32]) {
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    put(file, offset, &bytes);
}

fn name16(name: &str) -> [u8; 16] {
    let mut field = [0; 16];
    field[..name.len()].copy_from_slice(name.as_bytes());
    field
}

/// `bl` from `from` to `to`.
fn bl(from: u64, to: u64) -> u32 {
    0x9400_0000 | ((to.wrapping_sub(from) >> 2) as u32 & 0x3ff_ffff)
}

/// `adrp` of the page of `to` into the register `number`, at `from`.
fn adrp(number: u32, from: u64, to: u64) -> u32 {
    let pages = ((to >> 12).wrapping_sub(from >> 12)) as u32;
    0x9000_0000 | (pages & 3) << 29 | (pages >> 2 & 0x7_ffff) << 5 | number
}

/// `add xN, xN, #lo12` of `to`.
fn add(number: u32, to: u64) -> u32 {
    0x9100_0000 | ((to & 0xfff) as u32) << 10 | number << 5 | number
}

/// `ldr xN, [xN, #lo12]` of `to`.
fn ldr(number: u32, to: u64) -> u32 {
    0xf940_0000 | ((to & 0xfff) as u32 / 8) << 10 | number << 5 | number
}

const RET: u32 = 0xd65f_03c0;
const BR_X16: u32 = 0xd61f_0200;

/// A header of a file of the cache, with room for the fields that a test
/// sets.
fn header(uuid: [u8; 16]) -> macho::DyldCacheHeader<Endianness> {
    let zero = [0; size_of::<macho::DyldCacheHeader<Endianness>>()];
    let (header, _) = object::pod::from_bytes(&zero).expect("the size of a header");
    let mut header: macho::DyldCacheHeader<Endianness> = *header;
    header.magic = *b"dyld_v1  arm64e\0";
    header.uuid = uuid;
    header.mapping_offset = u32_of(size_of_val(&header) as u32);
    header
}

/// A region of a file: where it loads, its bytes, and the slide info that
/// tells of its pointers.
struct Region<'a> {
    address: u64,
    bytes: &'a [u8],
    slide: &'a [u8],
}

impl<'a> Region<'a> {
    fn plain(address: u64, bytes: &'a [u8]) -> Self {
        Self { address, bytes, slide: &[] }
    }
}

/// A file of the cache: its regions one after another, then their slide
/// info. The header and its tables go over the start of the first region.
fn file_of(mut header: macho::DyldCacheHeader<Endianness>, regions: &[Region<'_>]) -> Vec<u8> {
    let mut file: Vec<u8> = regions.iter().flat_map(|region| region.bytes).copied().collect();
    let count = regions.len() as u32;
    let plain = u64::from(header.mapping_offset.get(Endianness::Little));
    let wide =
        plain + (regions.len() * size_of::<macho::DyldCacheMappingInfo<Endianness>>()) as u64;
    header.mapping_count = u32_of(count);
    header.mapping_with_slide_offset = u32_of(wide as u32);
    header.mapping_with_slide_count = u32_of(count);
    // The tables start where the header ends, so a short one is cut there.
    put(&mut file, 0, &bytes_of(&header)[..plain as usize]);
    let prot = object::U32::new(Endianness::Little, macho::VM_PROT_READ);
    let mut offset = 0;
    for (index, region) in regions.iter().enumerate() {
        let size = region.bytes.len() as u64;
        let info = macho::DyldCacheMappingInfo {
            address: u64_of(region.address),
            size: u64_of(size),
            file_offset: u64_of(offset),
            max_prot: prot,
            init_prot: prot,
        };
        put(&mut file, plain + (index * size_of_val(&info)) as u64, bytes_of(&info));
        let slide = if region.slide.is_empty() { 0 } else { file.len() as u64 };
        let info = macho::DyldCacheMappingAndSlideInfo {
            address: u64_of(region.address),
            size: u64_of(size),
            file_offset: u64_of(offset),
            slide_info_file_offset: u64_of(slide),
            slide_info_file_size: u64_of(region.slide.len() as u64),
            flags: object::U64::new(Endianness::Little, macho::DyldCacheMappingFlags(0)),
            max_prot: prot,
            init_prot: prot,
        };
        put(&mut file, wide + (index * size_of_val(&info)) as u64, bytes_of(&info));
        file.extend(region.slide);
        offset += size;
    }
    file
}

/// A section of an image: its name, its address, its size, its flags and
/// the first of its indirect symbols.
type Section<'a> = (&'a str, u64, u64, u32, u32);

/// One image to write into a file of the cache.
struct Image<'a> {
    header: u64,
    /// The name, the address and the size of each segment, with its
    /// sections.
    segments: &'a [(&'a str, u64, u64, &'a [Section<'a>])],
    symbols: &'a [(&'a str, u64)],
    /// The import that each stub and slot stands for, all undefined.
    imports: &'a [&'a str],
    /// The distances between the function starts, from the header.
    starts: &'a [u8],
}

impl Image<'_> {
    /// Write the image to the region `text`, which loads at `base`, and its
    /// symbols to the region `links`, which is at `links_offset` in its file.
    fn put(&self, text: &mut [u8], base: u64, links: &mut [u8], links_offset: u32) {
        let mut commands: Vec<u8> = Vec::new();
        let mut count = 0;
        for &(name, address, size, sections) in self.segments {
            count += 1;
            commands.extend(macho::LC_SEGMENT_64.0.to_le_bytes());
            commands.extend((72 + 80 * sections.len() as u32).to_le_bytes());
            commands.extend(name16(name));
            for value in [address, size, 0, size] {
                commands.extend(value.to_le_bytes());
            }
            for value in [5, 5, sections.len() as u32, 0] {
                commands.extend(value.to_le_bytes());
            }
            for &(section, address, size, flags, indirect) in sections {
                commands.extend(name16(section));
                commands.extend(name16(name));
                commands.extend(address.to_le_bytes());
                commands.extend(size.to_le_bytes());
                let stub_size =
                    if flags & 0xff == u32::from(macho::S_SYMBOL_STUBS.0) { 16 } else { 0 };
                for value in [0, 0, 0, 0, flags, indirect, stub_size, 0] {
                    commands.extend(u32::to_le_bytes(value));
                }
            }
        }

        let mut strings = vec![0];
        let mut symbols: Vec<u8> = Vec::new();
        let defined = self.symbols.iter().map(|&(name, address)| {
            // The builder leaves the entry of a local symbol, and no name.
            let kind = if name == "<redacted>" { 0x0e } else { 0x0f };
            (name, address, kind, 1)
        });
        let imported = self.imports.iter().map(|&name| (name, 0, 0x01, 0));
        for (name, address, kind, section) in defined.chain(imported) {
            symbols.extend((strings.len() as u32).to_le_bytes());
            symbols.extend([kind, section, 0, 0]);
            symbols.extend(address.to_le_bytes());
            strings.extend(name.as_bytes());
            strings.push(0);
        }
        let total = (self.symbols.len() + self.imports.len()) as u32;
        let first_import = self.symbols.len() as u32;
        let indirect: Vec<u8> =
            (first_import..total).flat_map(|index| index.to_le_bytes()).collect();
        let at = [0, 0x100, 0x200, 0x400];
        for (offset, bytes) in at.iter().zip([&symbols, &indirect, &self.starts.to_vec(), &strings])
        {
            put(links, *offset, bytes);
        }
        let at = at.map(|offset| links_offset + offset as u32);
        let mut command = |kind: u32, values: &[u32]| {
            count += 1;
            commands.extend(kind.to_le_bytes());
            commands.extend((8 + 4 * values.len() as u32).to_le_bytes());
            commands.extend(values.iter().flat_map(|value| value.to_le_bytes()));
        };
        command(macho::LC_SYMTAB.0, &[at[0], total, at[3], strings.len() as u32]);
        let mut tables = [0; 18];
        tables[12] = at[1];
        tables[13] = self.imports.len() as u32;
        command(macho::LC_DYSYMTAB.0, &tables);
        command(macho::LC_FUNCTION_STARTS.0, &[at[2], self.starts.len() as u32]);

        let start = self.header - base;
        let arm64e = macho::CPU_TYPE_ARM64.0;
        put_words(
            text,
            start,
            &[macho::MH_MAGIC_64, arm64e, 2, 6, count, commands.len() as u32, 0, 0],
        );
        put(text, start + 32, &commands);
    }
}

/// How the builder splits a cache into files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Layout {
    /// A main file with a `.1` beside it, each with its code, its data and
    /// its symbols. The pointers of the data are of version 3.
    Ios15,
    /// The code, the data and the symbols in files of their own, which the
    /// main file names. The pointers of the data are of version 5.
    Ios16,
}

impl Layout {
    /// The slide info of a page whose first pointer is at `start`, and the
    /// two pointers: a plain one to `VARIABLE`, and a signed one to `HIDDEN`
    /// eight bytes on.
    fn pointers(self, start: u16) -> (Vec<u8>, [u64; 2]) {
        let signed = 1 << 63 | (HIDDEN - TEXT);
        let (version, pointers): (u32, _) = match self {
            Self::Ios15 => (3, [1 << 51 | VARIABLE, signed]),
            Self::Ios16 => (5, [1 << 52 | (VARIABLE - TEXT), signed]),
        };
        let mut info = Vec::new();
        for word in [version, REGION as u32, 1, 0] {
            info.extend(word.to_le_bytes());
        }
        info.extend(TEXT.to_le_bytes());
        info.extend(start.to_le_bytes());
        (info, pointers)
    }

    /// The suffix, the UUID and the first address of each file beside the
    /// main one, without the `.symbols` file.
    fn companions(self) -> &'static [(&'static str, [u8; 16], u64)] {
        match self {
            Self::Ios15 => &[(".1", UUIDS[1], FAR_TEXT)],
            Self::Ios16 => &[
                (".01", UUIDS[1], FAR_TEXT),
                (".02.dylddata", UUIDS[3], DATA),
                (".03.dyldlinkedit", UUIDS[4], LINKS),
            ],
        }
    }

    /// The header of the main file, and the tables of the images and the
    /// files that it points to, in the first region.
    fn main_header(self, text: &mut [u8]) -> macho::DyldCacheHeader<Endianness> {
        const IMAGES: u32 = 0x400;
        const FILES: u32 = 0x500;
        const PATHS: u32 = 0x600;
        let mut own = header(UUIDS[0]);
        own.symbol_file_uuid = UUIDS[2];
        own.images_offset = u32_of(IMAGES);
        own.images_count = u32_of(2);
        own.sub_cache_array_offset = u32_of(FILES);
        own.sub_cache_array_count = u32_of(self.companions().len() as u32);
        if self == Self::Ios15 {
            // A header this short has entries of version 1.
            own.mapping_offset = u32_of(0x1c8);
        }
        let images = [
            (CALLER_HEADER, "/usr/lib/libcaller.dylib"),
            (CALLEE_HEADER, "/usr/lib/libcallee.dylib"),
        ];
        for (index, (address, path)) in (0..).zip(images) {
            let path_offset = PATHS + 0x40 * index;
            put(text, path_offset.into(), path.as_bytes());
            let info = macho::DyldCacheImageInfo {
                address: u64_of(address),
                mod_time: u64_of(0),
                inode: u64_of(0),
                path_file_offset: u32_of(path_offset),
                pad: u32_of(0),
            };
            put(text, (IMAGES + 32 * index).into(), bytes_of(&info));
        }
        let mut entries = Vec::new();
        for &(suffix, uuid, address) in self.companions() {
            entries.extend(uuid);
            entries.extend((address - TEXT).to_le_bytes());
            if self == Self::Ios16 {
                let mut name = [0; 32];
                name[..suffix.len()].copy_from_slice(suffix.as_bytes());
                entries.extend(name);
            }
        }
        put(text, FILES.into(), &entries);
        own
    }

    /// Each file of the cache with its suffix: the main one, then the others
    /// in the order the main file gives, then `.symbols`.
    pub(crate) fn files(self) -> Vec<(&'static str, Vec<u8>)> {
        const CODE: u32 = 0x8000_0400;
        let mut text = vec![0; TEXT_SIZE];
        let mut data = vec![0; REGION];
        let mut links = vec![0; REGION];
        let mut far_text = vec![0; TEXT_SIZE];
        let mut far_links = vec![0; REGION];
        let main = self.main_header(&mut text);

        // The code of the caller: a call past the stub, one through it, the
        // address of a selector, a load from a slot, and a local function.
        let code = [
            bl(CALLER_CODE, CALLEE),
            bl(CALLER_CODE + 4, STUBS),
            adrp(1, CALLER_CODE + 8, SELECTOR),
            add(1, SELECTOR),
            adrp(2, CALLER_CODE + 0x10, SLOT),
            ldr(2, SLOT),
            bl(CALLER_CODE + 0x18, HIDDEN),
            RET,
            RET,
        ];
        put_words(&mut text, CALLER_CODE - TEXT, &code);
        let stub = [adrp(16, STUBS, CALLEE), add(16, CALLEE), BR_X16, 0xd420_0020];
        put_words(&mut text, STUBS - TEXT, &stub);
        let (slide, pointers) = self.pointers((SLOT - DATA) as u16);
        for (address, pointer) in [SLOT, OWN_POINTER].into_iter().zip(pointers) {
            put(&mut data, address - DATA, &pointer.to_le_bytes());
        }
        // Where the symbols of each library are in the file that holds them.
        let (links_offset, far_links_offset) = match self {
            Self::Ios15 => (TEXT_SIZE + REGION, TEXT_SIZE),
            Self::Ios16 => (REGION, 2 * REGION),
        };
        Image {
            header: CALLER_HEADER,
            segments: &[
                (
                    "__TEXT",
                    CALLER_HEADER,
                    0x2000,
                    &[
                        ("__text", CALLER_CODE, 0x24, CODE, 0),
                        ("__auth_stubs", STUBS, 0x10, CODE | 0x8, 0),
                    ],
                ),
                ("__DATA", DATA, REGION as u64, &[("__got", SLOT, 8, 0x6, 1)]),
                ("__LINKEDIT", LINKS, REGION as u64, &[]),
            ],
            symbols: &[("_entry", CALLER_CODE), ("<redacted>", HIDDEN)],
            imports: &["_callee", "_variable"],
            starts: &[0x80, 0x20, 0x20, 0],
        }
        .put(&mut text, TEXT, &mut links, links_offset as u32);

        put_words(&mut far_text, CALLEE - FAR_TEXT, &[RET]);
        put(&mut far_text, SELECTOR - FAR_TEXT, b"countByEnumerating:\0objectAtIndex:\0");
        Image {
            header: CALLEE_HEADER,
            segments: &[
                ("__TEXT", CALLEE_HEADER, 0x3000, &[("__text", CALLEE, 4, CODE, 0)]),
                ("__LINKEDIT", FAR_LINKS, REGION as u64, &[]),
            ],
            symbols: &[("_callee", CALLEE), ("_variable", VARIABLE)],
            imports: &[],
            starts: &[0x80, 0x20, 0],
        }
        .put(&mut far_text, FAR_TEXT, &mut far_links, far_links_offset as u32);

        let text = Region::plain(TEXT, &text);
        let data = Region { address: DATA, bytes: &data, slide: &slide };
        let links = Region::plain(LINKS, &links);
        let far_text = Region::plain(FAR_TEXT, &far_text);
        let far_links = Region::plain(FAR_LINKS, &far_links);
        // A file of data or symbols alone starts with a header too, in a
        // region that holds no more than it.
        let cover = vec![0; REGION];
        let regions = match self {
            Self::Ios15 => vec![vec![text, data, links], vec![far_text, far_links]],
            Self::Ios16 => vec![
                vec![text],
                vec![far_text],
                vec![Region::plain(DATA - REGION as u64, &cover), data],
                vec![Region::plain(LINKS - REGION as u64, &cover), links, far_links],
            ],
        };
        let others = self.companions().iter().map(|&(suffix, uuid, _)| (suffix, header(uuid)));
        core::iter::once(("", main))
            .chain(others)
            .zip(&regions)
            .map(|((suffix, header), regions)| (suffix, file_of(header, regions)))
            .chain([(".symbols", symbols_file())])
            .collect()
    }
}

/// The `.symbols` file, with the one local symbol of the caller.
fn symbols_file() -> Vec<u8> {
    const INFO: u64 = 0x300;
    let mut file = vec![0; 0x400];
    let mut own = header(UUIDS[2]);
    own.local_symbols_offset = u64_of(INFO);
    own.local_symbols_size = u64_of(0x100);
    put(&mut file, 0, bytes_of(&own));
    // One symbol at 0x20, the strings at 0x40, and one image at 0x60.
    put_words(&mut file, INFO, &[0x20, 1, 0x40, 9, 0x60, 1]);
    put_words(&mut file, INFO + 0x20, &[1, 0x0000_010e]);
    put(&mut file, INFO + 0x28, &HIDDEN.to_le_bytes());
    put(&mut file, INFO + 0x41, b"_hidden\0");
    put(&mut file, INFO + 0x60, &(CALLER_HEADER - TEXT).to_le_bytes());
    put_words(&mut file, INFO + 0x68, &[0, 1]);
    file
}
