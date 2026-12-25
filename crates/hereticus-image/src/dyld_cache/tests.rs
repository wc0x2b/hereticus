//! A small cache of two libraries, as the builder of iOS 15 splits it, and
//! what reading it gives.

use object::pod::bytes_of;

use super::*;

/// Where each region of the main file loads, and its offset in the file.
const TEXT: (u64, u64) = (0x1_8000_0000, 0);
const DATA: (u64, u64) = (0x1_8010_0000, 0x4000);
const LINKS: (u64, u64) = (0x1_8020_0000, 0x5000);
const SLIDE: u64 = 0x6000;
const MAIN_SIZE: usize = 0x7000;
const REGION: u64 = 0x1000;
const TEXT_SIZE: u64 = 0x4000;
/// The same for the second file, which a `bl` of the first one reaches.
const FAR_TEXT: (u64, u64) = (0x1_8400_0000, 0);
const FAR_LINKS: (u64, u64) = (0x1_8410_0000, 0x4000);
const FAR_SIZE: usize = 0x5000;

/// Where the parts of the two images are.
const CALLER_HEADER: u64 = TEXT.0 + 0x1000;
const CALLER_CODE: u64 = TEXT.0 + 0x2000;
const HIDDEN: u64 = CALLER_CODE + 0x20;
const STUBS: u64 = TEXT.0 + 0x2800;
const SLOT: u64 = DATA.0 + 0x18;
const OWN_POINTER: u64 = DATA.0 + 0x20;
const CALLEE_HEADER: u64 = FAR_TEXT.0 + 0x1000;
const CALLEE: u64 = FAR_TEXT.0 + 0x2000;
const VARIABLE: u64 = FAR_TEXT.0 + 0x2010;
const SELECTOR: u64 = FAR_TEXT.0 + 0x3001;
const UUIDS: [[u8; 16]; 3] = [[1; 16], [2; 16], [3; 16]];

fn u32_of(value: u32) -> object::U32<Endianness> {
    object::U32::new(LITTLE, value)
}

fn u64_of(value: u64) -> object::U64<Endianness> {
    object::U64::new(LITTLE, value)
}

fn put(file: &mut [u8], offset: u64, bytes: &[u8]) {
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

/// The two tables of the mappings after the header, and the header itself.
fn put_mappings(
    file: &mut [u8],
    mut header: macho::DyldCacheHeader<Endianness>,
    mappings: &[((u64, u64), u64, u64)],
) {
    let plain = u64::from(header.mapping_offset.get(LITTLE));
    let wide =
        plain + (mappings.len() * size_of::<macho::DyldCacheMappingInfo<Endianness>>()) as u64;
    header.mapping_count = u32_of(mappings.len() as u32);
    header.mapping_with_slide_offset = u32_of(wide as u32);
    header.mapping_with_slide_count = u32_of(mappings.len() as u32);
    // The tables start where the header ends, so a short one is cut there.
    put(file, 0, &bytes_of(&header)[..plain as usize]);
    for (index, &((address, offset), size, slide)) in mappings.iter().enumerate() {
        let prot = object::U32::new(LITTLE, macho::VM_PROT_READ);
        let info = macho::DyldCacheMappingInfo {
            address: u64_of(address),
            size: u64_of(size),
            file_offset: u64_of(offset),
            max_prot: prot,
            init_prot: prot,
        };
        put(file, plain + (index * size_of_val(&info)) as u64, bytes_of(&info));
        let info = macho::DyldCacheMappingAndSlideInfo {
            address: u64_of(address),
            size: u64_of(size),
            file_offset: u64_of(offset),
            slide_info_file_offset: u64_of(slide),
            slide_info_file_size: u64_of(if slide == 0 { 0 } else { 0x40 }),
            flags: object::U64::new(LITTLE, macho::DyldCacheMappingFlags(0)),
            max_prot: prot,
            init_prot: prot,
        };
        put(file, wide + (index * size_of_val(&info)) as u64, bytes_of(&info));
    }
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
    /// Write the image to `file`, whose first region loads at `text`, with
    /// its symbols at the offset `links`.
    fn put(&self, file: &mut [u8], text: u64, links: u64) {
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
                let stub_size = if flags & 0xff == macho::S_SYMBOL_STUBS.0.into() { 16 } else { 0 };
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
        let at = [links, links + 0x100, links + 0x200, links + 0x400];
        for (offset, bytes) in at.iter().zip([&symbols, &indirect, &self.starts.to_vec(), &strings])
        {
            put(file, *offset, bytes);
        }
        let mut command = |kind: u32, values: &[u32]| {
            count += 1;
            commands.extend(kind.to_le_bytes());
            commands.extend((8 + 4 * values.len() as u32).to_le_bytes());
            commands.extend(values.iter().flat_map(|value| value.to_le_bytes()));
        };
        command(macho::LC_SYMTAB.0, &[at[0] as u32, total, at[3] as u32, strings.len() as u32]);
        let mut tables = [0; 18];
        tables[12] = at[1] as u32;
        tables[13] = self.imports.len() as u32;
        command(macho::LC_DYSYMTAB.0, &tables);
        command(macho::LC_FUNCTION_STARTS.0, &[at[2] as u32, self.starts.len() as u32]);

        let start = self.header - text;
        let arm64e = macho::CPU_TYPE_ARM64.0;
        put_words(
            file,
            start,
            &[macho::MH_MAGIC_64, arm64e, 2, 6, count, commands.len() as u32, 0, 0],
        );
        put(file, start + 32, &commands);
    }
}

/// The three files of the cache: the main one, `.1` and `.symbols`.
fn files() -> [Vec<u8>; 3] {
    const CODE: u32 = 0x8000_0400;
    let mut main = vec![0; MAIN_SIZE];
    let mut far = vec![0; FAR_SIZE];

    let mut own = header(UUIDS[0]);
    own.symbol_file_uuid = UUIDS[2];
    own.images_offset = u32_of(0x400);
    own.images_count = u32_of(2);
    own.sub_cache_array_offset = u32_of(0x500);
    own.sub_cache_array_count = u32_of(1);
    // Version 1 of the entry of a file, which a header this short tells.
    own.mapping_offset = u32_of(0x1c8);
    let mappings = [(TEXT, TEXT_SIZE, 0), (DATA, REGION, SLIDE), (LINKS, REGION, 0)];
    put_mappings(&mut main, own, &mappings);
    for (index, (address, path)) in
        [(CALLER_HEADER, "/usr/lib/libcaller.dylib"), (CALLEE_HEADER, "/usr/lib/libcallee.dylib")]
            .into_iter()
            .enumerate()
    {
        let path_offset = 0x600 + 0x40 * index as u64;
        put(&mut main, path_offset, path.as_bytes());
        let info = macho::DyldCacheImageInfo {
            address: u64_of(address),
            mod_time: u64_of(0),
            inode: u64_of(0),
            path_file_offset: u32_of(path_offset as u32),
            pad: u32_of(0),
        };
        put(&mut main, 0x400 + 32 * index as u64, bytes_of(&info));
    }
    put(&mut main, 0x500, &UUIDS[1]);
    put(&mut main, 0x510, &(FAR_TEXT.0 - TEXT.0).to_le_bytes());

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
    put_words(&mut main, CALLER_CODE - TEXT.0, &code);
    let stub = [adrp(16, STUBS, CALLEE), add(16, CALLEE), BR_X16, 0xd420_0020];
    put_words(&mut main, STUBS - TEXT.0, &stub);
    // The slot is a plain pointer to a variable of the other library, and
    // the next one a signed pointer to a function of its own.
    let plain = 1 << 51 | VARIABLE;
    let signed = 1 << 63 | (HIDDEN - TEXT.0);
    put(&mut main, SLOT - DATA.0 + DATA.1, &u64::to_le_bytes(plain));
    put(&mut main, OWN_POINTER - DATA.0 + DATA.1, &u64::to_le_bytes(signed));
    put_words(&mut main, SLIDE, &[3, REGION as u32, 1, 0]);
    put(&mut main, SLIDE + 16, &TEXT.0.to_le_bytes());
    put(&mut main, SLIDE + 24, &0x18_u16.to_le_bytes());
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
            ("__DATA", DATA.0, REGION, &[("__got", SLOT, 8, 0x6, 1)]),
            ("__LINKEDIT", LINKS.0, REGION, &[]),
        ],
        symbols: &[("_entry", CALLER_CODE), ("<redacted>", HIDDEN)],
        imports: &["_callee", "_variable"],
        starts: &[0x80, 0x20, 0x20, 0],
    }
    .put(&mut main, TEXT.0, LINKS.1);

    let mappings = [(FAR_TEXT, TEXT_SIZE, 0), (FAR_LINKS, REGION, 0)];
    put_mappings(&mut far, header(UUIDS[1]), &mappings);
    put_words(&mut far, CALLEE - FAR_TEXT.0, &[RET]);
    put(&mut far, SELECTOR - FAR_TEXT.0, b"countByEnumerating:\0objectAtIndex:\0");
    Image {
        header: CALLEE_HEADER,
        segments: &[
            ("__TEXT", CALLEE_HEADER, 0x3000, &[("__text", CALLEE, 4, CODE, 0)]),
            ("__LINKEDIT", FAR_LINKS.0, REGION, &[]),
        ],
        symbols: &[("_callee", CALLEE), ("_variable", VARIABLE)],
        imports: &[],
        starts: &[0x80, 0x20, 0],
    }
    .put(&mut far, FAR_TEXT.0, FAR_LINKS.1);

    [main, far, symbols_file()]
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
    put(&mut file, INFO + 0x60, &(CALLER_HEADER - TEXT.0).to_le_bytes());
    put_words(&mut file, INFO + 0x68, &[0, 1]);
    file
}

fn read(files: &[Vec<u8>; 3], name: &str) -> Result<Binary, CacheError> {
    let [main, companions @ ..] = files;
    let companions: Vec<&[u8]> = companions.iter().map(Vec::as_slice).collect();
    SharedCache::parse(main, &companions)?.image(name)
}

fn caller() -> Binary {
    read(&files(), "libcaller.dylib").expect("the image reads")
}

#[test]
fn a_cache_lists_its_files_and_its_images() {
    let files = files();
    assert!(SharedCache::is_cache(&files[0]));
    assert!(!SharedCache::is_cache(b"\x7fELF"));
    assert_eq!(SharedCache::companions(&files[0]).expect("the names"), [".1", ".symbols"]);
    let cache = SharedCache::parse(&files[0], &[&files[1], &files[2]]).expect("the cache reads");
    let images = [
        CachedImage { path: "/usr/lib/libcaller.dylib", address: CALLER_HEADER },
        CachedImage { path: "/usr/lib/libcallee.dylib", address: CALLEE_HEADER },
    ];
    assert_eq!(cache.images(), images);
}

#[test]
fn an_image_reads_with_the_names_the_builder_took_out() {
    let binary = caller();
    let functions: Vec<(&str, u64, usize)> = binary
        .functions
        .iter()
        .map(|function| (function.name.as_str(), function.address, function.code.len()))
        .collect();
    assert_eq!(functions, [("_entry", CALLER_CODE, 0x20), ("_hidden", HIDDEN, 4)]);
    assert_eq!(binary.found_by, crate::FoundBy::Symbols);
    assert_eq!(binary.exported, BTreeSet::from([CALLER_CODE]));
}

#[test]
fn a_call_past_a_stub_and_one_through_it_name_one_callee() {
    let binary = caller();
    let callee = |address| binary.links.stub_callee(binary.isa.arch(), address);
    assert_eq!(callee(CALLEE), Some("_callee"));
    assert_eq!(callee(STUBS), Some("_callee"));
    assert_eq!(callee(HIDDEN), None, "a function of the image is no stub");
}

#[test]
fn references_out_of_the_image_are_named() {
    let binary = caller();
    assert_eq!(binary.links.text_at(SELECTOR), Some("countByEnumerating:"));
    assert_eq!(binary.links.slot_name(SLOT), Some("_variable"));
    assert!(binary.addresses.contains(CALLEE), "the whole cache is one space");
}

#[test]
fn a_pointer_reads_as_the_loader_leaves_it() {
    let links = caller().links;
    let word = |address| {
        links.word_at(address, crate::links::Width::Bits64, crate::links::ByteOrder::Little)
    };
    assert_eq!(word(SLOT), Some(VARIABLE));
    assert_eq!(word(OWN_POINTER), Some(HIDDEN));
}

#[test]
fn a_cache_reads_with_no_file_of_symbols() {
    let [main, far, _] = files();
    let none = SharedCache::no_symbols(&main).expect("a file with no symbols");
    let binary = read(&[main, far, none], "/usr/lib/libcaller.dylib").expect("the image reads");
    let names: Vec<&str> = binary.functions.iter().map(|function| function.name.as_str()).collect();
    assert_eq!(names, ["_entry", ""]);
    assert_eq!(binary.found_by, crate::FoundBy::Scanning);
}

#[test]
fn a_name_that_fits_no_image_or_two_is_an_error() {
    let files = files();
    assert!(matches!(read(&files, "libnone.dylib"), Err(CacheError::NoImage(_))));
    assert!(matches!(read(&files, "caller.dylib"), Err(CacheError::NoImage(_))), "a part");
    let mut twice = files;
    put(&mut twice[0], 0x640, b"/usr/bin/libcaller.dylib");
    let Err(CacheError::ManyImages(_, paths)) = read(&twice, "libcaller.dylib") else {
        panic!("two images end in the name");
    };
    assert_eq!(paths, ["/usr/bin/libcaller.dylib", "/usr/lib/libcaller.dylib"]);
    assert!(read(&twice, "/usr/lib/libcaller.dylib").is_ok(), "the whole path names one");
}

#[test]
fn a_file_of_another_cache_is_an_error() {
    let mut files = files();
    put(&mut files[1], 0x58, &[9; 16]);
    assert!(matches!(read(&files, "libcaller.dylib"), Err(CacheError::Parse(_))));
}

/// A cache comes from a file that can be cut off or made to do harm.
#[test]
fn any_change_to_a_cache_reads_or_fails() {
    let files = files();
    bolero::check!().with_type::<(Vec<(u8, u16, u8)>, Option<u16>)>().for_each(
        |(changes, length)| {
            let mut changed = files.clone();
            for &(file, at, value) in changes {
                let file = &mut changed[usize::from(file) % 3];
                let at = usize::from(at) % file.len();
                file[at] = value;
            }
            if let Some(length) = length {
                changed[0].truncate(usize::from(*length));
            }
            for name in ["libcaller.dylib", "libcallee.dylib"] {
                if let Ok(binary) = read(&changed, name) {
                    assert!(!binary.functions.is_empty());
                }
            }
        },
    );
}
