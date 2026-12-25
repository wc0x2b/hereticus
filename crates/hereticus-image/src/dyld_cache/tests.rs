//! Tests of a small cache of two libraries, in the layouts of iOS 15 and
//! iOS 16, and what reading it gives.

use super::sample::*;
use super::*;

const LAYOUTS: [Layout; 2] = [Layout::Ios15, Layout::Ios16];

/// The bytes of each file of the cache.
fn files(layout: Layout) -> Vec<Vec<u8>> {
    layout.files().into_iter().map(|(_, file)| file).collect()
}

fn read(files: &[Vec<u8>], name: &str) -> Result<Binary, CacheError> {
    let (main, companions) = files.split_first().expect("a main file");
    let companions: Vec<&[u8]> = companions.iter().map(Vec::as_slice).collect();
    SharedCache::parse(main, &companions)?.image(name)
}

fn callers() -> impl Iterator<Item = Binary> {
    LAYOUTS.iter().map(|&layout| {
        read(&files(layout), "libcaller.dylib")
            .unwrap_or_else(|error| panic!("{layout:?}: {error}"))
    })
}

#[test]
fn a_cache_lists_its_files_and_its_images() {
    let images = [
        CachedImage { path: "/usr/lib/libcaller.dylib", address: CALLER_HEADER },
        CachedImage { path: "/usr/lib/libcallee.dylib", address: CALLEE_HEADER },
    ];
    assert!(!SharedCache::is_cache(b"\x7fELF"));
    for layout in LAYOUTS {
        let files = layout.files();
        let suffixes: Vec<&str> = files.iter().skip(1).map(|&(suffix, _)| suffix).collect();
        let main = &files[0].1;
        assert!(SharedCache::is_cache(main));
        assert_eq!(SharedCache::companions(main).expect("the names"), suffixes);
        let companions: Vec<&[u8]> = files.iter().skip(1).map(|(_, file)| &file[..]).collect();
        let cache = SharedCache::parse(main, &companions).expect("the cache reads");
        assert_eq!(cache.images(), images, "{layout:?}");
    }
}

#[test]
fn an_image_reads_with_the_names_the_builder_took_out() {
    for binary in callers() {
        let functions: Vec<(&str, u64, usize)> = binary
            .functions
            .iter()
            .map(|function| (function.name.as_str(), function.address, function.code.len()))
            .collect();
        assert_eq!(functions, [("_entry", CALLER_CODE, 0x20), ("_hidden", HIDDEN, 4)]);
        assert_eq!(binary.found_by, crate::FoundBy::Symbols);
        assert_eq!(binary.exported, BTreeSet::from([CALLER_CODE]));
    }
}

#[test]
fn a_call_past_a_stub_and_one_through_it_name_one_callee() {
    for binary in callers() {
        let callee = |address| binary.links.stub_callee(binary.isa.arch(), address);
        assert_eq!(callee(CALLEE), Some("_callee"));
        assert_eq!(callee(STUBS), Some("_callee"));
        assert_eq!(callee(HIDDEN), None, "a function of the image is no stub");
    }
}

#[test]
fn references_out_of_the_image_are_named() {
    for binary in callers() {
        assert_eq!(binary.links.text_at(SELECTOR), Some("countByEnumerating:"));
        assert_eq!(binary.links.slot_name(SLOT), Some("_variable"));
        assert!(binary.addresses.contains(CALLEE), "the whole cache is one space");
    }
}

#[test]
fn a_pointer_reads_as_the_loader_leaves_it() {
    use crate::links::{ByteOrder, Width};
    for binary in callers() {
        let word = |address| binary.links.word_at(address, Width::Bits64, ByteOrder::Little);
        assert_eq!(word(SLOT), Some(VARIABLE));
        assert_eq!(word(OWN_POINTER), Some(HIDDEN));
    }
}

#[test]
fn a_cache_reads_with_no_file_of_symbols() {
    for layout in LAYOUTS {
        let mut files = files(layout);
        let none = SharedCache::no_symbols(&files[0]).expect("a file with no symbols");
        *files.last_mut().expect("the last file holds the symbols") = none;
        let binary = read(&files, "/usr/lib/libcaller.dylib").expect("the image reads");
        let names: Vec<&str> =
            binary.functions.iter().map(|function| function.name.as_str()).collect();
        assert_eq!(names, ["_entry", ""]);
        assert_eq!(binary.found_by, crate::FoundBy::Scanning);
    }
}

#[test]
fn a_name_that_fits_no_image_or_two_is_an_error() {
    let files = files(Layout::Ios15);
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
    let mut files = files(Layout::Ios16);
    put(&mut files[1], 0x58, &[9; 16]);
    assert!(matches!(read(&files, "libcaller.dylib"), Err(CacheError::Parse(_))));
}

/// A cache comes from a file that can be cut off or made to do harm.
#[test]
fn any_change_to_a_cache_reads_or_fails() {
    let caches = LAYOUTS.map(files);
    // Most of a small cache is fill, where a change tells nothing.
    let places = caches.each_ref().map(|files| {
        let at = |(number, file): (usize, &Vec<u8>)| -> Vec<(usize, usize)> {
            let filled = file.iter().enumerate().filter(|&(_, &byte)| byte != 0);
            filled.map(|(offset, _)| (number, offset)).collect()
        };
        files.iter().enumerate().flat_map(at).collect::<Vec<_>>()
    });
    bolero::check!().with_type::<(bool, [Option<(u16, u8)>; 4], Option<(u8, u16)>)>().for_each(
        |(which, changes, cut)| {
            let (files, places) = (&caches[usize::from(*which)], &places[usize::from(*which)]);
            let mut changed = files.clone();
            // More changes than a few always break the header, and nothing
            // after it is read.
            for &(place, value) in changes.iter().flatten() {
                let (file, offset) = places[usize::from(place) % places.len()];
                changed[file][offset] = value;
            }
            if let &Some((file, length)) = cut {
                let file = usize::from(file) % changed.len();
                changed[file].truncate(length.into());
            }
            for name in ["libcaller.dylib", "libcallee.dylib"] {
                if let Ok(binary) = read(&changed, name) {
                    assert!(!binary.functions.is_empty());
                }
            }
        },
    );
}
