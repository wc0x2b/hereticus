//! Compare images of the dyld shared caches of iOS 15.3 and 15.3.1, check
//! the pairs against the local symbols, and lock the counts.
//!
//! The `.symbols` file of a cache holds the names of the local functions. A
//! reading without that file, which may not pair by name, is a stripped
//! one, and the names then tell whether each pair is right. A pair of two
//! names counts as wrong, also where the two functions have the same code.
//! Two functions of one image can share a name, as each
//! `_OUTLINED_FUNCTION_0` does, so a pair of one name can still be wrong.
//!
//! `ipsw` 3.1 finds the same function starts in the images of 15.3 that it
//! was compared on: 781 in libobjc, 11645 in ImageIO and 87293 in WebCore.
//!
//! The caches are about 6 GB, so `just quick-test` skips this test.

/// See `ALLOCATOR` in `hereticus-cli/src/main.rs`.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::path::Path;

use hereticus::callee::{Callee, call_sites_in};
use hereticus::dyld_cache::SharedCache;
use hereticus::matching::{Changed, Options, UseNames, diff_with};
use hereticus::obj::Binary;
use hereticus::recovery::arch::decode_all;
use memmap2::Mmap;
use rayon::prelude::*;

const BEFORE: &str = "15.3";
const AFTER: &str = "15.3.1";

const WEB_CORE: &str = "/System/Library/PrivateFrameworks/WebCore.framework/WebCore";

/// The images to compare, from the runtime of Objective-C to the largest.
const IMAGES: &[&str] = &[
    "/usr/lib/libobjc.A.dylib",
    "/System/Library/Frameworks/ImageIO.framework/ImageIO",
    "/System/Library/Frameworks/Foundation.framework/Foundation",
    "/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
    WEB_CORE,
];

/// Whether a reading takes the names of the `.symbols` file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Locals {
    Named,
    Stripped,
}

fn map(path: &Path) -> Mmap {
    let file = File::open(path).unwrap_or_else(|error| {
        panic!("{}: {error}; run `python3 fixtures/dyld_cache.py`", path.display())
    });
    // SAFETY: no program writes the files of the cache while the test runs.
    unsafe { Mmap::map(&file) }.expect("the file maps")
}

/// Read one image of the cache of `release`.
fn image(release: &str, name: &str, locals: Locals) -> Binary {
    let home = std::env::var("HOME").expect("HOME is set");
    let directory = Path::new(&home).join(".cache/hereticus-dyld-cache").join(release);
    let beside = |suffix: &str| directory.join(format!("dyld_shared_cache_arm64e{suffix}"));
    let main = map(&beside(""));
    let none = SharedCache::no_symbols(&main).expect("the header reads");
    let suffixes = SharedCache::companions(&main).expect("the header reads");
    let mapped: Vec<Option<Mmap>> = suffixes
        .iter()
        .map(|suffix| {
            let left_out = locals == Locals::Stripped && SharedCache::is_optional(suffix);
            (!left_out).then(|| map(&beside(suffix)))
        })
        .collect();
    let companions: Vec<&[u8]> =
        mapped.iter().map(|file| file.as_deref().unwrap_or(&none)).collect();
    let cache = SharedCache::parse(&main, &companions).expect("the cache reads");
    cache.image(name).expect("the image reads")
}

fn short(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// How many calls out of the image have a name, and how many have none. A
/// call through a register has no target to name, so it counts as neither.
fn calls_out(binary: &Binary) -> (usize, usize) {
    let arch = binary.isa.arch();
    binary
        .functions
        .par_iter()
        .map(|function| {
            let (insns, _) = decode_all(arch, &function.code, function.address);
            let targets = arch.call_targets(&insns);
            call_sites_in(arch, &binary.links, &binary.functions, &insns).iter().zip(targets).fold(
                (0, 0),
                |(named, unknown), ((_, callee), (_, target))| match callee {
                    Callee::Named(_) => (named + 1, unknown),
                    Callee::Unknown if target.is_some() => (named, unknown + 1),
                    Callee::Unknown | Callee::Function(_) => (named, unknown),
                },
            )
        })
        .reduce(|| (0, 0), |left, right| (left.0 + right.0, left.1 + right.1))
}

#[test]
fn the_calls_out_of_a_cached_image_are_named() {
    let mut table = format!("{:16} {:>9} {:>7} {:>7}\n", "image", "functions", "named", "unknown");
    for path in IMAGES {
        let binary = image(BEFORE, path, Locals::Named);
        let (named, unknown) = calls_out(&binary);
        let functions = binary.functions.len();
        writeln!(table, "{:16} {functions:>9} {named:>7} {unknown:>7}", short(path)).unwrap();
    }
    insta::assert_snapshot!(table);
}

#[test]
fn the_pairs_of_a_stripped_cached_image_are_locked() {
    let mut table = format!(
        "{:16} {:>7} {:>7} {:>6} {:>5} {:>5} {:>8}\n",
        "image", "matched", "right", "wrong", "gone", "new", "changed"
    );
    let options = Options { use_names: UseNames::No, ..Options::default() };
    for path in IMAGES {
        let names = |release| -> BTreeMap<u64, String> {
            image(release, path, Locals::Named)
                .functions
                .into_iter()
                .map(|function| (function.address, function.name))
                .collect()
        };
        let (names_before, names_after) = (names(BEFORE), names(AFTER));
        let before = image(BEFORE, path, Locals::Stripped);
        let after = image(AFTER, path, Locals::Stripped);
        let diff = diff_with(&before, &after, options);
        let right = diff
            .matched
            .iter()
            .filter(|pair| {
                names_before.get(&before.functions[pair.before].address)
                    == names_after.get(&after.functions[pair.after].address)
            })
            .count();
        let changed = diff.matched.iter().filter(|pair| pair.changed != Changed::No).count();
        writeln!(
            table,
            "{:16} {:>7} {right:>7} {:>6} {:>5} {:>5} {changed:>8}",
            short(path),
            diff.matched.len(),
            diff.matched.len() - right,
            diff.removed.len(),
            diff.added.len(),
        )
        .unwrap();
    }
    insta::assert_snapshot!(table);
}
