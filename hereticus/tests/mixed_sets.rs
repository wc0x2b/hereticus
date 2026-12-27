//! Measure how well the scan tells the two instruction sets of a stripped
//! library, or of its raw image, apart, with the symbols as the answer.
//!
//! The `mixed` builds of the backports hold A32 and T32 objects by turns, and
//! `mips16` holds the MIPS32 stubs that GCC puts before a MIPS16e function
//! that takes a float argument. The counts are locked, as those of
//! `tests/boundaries.rs` are.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use hereticus::obj::{Binary, Isa};
use object::{Object, ObjectSection};

/// What the scan found, summed over some builds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Found {
    /// Functions of the symbol table.
    functions: usize,
    /// Functions found with the same start and end, in the right set.
    exact: usize,
    /// Starts found in the wrong set.
    wrong_set: usize,
    /// Starts found where no symbol starts.
    invented: usize,
    /// Symbol starts not found.
    missed: usize,
}

impl core::ops::AddAssign for Found {
    fn add_assign(&mut self, other: Self) {
        self.functions += other.functions;
        self.exact += other.exact;
        self.wrong_set += other.wrong_set;
        self.invented += other.invented;
        self.missed += other.missed;
    }
}

const PROJECTS: [&str; 3] = ["zlib", "lua", "tinyxml2"];

fn builds(arch: &str) -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/backports");
    let mut builds: Vec<PathBuf> = PROJECTS
        .iter()
        .flat_map(|project| ["before", "after"].map(|variant| format!("{project}-{variant}")))
        .flat_map(|release| std::fs::read_dir(root.join(release)).into_iter().flatten().flatten())
        .filter(|build| build.file_name().to_string_lossy().starts_with(&format!("{arch}-")))
        .map(|build| build.path())
        .collect();
    builds.sort();
    assert!(!builds.is_empty(), "run `just backports` first");
    builds
}

/// The end and the set of each function of `binary` in `text`, by its start.
fn spans(binary: &Binary, text: &core::ops::Range<u64>) -> BTreeMap<u64, (u64, Isa)> {
    binary
        .functions
        .iter()
        .filter(|function| text.contains(&function.address))
        .map(|function| {
            // GCC counts bit 0 of its address, and its padding, in the size of
            // a MIPS16e function.
            let isa = binary.isa_of(function);
            let size = isa.arch().trim_padding(&function.code).len() as u64;
            let end = function.address + size;
            (function.address, (end, isa))
        })
        .collect()
}

fn compare<Read: Fn(&Path, u64) -> Binary>(build: &Path, read: Read) -> Found {
    let library = std::fs::read(build.join("lib.so")).expect("the build exists");
    let file = object::File::parse(library.as_slice()).expect("the build parses");
    let text = file.section_by_name(".text").expect("a library has code");
    let text = text.address()..text.address() + text.size();
    let base = file
        .sections()
        .filter(|section| section.address() != 0 && section.size() != 0)
        .filter(|section| section.kind() != object::SectionKind::UninitializedData)
        .map(|section| section.address())
        .min()
        .expect("a library loads something");
    let truth = spans(&Binary::parse(&library).expect("the build parses"), &text);
    let found = spans(&read(build, base), &text);
    let starts = |spans: &BTreeMap<u64, (u64, Isa)>| spans.keys().copied().collect::<BTreeSet<_>>();
    let (true_starts, found_starts) = (starts(&truth), starts(&found));
    let shown = std::env::var("SHOW").is_ok();
    let one = Found {
        functions: truth.len(),
        exact: truth.iter().filter(|(start, span)| found.get(start) == Some(span)).count(),
        wrong_set: truth
            .iter()
            .filter(|(start, (_, isa))| found.get(start).is_some_and(|(_, set)| set != isa))
            .count(),
        invented: found_starts.difference(&true_starts).count(),
        missed: true_starts.difference(&found_starts).count(),
    };
    if shown {
        eprintln!("{} {one:?}", build.display());
        for start in true_starts.union(&found_starts) {
            let (truth, found) = (truth.get(start), found.get(start));
            if truth != found {
                eprintln!("  {start:#x} truth {truth:x?} found {found:x?}");
            }
        }
    }
    one
}

/// tinyxml2 is one source, so its `mixed` build is all T32 but for the PLT.
const ALL_T32: &str = "tinyxml2";

fn total<Read: Fn(&Path, u64) -> Binary + Copy>(arch: &str, read: Read) -> Found {
    let mut sum = Found::default();
    for build in builds(arch) {
        sum += compare(&build, read);
    }
    sum
}

fn file(build: &Path, name: &str) -> Vec<u8> {
    std::fs::read(build.join(name)).expect("the build exists")
}

fn stripped(build: &Path, _base: u64) -> Binary {
    Binary::parse(&file(build, "lib-stripped.so")).expect("the build parses")
}

#[test]
fn the_sets_of_a_stripped_library_are_told_apart() {
    assert_eq!(
        total("mixed", stripped),
        Found { functions: 11242, exact: 11220, wrong_set: 2, invented: 4, missed: 0 }
    );
}

#[test]
fn the_sets_of_a_stripped_mips_library_are_told_apart() {
    assert_eq!(
        total("mips16", stripped),
        Found { functions: 3768, exact: 3764, wrong_set: 0, invented: 8, missed: 0 }
    );
}

#[test]
fn the_sets_of_a_raw_image_are_told_apart_read_as_a32() {
    let raw = |build: &Path, base| {
        Binary::parse_raw(&file(build, "lib.bin"), base, Isa::Arm32).expect("the image reads")
    };
    let mut sum = Found::default();
    for build in builds("mixed").iter().filter(|build| !build.to_string_lossy().contains(ALL_T32)) {
        sum += compare(build, raw);
    }
    assert_eq!(sum, Found { functions: 7886, exact: 7784, wrong_set: 8, invented: 42, missed: 34 });
}

#[test]
fn the_sets_of_a_raw_image_are_told_apart_read_as_t32() {
    let raw = |build: &Path, base| {
        Binary::parse_raw(&file(build, "lib.bin"), base, Isa::Thumb2).expect("the image reads")
    };
    assert_eq!(
        total("mixed", raw),
        Found { functions: 11242, exact: 11130, wrong_set: 8, invented: 42, missed: 34 }
    );
}

#[test]
fn the_sets_of_a_raw_mips_image_are_told_apart() {
    let raw = |build: &Path, base| {
        Binary::parse_raw(&file(build, "lib.bin"), base, Isa::Mips16).expect("the image reads")
    };
    assert_eq!(
        total("mips16", raw),
        Found { functions: 3768, exact: 3756, wrong_set: 0, invented: 12, missed: 4 }
    );
}
