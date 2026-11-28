//! The text of the IL and the high IL of every function of the backports
//! built at -O2, locked by a hash for each library, so that a change of
//! how any line reads shows in review. The move of the high IL to a tree
//! (see `TODO.md`) must keep each hash, until a step means to change the
//! text.
//!
//! The same run checks what must hold of the high IL of any function: no
//! panic, the same lines on each run, no changed line in a diff of the
//! function with itself, one place for each line, and one line at most for
//! each instruction. It also reads each line as a tree of `hereticus::hil`,
//! which must print as the line, and locks how many lines of each view are
//! no statement the tree holds.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::HashSet;
use std::fmt::Write;
use std::path::{Path, PathBuf};

use hereticus::hil::parse;
use hereticus::hil::tree::Line;
use hereticus::matching::{DiffLine, View, instruction_diff_in, line_places};
use hereticus::obj::Binary;
use rayon::prelude::*;

/// Each library of the backports built at -O2, by GCC or by Clang, with
/// the name of its build, as `lua-before/aarch64-gcc-O2`.
fn libraries() -> Vec<(String, PathBuf)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/backports");
    let mut found = Vec::new();
    for project in ["lua", "smallvec", "tinyxml2", "zlib"] {
        for variant in ["before", "after"] {
            let side = format!("{project}-{variant}");
            let dir = root.join(&side);
            let builds = std::fs::read_dir(&dir).unwrap_or_else(|err| {
                panic!("{}: {err}, run `just backports` first", dir.display())
            });
            for build in builds.flatten() {
                let name = build.file_name().to_string_lossy().to_string();
                let path = build.path().join("lib.so");
                if name.ends_with("-O2") && path.exists() {
                    found.push((format!("{side}/{name}"), path));
                }
            }
        }
    }
    found.sort();
    found
}

/// FNV-1a, which gives the same hash on every machine and every release
/// of Rust, as the hasher of the standard library need not.
fn fnv(hash: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(hash, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3))
}

/// The start of an FNV-1a hash.
const FNV_START: u64 = 0xcbf2_9ce4_8422_2325;

/// The text of each line of function `index` in `view`, from a diff of the
/// function with itself, with what does not hold of it.
fn lines_of(view: View, binary: &Binary, index: usize, problems: &mut Vec<String>) -> Vec<String> {
    let label = binary.functions[index].label();
    let diff = instruction_diff_in(view, None, binary, index, binary, index);
    if instruction_diff_in(view, None, binary, index, binary, index) != diff {
        problems.push(format!("{label}: {view:?} is not the same on a second run"));
    }
    let places = line_places(view, binary, index);
    if places.len() != diff.len() {
        problems.push(format!("{label}: {view:?} {} lines, {} places", diff.len(), places.len()));
    }
    let addresses: HashSet<u64> = places.iter().map(|place| place.address).collect();
    if addresses.len() != places.len() {
        problems.push(format!("{label}: {view:?} shows two lines for one instruction"));
    }
    diff.into_iter()
        .map(|line| match line {
            DiffLine::Same(text) => text,
            changed => {
                problems.push(format!("{label}: {view:?} differs from itself: {changed:?}"));
                String::new()
            }
        })
        .collect()
}

/// The hash of the lines of one view of a library, how many it shows, and
/// how many of them read as no statement.
#[derive(Clone, Copy)]
struct Sum {
    hash: u64,
    lines: usize,
    raw: usize,
}

/// One library, as the check found it.
struct Library {
    name: String,
    /// The IL and the high IL.
    views: [Sum; 2],
    /// What does not hold of them.
    problems: Vec<String>,
}

/// The hashes of the IL and the high IL of the library at `path`, how many
/// lines each shows, and what does not hold of them.
fn hashes(path: &Path) -> ([Sum; 2], Vec<String>) {
    let data = std::fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let binary = Binary::parse(&data).expect("a fixture library parses");
    let per_function: Vec<([Vec<String>; 2], Vec<String>)> = (0..binary.functions.len())
        .into_par_iter()
        .map(|index| {
            let mut problems = Vec::new();
            let il = lines_of(View::Il, &binary, index, &mut problems);
            let hil = lines_of(View::Hil, &binary, index, &mut problems);
            ([il, hil], problems)
        })
        .collect();
    let mut sums = [Sum { hash: FNV_START, lines: 0, raw: 0 }; 2];
    let mut problems = Vec::new();
    for (index, (views, found)) in per_function.into_iter().enumerate() {
        problems.extend(found);
        let label = binary.functions[index].label();
        for (sum, lines) in sums.iter_mut().zip(views) {
            sum.hash = fnv(sum.hash, label.as_bytes());
            for line in &lines {
                sum.hash = fnv(fnv(sum.hash, b"\n"), line.as_bytes());
                let tree = parse::line(line);
                if matches!(tree, Line::Raw(_)) {
                    sum.raw += 1;
                } else if tree.to_string() != *line {
                    problems.push(format!("{label}: `{line}` prints as `{tree}`"));
                }
            }
            sum.hash = fnv(sum.hash, b"\n\n");
            sum.lines += lines.len();
        }
    }
    (sums, problems)
}

#[test]
fn the_text_of_each_view_is_locked_and_each_function_reads_as_itself() {
    let libraries: Vec<Library> = libraries()
        .into_par_iter()
        .map(|(name, path)| {
            let (views, problems) = hashes(&path);
            Library { name, views, problems }
        })
        .collect();
    let mut table = String::from(
        "library                              il lines  il hash           hil lines  hil hash\n",
    );
    let mut trees =
        String::from("library                              il raw lines  hil raw lines\n");
    let mut problems = Vec::new();
    for Library { name, views: [il, hil], problems: found } in libraries {
        writeln!(trees, "{name:36} {:12}  {:13}", il.raw, hil.raw).expect("a string takes text");
        writeln!(
            table,
            "{name:36} {:8}  {:016x}  {:9}  {:016x}",
            il.lines, il.hash, hil.lines, hil.hash
        )
        .expect("a string takes text");
        problems.extend(found.into_iter().map(|problem| format!("{name}: {problem}")));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    insta::assert_snapshot!("hil_text", table);
    insta::assert_snapshot!("hil_tree", trees);
}
