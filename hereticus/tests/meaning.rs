//! The high IL of each function of the C and C++ backports built at -O1,
//! -O2, -O3 and -Os, by GCC (`<arch>-gcc-O2`) and by Clang (`<arch>-O2`), run against its IL:
//! see `hereticus_view::meaning`. The counts of each build are locked, so a
//! fix of a fold shows as more functions that agree, and a new wrong fold
//! as more that differ.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::path::Path;

use hereticus::obj::Binary;
use hereticus::view::meaning::{Inputs, Setup};
use rayon::prelude::*;
use rstest::rstest;

#[path = "common/meaning.rs"]
mod common;
#[path = "common/meaning_counts.rs"]
mod counts;

use counts::{Counts, Outcome, outcome_of, table};

/// The projects of the backports in C and C++, which GCC builds.
const PROJECTS: [&str; 3] = ["lua", "tinyxml2", "zlib"];

/// Each library of the backports built at `level`, as `-O2`, by the name of
/// its build.
fn libraries(level: &str) -> Vec<(String, std::path::PathBuf)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/backports");
    let mut found = Vec::new();
    for project in PROJECTS {
        for variant in ["before", "after"] {
            let dir = root.join(format!("{project}-{variant}"));
            let builds = std::fs::read_dir(&dir).unwrap_or_else(|err| {
                panic!("{}: {err}, run `just backports` first", dir.display())
            });
            for build in builds.flatten() {
                let name = build.file_name().to_string_lossy().to_string();
                let path = build.path().join("lib.so");
                if name.ends_with(level) && path.exists() {
                    found.push((name, path));
                }
            }
        }
    }
    found.sort();
    found
}

/// The kinds of inputs, each with the name of its snapshot.
const INPUTS: [(Inputs, &str); 2] =
    [(Inputs::Any, "any"), (Inputs::SignExtended32, "sign_extended_32")];

/// The counts of the builds at `level`, one table for each of [`INPUTS`].
/// The views of a function take as long to make as many runs of them, so
/// all kinds of inputs run on the same views.
fn tables(level: &str) -> [String; INPUTS.len()] {
    let mut by_arch: [BTreeMap<String, Counts>; INPUTS.len()] = Default::default();
    for (arch, path) in libraries(level) {
        let data = std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let binary = Binary::parse(&data).expect("a fixture library parses");
        let outcomes: Vec<[Outcome; INPUTS.len()]> = binary
            .functions
            .par_iter()
            .map(|function| {
                let Some(common::Views { il, hil, returns }) = common::views(&binary, function)
                else {
                    return [Outcome::UnknownRegisters; INPUTS.len()];
                };
                INPUTS.map(|(inputs, _)| outcome_of(&il, &hil, Setup { inputs, returns }))
            })
            .collect();
        for (kind, by_arch) in by_arch.iter_mut().enumerate() {
            let counts = by_arch.entry(arch.clone()).or_default();
            outcomes.iter().for_each(|outcome| counts.add(outcome[kind]));
        }
    }
    by_arch.map(|by_arch| table(&by_arch))
}

fn assert_counts(level: &str) {
    for ((_, name), table) in INPUTS.into_iter().zip(tables(level)) {
        insta::assert_snapshot!(format!("meaning_{name}{level}"), table);
    }
}

#[test]
fn the_high_il_of_the_backports_computes_what_the_il_computes() {
    assert_counts("-O2");
}

#[rstest]
fn slow_the_high_il_computes_what_the_il_computes_at_each_level(
    #[values("-O1", "-O3", "-Os")] level: &str,
) {
    assert_counts(level);
}
