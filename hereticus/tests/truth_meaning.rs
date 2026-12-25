//! The high IL of each function of the binaries of the published fixes in
//! `real-life-reports/`, run against its IL: see `hereticus_view::meaning`.
//! The compilers of the vendors make code that the backports do not hold, as
//! a table of branches. The counts are locked, one row for each source. The
//! Apple binaries are left out: they are Mach-O of up to 50 MB, and most of
//! their functions sign pointers through operations that stop the check.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;

use hereticus::obj::Binary;
use hereticus::view::meaning::{Inputs, Setup};
use rayon::prelude::*;

#[path = "common/meaning.rs"]
mod common;
#[path = "common/meaning_counts.rs"]
mod counts;

use counts::{Counts, Outcome, outcome_of, table};

/// The source of the binary at `path`, as `ubuntu/nginx`.
fn source_of(path: &str) -> String {
    let path = path.strip_prefix("hereticus-").unwrap_or(path);
    let parts = if path.starts_with("ubuntu/") { 2 } else { 1 };
    path.split('/').take(parts).collect::<Vec<_>>().join("/")
}

#[test]
fn the_high_il_of_the_published_binaries_computes_what_the_il_computes() {
    let mut by_source: BTreeMap<String, Counts> = BTreeMap::new();
    let elves = common::published_binaries()
        .into_iter()
        .map(|(name, path)| (source_of(&name), path))
        .filter(|(source, _)| !source.starts_with("apple"));
    for (source, path) in elves {
        let data = std::fs::read(&path)
            .unwrap_or_else(|err| panic!("{}: {err}, run `just truth` first", path.display()));
        let binary = Binary::parse(&data).expect("a published binary parses");
        let outcomes: Vec<Outcome> = binary
            .functions
            .par_iter()
            .map(|function| match common::views(&binary, function) {
                Some(common::Views { il, hil, returns }) => {
                    outcome_of(&il, &hil, Setup { inputs: Inputs::Any, returns })
                }
                None => Outcome::UnknownRegisters,
            })
            .collect();
        let counts = by_source.entry(source).or_default();
        outcomes.into_iter().for_each(|outcome| counts.add(outcome));
    }
    insta::assert_snapshot!(table(&by_source));
}
