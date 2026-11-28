//! The high IL of each function of the C and C++ backports that GCC built
//! at -O2, run against its IL: see `hereticus_view::meaning`. The counts of
//! each architecture are locked, so a fix of a fold shows as more functions
//! that agree, and a new wrong fold as more that differ.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use hereticus::obj::Binary;
use hereticus::recovery::arch::decode_all;
use hereticus::view::meaning::{Inputs, Program, Returns, Setup, Verdict, check};
use hereticus::view::{Context, call_facts};
use rayon::prelude::*;
use rstest::rstest;

/// How many inputs each function runs on.
const SEEDS: u64 = 32;

/// The projects of the backports in C and C++, which GCC builds.
const PROJECTS: [&str; 3] = ["lua", "tinyxml2", "zlib"];

/// How the functions of one architecture came out: how many agree on all
/// inputs, how many differ on one, how many stop on one before they differ,
/// and how many have registers that the check does not know.
#[derive(Debug, Default)]
struct Counts {
    agree: usize,
    differ: usize,
    undecided: usize,
    unknown_registers: usize,
}

/// How the check of one function came out.
enum Outcome {
    Agree,
    Differ,
    Undecided,
    UnknownRegisters,
}

/// Each library of the backports that GCC built at -O2, by architecture.
fn libraries() -> Vec<(String, std::path::PathBuf)> {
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
                if let Some(arch) = name.strip_suffix("-gcc-O2") {
                    found.push((arch.to_string(), build.path().join("lib.so")));
                }
            }
        }
    }
    found.sort();
    found
}

fn table(inputs: Inputs) -> String {
    let mut by_arch: BTreeMap<String, Counts> = BTreeMap::new();
    for (arch, path) in libraries() {
        let data = std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let binary = Binary::parse(&data).expect("a fixture library parses");
        let calls = binary.calls.get_or_init(|| call_facts(&binary));
        let context = Context {
            links: &binary.links,
            space: &binary.addresses,
            functions: &binary.functions,
            paired: None,
            abi: binary.abi,
            calls: Some(calls),
        };
        let outcomes: Vec<Outcome> = binary
            .functions
            .par_iter()
            .map(|function| {
                let isa = binary.isa_of(function).arch();
                let (insns, _) = decode_all(isa, &function.code, function.address);
                let (Some(il), Some(hil)) = (
                    Program::il(isa, &function.code, &insns, Some(context)),
                    Program::hil(isa, &function.code, &insns, Some(context)),
                ) else {
                    return Outcome::UnknownRegisters;
                };
                let returns = match calls.unread_results.contains(&function.address) {
                    true => Returns::Nothing,
                    false => Returns::Value,
                };
                let setup = Setup { inputs, returns };
                let verdicts: Vec<Verdict> =
                    (0..SEEDS).map(|seed| check(&il, &hil, setup, seed)).collect();
                if verdicts.iter().any(|verdict| matches!(verdict, Verdict::Differ { .. })) {
                    Outcome::Differ
                } else if verdicts.iter().all(|verdict| *verdict == Verdict::Agree) {
                    Outcome::Agree
                } else {
                    Outcome::Undecided
                }
            })
            .collect();
        let counts = by_arch.entry(arch).or_default();
        for outcome in outcomes {
            match outcome {
                Outcome::Agree => counts.agree += 1,
                Outcome::Differ => counts.differ += 1,
                Outcome::Undecided => counts.undecided += 1,
                Outcome::UnknownRegisters => counts.unknown_registers += 1,
            }
        }
    }
    let mut table = String::from("arch          agree  differ  undecided  unknown registers\n");
    for (arch, counts) in &by_arch {
        let Counts { agree, differ, undecided, unknown_registers } = counts;
        writeln!(table, "{arch:12} {agree:6} {differ:7} {undecided:10} {unknown_registers:18}")
            .expect("a string takes text");
    }
    table
}

#[rstest]
#[case::any(Inputs::Any, "any")]
#[case::sign_extended_32(Inputs::SignExtended32, "sign_extended_32")]
fn the_high_il_of_the_backports_computes_what_the_il_computes(
    #[case] inputs: Inputs,
    #[case] name: &str,
) {
    insta::assert_snapshot!(format!("meaning_{name}"), table(inputs));
}
