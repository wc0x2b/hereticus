//! Scratch: check that the high IL of each function computes what its IL
//! computes, on the backports built by GCC at -O2 for each architecture,
//! and count the verdicts. `INPUTS=32` gives sign-extended 32-bit inputs;
//! `ARCH=mips` keeps one architecture and prints its differences, and
//! `AGREE=1` prints each function that agrees too, to compare two runs.
//! `LEVEL=Os` reads the builds at another level, as `-O1`, `-O3` or `-Os`.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, HashMap};

use hereticus::matching::decode_shown;
use hereticus::obj::Binary;
use hereticus::view::meaning::{Inputs, Program, Returns, Setup, Verdict, check};
use hereticus::view::{Context, call_facts};
use rayon::prelude::*;

const SEEDS: u64 = 32;

fn inputs() -> Inputs {
    match std::env::var("INPUTS").as_deref() {
        Ok("32") => Inputs::SignExtended32,
        _ => Inputs::Any,
    }
}

/// Each library, with the architecture it is built for.
fn libraries() -> Vec<(String, String)> {
    let wanted = std::env::var("ARCH").ok();
    let level = format!("-{}", std::env::var("LEVEL").unwrap_or_else(|_| "O2".to_string()));
    let gcc = format!("-gcc{level}");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/backports");
    let mut found = Vec::new();
    for project in std::fs::read_dir(&root).unwrap().flatten() {
        let Ok(builds) = std::fs::read_dir(project.path()) else { continue };
        for build in builds.flatten() {
            let name = build.file_name().to_string_lossy().to_string();
            if !name.ends_with(&level) {
                continue;
            }
            // GCC builds by default; `ARCH` names a build, as `mips-O2`, or
            // the architecture of a GCC build, as `mips`.
            let arch = name.strip_suffix(&gcc).unwrap_or(&name);
            let path = build.path().join("lib.so");
            let picked = match wanted.as_deref() {
                Some(wanted) => wanted == arch || wanted == name,
                None => name.ends_with(&gcc),
            };
            if path.exists() && picked {
                found.push((arch.to_string(), path.display().to_string()));
            }
        }
    }
    found.sort();
    found
}

/// The verdict of one function: the first difference, else the first stop.
enum Outcome {
    Agree,
    Differ(String),
    Undecided(String),
    NoRegisters,
}

fn main() {
    let detail = std::env::var("ARCH").is_ok();
    let mut by_arch: BTreeMap<String, [usize; 4]> = BTreeMap::new();
    let mut stops: HashMap<String, usize> = HashMap::new();
    let mut unknown: HashMap<String, usize> = HashMap::new();
    let mut differences = Vec::new();
    for (arch, path) in libraries() {
        let binary = Binary::parse(&std::fs::read(&path).unwrap()).unwrap();
        let calls = binary.calls.get_or_init(|| call_facts(&binary));
        let context = Context {
            links: &binary.links,
            space: &binary.addresses,
            functions: &binary.functions,
            paired: None,
            abi: binary.abi,
            calls: Some(calls),
        };
        let results: Vec<(String, Outcome, Vec<String>)> = binary
            .functions
            .par_iter()
            .map(|function| {
                let isa = binary.isa_of(function).arch();
                // The checker reads the instructions that the views show, with each
                // word of a literal pool or a table as data.
                let insns = decode_shown(isa, function, Some(&binary));
                let name = format!("{path}: {}", function.name);
                let (Some(il), Some(hil)) = (
                    Program::il(isa, &function.code, &insns, Some(context)),
                    Program::hil(isa, &function.code, &insns, Some(context)),
                ) else {
                    return (name, Outcome::NoRegisters, Vec::new());
                };
                let returns = match calls.unread_results.contains(&function.address) {
                    true => Returns::Nothing,
                    false => Returns::Value,
                };
                let setup = Setup { inputs: inputs(), returns };
                let texts: Vec<String> =
                    il.unknown_texts().chain(hil.unknown_texts()).map(str::to_string).collect();
                let verdicts: Vec<Verdict> =
                    (0..SEEDS).map(|seed| check(&il, &hil, setup, seed)).collect();
                let outcome = if let Some(Verdict::Differ { il, hil }) =
                    verdicts.iter().find(|verdict| matches!(verdict, Verdict::Differ { .. }))
                {
                    Outcome::Differ(format!(
                        "IL `{}` {:?}\n    HIL `{}` {:?}",
                        il.line, il.event, hil.line, hil.event
                    ))
                } else if let Some(Verdict::Undecided { view, line, stop }) =
                    verdicts.iter().find(|verdict| matches!(verdict, Verdict::Undecided { .. }))
                {
                    Outcome::Undecided(format!("{view:?} {stop:?} `{line}`"))
                } else {
                    Outcome::Agree
                };
                (name, outcome, texts)
            })
            .collect();
        let counts = by_arch.entry(arch).or_default();
        for (name, outcome, texts) in results {
            for text in texts {
                *unknown.entry(text).or_default() += 1;
            }
            match outcome {
                Outcome::Agree => {
                    counts[0] += 1;
                    if std::env::var_os("AGREE").is_some() {
                        println!("agrees {name}");
                    }
                }
                Outcome::Differ(text) => {
                    counts[1] += 1;
                    differences.push(format!("{name}\n    {text}"));
                }
                Outcome::Undecided(text) => {
                    counts[2] += 1;
                    let kind = text.split(" `").next().unwrap().to_string();
                    *stops.entry(kind).or_default() += 1;
                }
                Outcome::NoRegisters => counts[3] += 1,
            }
        }
    }
    println!("{:16} {:>6} {:>6} {:>9} {:>6}", "arch", "agree", "differ", "undecided", "none");
    for (arch, [agree, differ, undecided, none]) in &by_arch {
        println!("{arch:16} {agree:6} {differ:6} {undecided:9} {none:6}");
    }
    let top = |map: HashMap<String, usize>| {
        let mut sorted: Vec<_> = map.into_iter().collect();
        sorted.sort_by_key(|(text, n)| (core::cmp::Reverse(*n), text.clone()));
        sorted.into_iter().take(15)
    };
    println!("-- stops");
    for (kind, n) in top(stops) {
        println!("{n:6} {kind}");
    }
    println!("-- unknown lines");
    for (text, n) in top(unknown) {
        println!("{n:6} {text}");
    }
    if detail {
        println!("-- differences");
        for difference in differences {
            println!("{difference}");
        }
    }
}
