//! Scratch: check that the high IL of each function computes what its IL
//! computes, on the AArch64 backports or on the binaries named on the
//! command line, and count the verdicts.
use std::collections::HashMap;

use hereticus::obj::Binary;
use hereticus::recovery::arch::decode_all;
use hereticus::view::meaning::{Inputs, Program, Returns, Setup, Verdict, check};
use hereticus::view::{Context, call_facts, hil_statements_in, il_statements_in};
use rayon::prelude::*;

const SEEDS: u64 = 32;

fn inputs() -> Inputs {
    match std::env::var("INPUTS").as_deref() {
        Ok("32") => Inputs::SignExtended32,
        _ => Inputs::Any,
    }
}

fn paths() -> Vec<String> {
    let named: Vec<String> = std::env::args().skip(1).collect();
    if !named.is_empty() {
        return named;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/backports");
    let mut paths: Vec<String> = std::fs::read_dir(&root)
        .unwrap()
        .flatten()
        .map(|entry| entry.path().join("aarch64-gcc-O2/lib.so"))
        .filter(|path| path.exists())
        .map(|path| path.display().to_string())
        .collect();
    paths.sort();
    paths
}

/// The verdict of one function: the first difference, else the first stop.
enum Outcome {
    Agree,
    Differ(String),
    Undecided(String),
}

fn main() {
    let mut outcomes: Vec<(String, Outcome)> = Vec::new();
    let mut unknown: HashMap<String, usize> = HashMap::new();
    for path in paths() {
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
                let (insns, _) = decode_all(isa, &function.code, function.address);
                let il =
                    Program::new(&il_statements_in(isa, &function.code, &insns, Some(context)));
                let hil =
                    Program::new(&hil_statements_in(isa, &function.code, &insns, Some(context)));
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
                (format!("{path}: {}", function.name), outcome, texts)
            })
            .collect();
        for (name, outcome, texts) in results {
            for text in texts {
                *unknown.entry(text).or_default() += 1;
            }
            outcomes.push((name, outcome));
        }
    }
    let count = |want: fn(&Outcome) -> bool| outcomes.iter().filter(|(_, o)| want(o)).count();
    println!(
        "functions {}: agree {}, differ {}, undecided {}",
        outcomes.len(),
        count(|o| matches!(o, Outcome::Agree)),
        count(|o| matches!(o, Outcome::Differ(_))),
        count(|o| matches!(o, Outcome::Undecided(_)))
    );
    let mut stops: HashMap<String, usize> = HashMap::new();
    for (_, outcome) in &outcomes {
        if let Outcome::Undecided(text) = outcome {
            let kind = text.split(" `").next().unwrap().to_string();
            *stops.entry(kind).or_default() += 1;
        }
    }
    let mut stops: Vec<_> = stops.into_iter().collect();
    stops.sort_by_key(|(_, n)| core::cmp::Reverse(*n));
    println!("-- stops");
    for (kind, n) in stops.iter().take(15) {
        println!("{n:6} {kind}");
    }
    let mut unknown: Vec<_> = unknown.into_iter().collect();
    unknown.sort_by_key(|(_, n)| core::cmp::Reverse(*n));
    println!("-- unknown lines");
    for (text, n) in unknown.iter().take(15) {
        println!("{n:6} {text}");
    }
    println!("-- differences");
    for (name, outcome) in &outcomes {
        if let Outcome::Differ(text) = outcome {
            println!("{name}\n    {text}");
        }
    }
}
