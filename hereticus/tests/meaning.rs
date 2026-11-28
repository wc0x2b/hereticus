//! The high IL of each AArch64 function of the C and C++ backports, run against its
//! IL: see `hereticus_view::meaning`. The counts are locked, so a fix of a
//! fold shows as more functions that agree, and a new wrong fold as more
//! that differ.

use std::path::Path;

use hereticus::obj::Binary;
use hereticus::recovery::arch::decode_all;
use hereticus::view::meaning::{Inputs, Program, Returns, Setup, Verdict, check};
use hereticus::view::{Context, call_facts, hil_statements_in, il_statements_in};
use rstest::rstest;

/// How many inputs each function runs on.
const SEEDS: u64 = 32;

/// How the functions of the backports came out: how many agree on all
/// inputs, how many differ on one, and how many stop on one before they
/// differ.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    agree: usize,
    differ: usize,
    undecided: usize,
}

fn counts(inputs: Inputs) -> Counts {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/backports");
    let mut counts = Counts::default();
    for project in ["lua", "tinyxml2", "zlib"] {
        for variant in ["before", "after"] {
            let path = root.join(format!("{project}-{variant}/aarch64-gcc-O2/lib.so"));
            let data = std::fs::read(&path).unwrap_or_else(|err| {
                panic!("{}: {err}, run `just backports` first", path.display())
            });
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
            for function in &binary.functions {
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
                let setup = Setup { inputs, returns };
                let verdicts: Vec<Verdict> =
                    (0..SEEDS).map(|seed| check(&il, &hil, setup, seed)).collect();
                if verdicts.iter().any(|verdict| matches!(verdict, Verdict::Differ { .. })) {
                    counts.differ += 1;
                } else if verdicts.iter().all(|verdict| *verdict == Verdict::Agree) {
                    counts.agree += 1;
                } else {
                    counts.undecided += 1;
                }
            }
        }
    }
    counts
}

#[rstest]
#[case::any(Inputs::Any, Counts { agree: 1228, differ: 346, undecided: 268 })]
#[case::sign_extended_32(Inputs::SignExtended32, Counts { agree: 1398, differ: 116, undecided: 328 })]
fn the_high_il_of_the_backports_computes_what_the_il_computes(
    #[case] inputs: Inputs,
    #[case] locked: Counts,
) {
    assert_eq!(counts(inputs), locked);
}
