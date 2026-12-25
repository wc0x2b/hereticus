//! How the functions of a set of binaries came out of the check of the high
//! IL, as a table that a snapshot locks.

use std::collections::BTreeMap;
use std::fmt::Write;

use hereticus::view::meaning::{Program, Setup, Verdict, check};

/// How the functions of one build came out: how many agree on all
/// inputs, how many differ on one, how many stop on one before they differ,
/// and how many have registers that the check does not know.
#[derive(Debug, Default)]
pub struct Counts {
    agree: usize,
    differ: usize,
    undecided: usize,
    unknown_registers: usize,
}

impl Counts {
    pub fn add(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Agree => self.agree += 1,
            Outcome::Differ => self.differ += 1,
            Outcome::Undecided => self.undecided += 1,
            Outcome::UnknownRegisters => self.unknown_registers += 1,
        }
    }
}

/// How the check of one function came out.
#[derive(Clone, Copy)]
pub enum Outcome {
    Agree,
    Differ,
    Undecided,
    UnknownRegisters,
}

/// How many inputs each function runs on.
const SEEDS: u64 = 32;

/// How the views `il` and `hil` of a function compare over all seeds.
pub fn outcome_of(il: &Program, hil: &Program, setup: Setup) -> Outcome {
    let verdicts: Vec<Verdict> = (0..SEEDS).map(|seed| check(il, hil, setup, seed)).collect();
    if verdicts.iter().any(|verdict| matches!(verdict, Verdict::Differ { .. })) {
        Outcome::Differ
    } else if verdicts.iter().all(|verdict| *verdict == Verdict::Agree) {
        Outcome::Agree
    } else {
        Outcome::Undecided
    }
}

pub fn table(by_arch: &BTreeMap<String, Counts>) -> String {
    let mut table =
        String::from("build               agree  differ  undecided  unknown registers\n");
    for (arch, counts) in by_arch {
        let Counts { agree, differ, undecided, unknown_registers } = counts;
        writeln!(table, "{arch:18} {agree:6} {differ:7} {undecided:10} {unknown_registers:18}")
            .expect("a string takes text");
    }
    table
}
