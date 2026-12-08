//! Check the comparison against BinDiff on the backport pairs.
//!
//! `just rivals-bindiff` exports each stripped pair of
//! `fixtures/rivals/builds.txt` from Ghidra with BinExport, and lets BinDiff
//! pair the two exports. `fixtures/rivals/bindiff.py` counts a pair as
//! changed when its similarity is below 1. On every build, this tool must
//! report the fix, rank it no lower than BinDiff does, and report no more
//! functions that the fix did not touch. `rivals/mod.rs` says how each report
//! is scored. The snapshot locks the scores of both tools.
//!
//! The BinDiff image builds on the Ghidra image, so `just quick-test` skips
//! this test.

mod rivals;

use rivals::{Contender, Extras, Ranks, Rival, Setup};

const BINDIFF: Contender = Contender { rival: Rival::BinDiff, setup: Setup::Default };

#[test]
fn hereticus_does_no_worse_than_bindiff() {
    let contests = rivals::contests(BINDIFF);
    let losses = rivals::losses(&contests, Ranks::Checked, Extras::Checked);
    assert!(losses.is_empty(), "hereticus does worse than BinDiff:\n{}", losses.join("\n"));
}

#[test]
fn the_scores_against_bindiff_are_locked() {
    let contests = rivals::contests(BINDIFF);
    insta::assert_snapshot!(rivals::table(BINDIFF, &contests));
}

#[test]
fn hereticus_takes_less_time_than_bindiff() {
    let contests = rivals::contests(BINDIFF);
    let table = rivals::times(BINDIFF, &contests);
    println!("{table}");
    let ours: f64 = contests.iter().map(|contest| contest.hereticus_seconds).sum();
    let theirs: f64 = contests.iter().map(|contest| contest.rival_seconds).sum();
    assert!(ours < theirs, "hereticus took longer than BinDiff:\n{table}");
}
