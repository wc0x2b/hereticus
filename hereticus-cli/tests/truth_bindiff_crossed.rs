//! Check the comparison against BinDiff on backport pairs built two ways.
//!
//! As `rivals_radare2_crossed.rs`, with BinDiff, as `just rivals-bindiff`
//! runs it on `fixtures/rivals/crossed-builds.txt`.
//!
//! The BinDiff image builds on the Ghidra image, so `just quick-test` skips
//! this test.

mod rivals;

use rivals::{Contender, Rival, Setup};

const BINDIFF: Contender = Contender { rival: Rival::BinDiff, setup: Setup::Crossed };

#[test]
fn hereticus_finds_each_fix_across_builds() {
    let contests = rivals::contests(BINDIFF);
    let misses = rivals::misses(&contests);
    assert!(misses.is_empty(), "{}", misses.join("\n"));
}

#[test]
fn the_scores_against_bindiff_across_builds_are_locked() {
    let contests = rivals::contests(BINDIFF);
    insta::assert_snapshot!(rivals::table(BINDIFF, &contests));
}
