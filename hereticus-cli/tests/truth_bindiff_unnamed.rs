//! Check the comparison against BinDiff on backport pairs with no names.
//!
//! As `truth_ghidra_unnamed.rs`, with BinDiff, as `just rivals-bindiff`
//! runs it on the copies that `fixtures/rivals/unname.py` writes. With no
//! names, BinDiff pairs no function by its name.
//!
//! The BinDiff image builds on the Ghidra image, so `just quick-test` skips
//! this test.

mod rivals;

use rivals::{Contender, Extras, Ranks, Rival, Setup};

const BINDIFF: Contender = Contender { rival: Rival::BinDiff, setup: Setup::Unnamed };

#[test]
fn hereticus_does_no_worse_than_bindiff_with_no_names() {
    let contests = rivals::contests(BINDIFF);
    let losses = rivals::losses(&contests, Ranks::Locked, Extras::Checked);
    assert!(losses.is_empty(), "hereticus does worse than BinDiff:\n{}", losses.join("\n"));
}

#[test]
fn the_scores_against_bindiff_with_no_names_are_locked() {
    let contests = rivals::contests(BINDIFF);
    insta::assert_snapshot!(rivals::table(BINDIFF, &contests));
}
