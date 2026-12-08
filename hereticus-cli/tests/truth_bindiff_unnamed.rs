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

/// BinExport stops on some programs of Ghidra, and BinDiff 8 on some
/// exports, as `truth_bindiff.rs` says. Such a build has no rows.
#[test]
fn the_builds_where_bindiff_fails_with_no_names_are_locked() {
    let errors = rivals::rival_errors(BINDIFF);
    let builds: Vec<&str> = errors
        .iter()
        .map(|error| error.split_once(':').map_or(error.as_str(), |(build, _)| build))
        .collect();
    insta::assert_snapshot!(builds.join("\n"), @"
    zlib-mips-O2
    zlib-mips-gcc-O2
    zlib-mipsel-O2
    zlib-mipsel-gcc-O2
    lua-mips-O2
    lua-mips-gcc-O2
    lua-mipsel-O2
    lua-mipsel-gcc-O2
    tinyxml2-mips-O2
    tinyxml2-mips-gcc-O2
    tinyxml2-mipsel-O2
    tinyxml2-mipsel-gcc-O2
    smallvec-mips-O2
    smallvec-mipsel-O2
    tinyxml2-x86_64-O2
    ");
}
