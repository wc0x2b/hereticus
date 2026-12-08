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

/// BinExport stops on some programs of Ghidra, and BinDiff 8 on some
/// exports, as `truth_bindiff.rs` says. Such a build has no rows.
#[test]
fn the_builds_where_bindiff_fails_across_builds_are_locked() {
    let errors = rivals::rival_errors(BINDIFF);
    let builds: Vec<&str> = errors
        .iter()
        .map(|error| error.split_once(':').map_or(error.as_str(), |(build, _)| build))
        .collect();
    insta::assert_snapshot!(builds.join("\n"), @"
    zlib-mips-O2-to-gcc-O2
    lua-mips-O2-to-gcc-O2
    lua-mips-Os-to-O3
    tinyxml2-mips-O2-to-gcc-O2
    tinyxml2-mips-Os-to-O3
    tinyxml2-x86_64-O2-to-gcc-O2
    tinyxml2-x86_64-Os-to-O3
    smallvec-mips-Os-to-O3
    ");
}
