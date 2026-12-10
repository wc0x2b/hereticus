//! Check the comparison against BinDiff on the backport pairs.
//!
//! `just rivals-bindiff` exports each stripped pair of
//! `fixtures/rivals/builds.txt` from Ghidra with BinExport, and lets BinDiff
//! pair the two exports. `fixtures/rivals/bindiff.py` counts a pair as
//! changed when its similarity is below 1. On every build, this tool must
//! report the fix, and report no more functions that the fix did not touch.
//! The snapshot locks the ranks, as BinDiff ranks some fixes higher. `rivals/mod.rs` says how each report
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
    // BinDiff shows the Lua fix earlier on each build by clang at -O2: it
    // scores `luaZ_init`, which changed one instruction, as less alike than
    // `luaZ_read` and `luaZ_lookahead`, which changed more.
    let losses = rivals::losses(&contests, Ranks::Locked, Extras::Checked);
    assert!(losses.is_empty(), "hereticus does worse than BinDiff:\n{}", losses.join("\n"));
}

#[test]
fn the_scores_against_bindiff_are_locked() {
    let contests = rivals::contests(BINDIFF);
    insta::assert_snapshot!(rivals::table(BINDIFF, &contests));
}

/// BinExport stops on some programs of Ghidra, and BinDiff 8 on some
/// exports. Neither gives a report then, so BinDiff finds no fix there.
/// `fixtures/rivals/bindiff.py` keeps each error. BinExport throws in
/// `buildFlowGraphs`, where a basic block has no index. BinDiff stops with
/// "couldn't find call graph node for flow graph 00000000" or "flow graph
/// already attached". All but one are MIPS builds.
#[test]
fn the_builds_where_bindiff_fails_are_locked() {
    let errors = rivals::rival_errors(BINDIFF);
    let builds: Vec<&str> = errors
        .iter()
        .map(|error| error.split_once(':').map_or(error.as_str(), |(build, _)| build))
        .collect();
    insta::assert_snapshot!(builds.join("\n"), @"
    zlib-mips-gcc-O2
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

#[test]
fn hereticus_takes_less_time_than_bindiff() {
    let contests = rivals::contests(BINDIFF);
    let table = rivals::times(BINDIFF, &contests);
    println!("{table}");
    let ours: f64 = contests.iter().map(|contest| contest.hereticus_seconds).sum();
    let theirs: f64 = contests.iter().map(|contest| contest.rival_seconds).sum();
    assert!(ours < theirs, "hereticus took longer than BinDiff:\n{table}");
}
