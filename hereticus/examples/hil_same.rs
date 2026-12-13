//! Scratch: count the rows of a report whose high IL is the same on both
//! sides, and tell whether the fix is one of them.
//!
//! `cargo run --release --example hil_same -p hereticus -- BEFORE AFTER [FIX]`
//! names the fix as the report does: its symbol, or `sub_` and its address.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::time::{Duration, Instant};

use hereticus::matching::{
    Changed, DiffLine, Match, Options, View, diff_with, instruction_diff_in,
};
use hereticus::obj::Binary;
use rayon::prelude::*;

/// Report whether the report hides a pair by default, as `is_interesting`
/// of the CLI decides.
fn is_shown(pair: &Match) -> bool {
    let retouched = pair.edits.total() == 0
        && pair.kinds.callees == 0
        && pair.kinds.texts == 0
        && pair.score >= 1.0;
    !matches!(pair.changed, Changed::No | Changed::Data) && !retouched
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let read = |path: &str| {
        let data = std::fs::read(path).expect("the file");
        Binary::parse(&data).expect("the file parses")
    };
    let (before, after) = (read(&args[0]), read(&args[1]));
    let fix = args.get(2);
    let diff = diff_with(&before, &after, Options::default());
    let paired = diff.paired_labels(&before, &after);
    let start = Instant::now();
    rayon::join(
        || before.calls.get_or_init(|| hereticus::view::call_facts(&before)),
        || after.calls.get_or_init(|| hereticus::view::call_facts(&after)),
    );
    println!("call facts of both, at once: {:?}", start.elapsed());
    let shown: Vec<&Match> = diff.matched.iter().filter(|pair| is_shown(pair)).collect();
    let start = Instant::now();
    let timed: Vec<(bool, Duration, usize)> = shown
        .par_iter()
        .map(|pair| {
            let start = Instant::now();
            let lines = instruction_diff_in(
                View::Hil,
                Some(&paired),
                &before,
                pair.before,
                &after,
                pair.after,
            );
            let same = lines.iter().all(|line| matches!(line, DiffLine::Same(_)));
            (same, start.elapsed(), lines.len())
        })
        .collect();
    let same: Vec<bool> = timed.iter().map(|&(same, _, _)| same).collect();
    if let Some((_, slowest, lines)) = timed.iter().max_by_key(|&&(_, time, _)| time) {
        let sum: Duration = timed.iter().map(|&(_, time, _)| time).sum();
        println!("slowest pair {slowest:?} for {lines} lines; {sum:?} in sum over the pairs");
    }
    let elapsed = start.elapsed();
    let is_fix = |pair: &Match| {
        let function = &before.functions[pair.before];
        fix.is_some_and(|fix| match fix.strip_prefix("sub_") {
            Some(hex) => u64::from_str_radix(hex, 16).is_ok_and(|a| a == function.address & !1),
            None => function.name == *fix,
        })
    };
    let fix_same = shown.iter().zip(&same).find(|(pair, _)| is_fix(pair)).map(|(_, &same)| same);
    println!(
        "{} rows, {} with the same high IL, fix same: {}, high IL took {elapsed:?}",
        shown.len(),
        same.iter().filter(|&&same| same).count(),
        fix_same.map_or("not shown".to_owned(), |same| same.to_string()),
    );
}
