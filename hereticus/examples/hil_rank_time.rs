//! Scratch: time the diff of the high IL of each changed pair of two
//! kernels, on every core, as a sort of the report by the high IL needs.
//!
//! `cargo run --release --example hil_rank_time -p hereticus -- BEFORE AFTER`
//! reads two raw ARM kernels linked at 0xc0208000.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::time::Instant;

use hereticus::matching::{Changed, Options, View, diff_with, instruction_diff_in};
use hereticus::obj::{Binary, Isa};
use rayon::prelude::*;

/// Report whether a pair added and removed no call and no conditional
/// branch: only then can its high IL read the same.
fn no_flow(pair: &hereticus::matching::Match) -> bool {
    let kinds = pair.kinds;
    kinds.calls_added + kinds.calls_removed + kinds.branches_added + kinds.branches_removed == 0
}

fn main() {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    let read = |path: &str| {
        let data = std::fs::read(path).expect("the kernel");
        Binary::parse_raw(&data, 0xc020_8000, Isa::Arm32).expect("the kernel reads")
    };
    let (before, after) = (read(&paths[0]), read(&paths[1]));
    let start = Instant::now();
    let diff = diff_with(&before, &after, Options::default());
    println!("compare: {:?}", start.elapsed());
    let changed: Vec<_> = diff.matched.iter().filter(|pair| pair.changed != Changed::No).collect();
    let paired = diff.paired_labels(&before, &after);
    let start = Instant::now();
    rayon::join(
        || before.calls.get_or_init(|| hereticus::view::call_facts(&before)),
        || after.calls.get_or_init(|| hereticus::view::call_facts(&after)),
    );
    println!("call facts of both, at once: {:?}", start.elapsed());
    for (name, rows) in [
        ("every changed pair", changed.clone()),
        ("pairs that add an instruction", {
            changed.iter().copied().filter(|pair| pair.edits.added > 0).collect()
        }),
        ("pairs that add or remove no call or branch", {
            changed.iter().copied().filter(|pair| no_flow(pair)).collect()
        }),
        ("either", {
            changed.iter().copied().filter(|pair| no_flow(pair) || pair.edits.added > 0).collect()
        }),
    ] {
        for view in [View::Hil] {
            let start = Instant::now();
            let mut times: Vec<(u128, usize)> = rows
                .par_iter()
                .map(|pair| {
                    let start = Instant::now();
                    let lines = instruction_diff_in(
                        view,
                        Some(&paired),
                        &before,
                        pair.before,
                        &after,
                        pair.after,
                    );
                    (start.elapsed().as_millis(), lines.len())
                })
                .collect();
            if std::env::var_os("BUCKETS").is_some() {
                let mut buckets = std::collections::BTreeMap::<usize, (usize, u128)>::new();
                for &(ms, lines) in &times {
                    let bucket = lines.next_power_of_two();
                    let entry = buckets.entry(bucket).or_default();
                    entry.0 += 1;
                    entry.1 += ms;
                }
                for (bucket, (count, ms)) in buckets {
                    println!("  lines <= {bucket:>6}: {count:>5} pairs, {ms:>6} ms in sum");
                }
            }
            times.sort_unstable();
            let slowest = times.last().copied().unwrap_or_default();
            println!(
                "{name} ({}), {view:?}: {:?} on every core; slowest {} ms for {} lines",
                rows.len(),
                start.elapsed(),
                slowest.0,
                slowest.1
            );
        }
    }
}
