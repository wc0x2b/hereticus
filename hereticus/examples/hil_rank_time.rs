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
    for (name, rows) in [
        ("every changed pair", changed.clone()),
        ("pairs that add an instruction", {
            changed.iter().copied().filter(|pair| pair.edits.added > 0).collect()
        }),
    ] {
        for view in [View::Il, View::Hil] {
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
