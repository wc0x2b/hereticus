//! Measure the matching and the ranking on the backport fixtures.
//!
//! Matching: the pairs of stripped builds, checked against the symbols, as
//! `tests/cross_build.rs` counts them. Ranking: where the first function of
//! the upstream fix sits among the changed rows, in the order the library
//! ranks them.
//!
//! Run with `cargo run --release --example research_bench -p hereticus`.
//! `--cves` ranks published fixes, `--ubuntu` measures Ubuntu security
//! updates, `--assemblage` measures the versions of Assemblage-DeepHistory,
//! and `--kernels` checks the pairs of the OpenWrt kernels against their
//! symbols.

/// See `ALLOCATOR` in `hereticus-cli/src/main.rs`.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use hereticus::matching::{
    Changed, Diff, DiffLine, Match, Options, UseNames, View, diff_with, instruction_diff_in,
};
use hereticus::obj::Binary;

const ARCHES: &[&str] = &["arm", "thumb", "aarch64", "mips", "mipsel"];
const LEVELS: &[(&str, &str)] = &[
    ("O2", "O2"),
    ("O1", "O2"),
    ("O2", "O3"),
    ("O2", "Os"),
    ("O3", "Os"),
    ("gcc-O2", "gcc-Os"),
    ("O2", "gcc-O2"),
];

fn backports() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/backports")
}

fn read(project: &str, variant: &str, arch: &str, level: &str, file: &str) -> Binary {
    let path = backports().join(format!("{project}-{variant}/{arch}-{level}/{file}"));
    let data = std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    Binary::parse(&data).expect("a fixture library must parse")
}

fn function_name(symbol: &str) -> &str {
    // GCC names a local function `.lto_priv.N` where it built with LTO,
    // as Ubuntu does for arm64 and not for armhf.
    [".isra.", ".constprop.", ".part.", ".cold", ".lto_priv."]
        .iter()
        .filter_map(|suffix| symbol.find(suffix))
        .min()
        .map_or(symbol, |end| &symbol[..end])
}

fn names_over(symbols: &Binary, range: core::ops::Range<u64>) -> BTreeSet<String> {
    symbols
        .functions
        .iter()
        .filter(|symbol| {
            symbol.address < range.end && symbol.address + symbol.code.len() as u64 > range.start
        })
        .map(|symbol| function_name(&symbol.name).to_owned())
        .collect()
}

fn is_fix(project: &str, name: &str) -> bool {
    match project {
        "zlib" => name == "inflate",
        "lua" => name == "luaZ_fill" || name == "luaZ_init",
        "tinyxml2" => name == "_ZN8tinyxml27XMLNode9ParseDeepEPcPNS_7StrPairEPi",
        "smallvec" => name.contains("E11insert_many"),
        _ => unreachable!(),
    }
}

#[derive(Default)]
struct Totals {
    right: usize,
    wrong: usize,
    gone: usize,
    new: usize,
    /// Sum over the comparisons of the rank of the fix, from 1.
    rank_sum: usize,
    top1: usize,
    top5: usize,
    /// Comparisons where no changed row holds the fix.
    missed: usize,
    /// Comparisons that [`Totals::missed`] counts, where a function of the
    /// fix gone or new names a function of the fix as in its place.
    found_in_place: usize,
    /// Hints of a place, `NearMiss::in_place`, right and wrong by the
    /// symbols.
    places_right: usize,
    places_wrong: usize,
    cases: usize,
    /// For each order of [`ORDERS`]: the rank sum, top 1 and top 5.
    orders: Vec<(usize, usize, usize, f64)>,
    /// The changed rows, and those whose high IL is the same on both sides.
    rows: usize,
    hil_same_rows: usize,
    /// Comparisons where a row holds the fix, but each such row has the
    /// same high IL on both sides: a filter by the high IL hides the fix.
    fix_hidden_by_hil: usize,
}

fn measure(project: &str, arch: &str, first: &str, second: &str, totals: &mut Totals) {
    let symbols = [
        read(project, "before", arch, first, "lib.so"),
        read(project, "after", arch, second, "lib.so"),
    ];
    let stripped = [
        read(project, "before", arch, first, "lib-stripped.so"),
        read(project, "after", arch, second, "lib-stripped.so"),
    ];
    let diff: Diff = diff_with(
        &stripped[0],
        &stripped[1],
        Options { use_names: UseNames::No, ..Default::default() },
    );
    let names = |side: usize, index: usize| {
        let function = &stripped[side].functions[index];
        names_over(&symbols[side], function.address..function.address + function.code.len() as u64)
    };
    totals.gone += diff.removed.len();
    totals.new += diff.added.len();
    for pair in &diff.matched {
        let (left, right) = (names(0, pair.before), names(1, pair.after));
        if left.is_empty() || right.is_empty() {
            continue;
        }
        if left.is_disjoint(&right) {
            totals.wrong += 1;
            if std::env::var_os("BENCH_WHERE").is_some() {
                let truth =
                    (0..stripped[1].functions.len()).find(|&y| !names(1, y).is_disjoint(&left));
                let state = match truth {
                    None => "absent",
                    Some(y) if diff.added.contains(&y) => "free",
                    Some(y) => match diff.matched.iter().find(|p| p.after == y) {
                        Some(p) if !names(0, p.before).is_disjoint(&names(1, y)) => "paired-right",
                        Some(_) => "paired-wrong",
                        None => "?",
                    },
                };
                let body = |side: usize, index: usize| {
                    let binary = &stripped[side];
                    let function = &binary.functions[index];
                    let arch = binary.isa_of(function).arch();
                    let (insns, _) = hereticus::recovery::arch::decode_all(
                        arch,
                        &function.code,
                        function.address,
                    );
                    hereticus::norm::normalize_body_in(
                        arch,
                        &function.code,
                        &insns,
                        &binary.addresses,
                    )
                };
                let x = body(0, pair.before);
                let wrong = hereticus::matching::similarity(&x, &body(1, pair.after));
                let right =
                    truth.map_or(-1.0, |y| hereticus::matching::similarity(&x, &body(1, y)));
                println!(
                    "WHERE {:?} {state} wrong {wrong:.2} truth {right:.2} len {}",
                    pair.confidence,
                    x.len()
                );
            }
            if std::env::var_os("BENCH_WRONG").is_some() {
                println!(
                    "WRONG {:?} {:.2} {:?} {left:?} {right:?}",
                    pair.confidence, pair.score, pair.changed
                );
            }
        } else {
            totals.right += 1;
        }
    }

    totals.cases += 1;
    let ranked = rows(&diff);
    let is_fix_row = |pair: &Match| {
        names(1, pair.after).iter().any(|name| is_fix(project, name))
            || names(0, pair.before).iter().any(|name| is_fix(project, name))
    };
    let rank = ranked.iter().position(|pair| is_fix_row(pair));
    match rank {
        Some(rank) => {
            totals.rank_sum += rank + 1;
            totals.top1 += usize::from(rank == 0);
            totals.top5 += usize::from(rank < 5);
        }
        None => totals.missed += 1,
    }

    // The hints of a place, on the rows of functions gone and new.
    let hints = diff
        .near_misses
        .iter()
        .filter_map(|miss| Some((miss.unmatched, miss.in_place?)))
        .chain(
            diff.added_near_misses.iter().filter_map(|miss| Some((miss.in_place?, miss.unmatched))),
        )
        .collect::<BTreeSet<_>>();
    let mut fix_in_place = false;
    for &(x, y) in &hints {
        let (left, right) = (names(0, x), names(1, y));
        if left.is_empty() || right.is_empty() {
            continue;
        }
        if left.is_disjoint(&right) {
            totals.places_wrong += 1;
        } else {
            totals.places_right += 1;
        }
        let holds_fix = |side: &BTreeSet<String>| side.iter().any(|name| is_fix(project, name));
        fix_in_place |= holds_fix(&left) && holds_fix(&right);
    }
    totals.found_in_place += usize::from(rank.is_none() && fix_in_place);

    // Each other order, over the same rows.
    let features = features_of(&ranked, &stripped, &diff);
    count_hil_same(&ranked, &features, is_fix_row, totals);
    if totals.orders.is_empty() {
        totals.orders = vec![(0, 0, 0, 0.0); ORDERS.len()];
    }
    for (slot, (_, order)) in ORDERS.iter().enumerate() {
        let mut keyed: Vec<(f64, usize)> =
            features.iter().enumerate().map(|(row, f)| (order(f), row)).collect();
        keyed.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap().then(a.1.cmp(&b.1)));
        if let Some(rank) = keyed.iter().position(|&(_, row)| is_fix_row(ranked[row])) {
            totals.orders[slot].0 += rank + 1;
            totals.orders[slot].1 += usize::from(rank == 0);
            totals.orders[slot].2 += usize::from(rank < 5);
            totals.orders[slot].3 += 1.0 / (rank + 1) as f64;
            // `BENCH_ORDERS=added,a+5exit` prints the rank of each case
            // under those orders.
            let name = ORDERS[slot].0;
            if std::env::var("BENCH_ORDERS").is_ok_and(|names| names.split(',').any(|n| n == name))
            {
                println!("{project:9} {arch:8} {first:7} {second:7} {name}={}", rank + 1);
            }
        }
    }
    if std::env::var_os("BENCH_VERBOSE").is_some() {
        println!(
            "{project:9} {arch:8} {first:7} {second:7} rank {:>5} of {}",
            rank.map_or("-".to_owned(), |rank| (rank + 1).to_string()),
            ranked.len()
        );
    }
}

/// What an order may read of one row.
struct Features {
    edits: hereticus::matching::Edits,
    /// The same instructions in another order: `Changed::Reordered`.
    reordered: bool,
    /// The edit touched a branch, a call or a jump.
    control_flow: bool,
    score: f64,
    /// See `Match::rarity`.
    rarity: f64,
    /// IDF of each instruction added, summed, by bag.
    idf_added: f64,
    /// One minus the cosine of the added instructions, as a vector of
    /// counts, against the sum of all the rows' vectors.
    outlier: f64,
    /// BM25 of the added instructions at k1 = 0.5, 1.2 and 3: each distinct
    /// instruction counts its IDF times a count that saturates.
    bm25: [f64; 3],
    /// Conditional branches added, by bag.
    added_branches: usize,
    /// Calls added, by bag.
    added_calls: usize,
    /// Jumps and returns added, by bag.
    added_returns: usize,
    /// Calls kept in place that reach another function, and texts that
    /// differ: see `EditKinds::callees` and `EditKinds::texts`.
    referents: usize,
    /// See `Match::bounded_calls`.
    bounded: usize,
    /// See `Match::early_exits`.
    exits: usize,
    /// The lines of the diff of the high IL that differ.
    hil: HilEdits,
}

/// The lines of the diff of the high IL of a pair, by kind.
#[derive(Clone, Copy, Default)]
struct HilEdits {
    added: usize,
    removed: usize,
    /// Kept in place, with another constant.
    changed: usize,
    /// Runs of lines that differ.
    hunks: usize,
    /// `hereticus::matching::new_lines` of the diff.
    library_new: usize,
    /// The added lines and the removed lines whose shape, with numbers
    /// and register numbers taken out, the other side lacks, by bag.
    new: usize,
    gone: usize,
    /// Every line, the same or not.
    lines: usize,
    /// The sum of the IDF of each line that differs, over the rows of the
    /// comparison, with its numbers taken out.
    idf: f64,
}

impl HilEdits {
    fn of(lines: &[DiffLine]) -> Self {
        let mut edits = Self { lines: lines.len(), ..Self::default() };
        let mut in_hunk = false;
        for line in lines {
            match line {
                DiffLine::Same(_) => {}
                DiffLine::Added(_) => edits.added += 1,
                DiffLine::Removed(_) => edits.removed += 1,
                DiffLine::Changed { .. } => edits.changed += 1,
            }
            let differs = !matches!(line, DiffLine::Same(_));
            edits.hunks += usize::from(differs && !in_hunk);
            in_hunk = differs;
        }
        let shapes = |want: fn(&DiffLine) -> Option<&String>| -> Vec<String> {
            lines.iter().filter_map(want).map(|text| shape(text)).collect()
        };
        let added = shapes(|line| match line {
            DiffLine::Added(text) => Some(text),
            DiffLine::Same(_) | DiffLine::Removed(_) | DiffLine::Changed { .. } => None,
        });
        let removed = shapes(|line| match line {
            DiffLine::Removed(text) => Some(text),
            DiffLine::Same(_) | DiffLine::Added(_) | DiffLine::Changed { .. } => None,
        });
        edits.library_new = hereticus::matching::new_lines(lines);
        let (new, gone) = bag_difference(&removed, &added);
        edits.new = new.len();
        edits.gone = gone.len();
        edits
    }

    /// The hash of each line that differs, with its numbers taken out, so
    /// that a line that only moved a stack slot or a constant counts as
    /// its twin.
    fn tokens(lines: &[DiffLine]) -> Vec<u64> {
        use core::hash::{Hash, Hasher};
        let hash = |sign: char, text: &str| {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            (sign, shape(text)).hash(&mut hasher);
            hasher.finish()
        };
        lines
            .iter()
            .flat_map(|line| match line {
                DiffLine::Same(_) => vec![],
                DiffLine::Added(text) => vec![hash('+', text)],
                DiffLine::Removed(text) => vec![hash('-', text)],
                DiffLine::Changed { after, .. } => vec![hash('~', after)],
            })
            .collect()
    }

    fn total(self) -> usize {
        self.added + self.removed + self.changed
    }

    fn is_same(self) -> bool {
        self.total() == 0
    }
}

/// A line with each number, and so each register number, as `#`.
fn shape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_number = false;
    for c in text.chars() {
        let digit = c.is_ascii_hexdigit() && (in_number || c.is_ascii_digit());
        if digit || (in_number && c == 'x') {
            if !in_number {
                out.push('#');
            }
            in_number = true;
        } else {
            in_number = false;
            out.push(c);
        }
    }
    out
}

/// Count the rows whose high IL is the same on both sides, and whether
/// hiding them hides the fix.
fn count_hil_same<IsFixRow: Fn(&Match) -> bool>(
    rows: &[&Match],
    features: &[Features],
    is_fix_row: IsFixRow,
    totals: &mut Totals,
) {
    totals.rows += rows.len();
    totals.hil_same_rows += features.iter().filter(|f| f.hil.is_same()).count();
    if std::env::var_os("BENCH_PREFILTER").is_some() {
        for (row, f) in rows.iter().zip(features) {
            let k = row.kinds;
            let flow = k.calls_added + k.calls_removed + k.branches_added + k.branches_removed;
            let referents = k.callees + k.texts;
            println!(
                "PREFILTER same {} flow {} referents {} edits {} constants {} lines {}",
                u8::from(f.hil.is_same()),
                flow,
                referents,
                f.edits.added + f.edits.removed + f.edits.edited,
                k.constants,
                f.hil.lines
            );
        }
    }
    if std::env::var_os("BENCH_HIL_SIZES").is_some() {
        for (row, f) in rows.iter().zip(features) {
            let insns = f.edits.added + f.edits.removed + f.edits.edited;
            println!("HILSIZE {} {} {}", u8::from(f.hil.is_same()), f.hil.lines, insns);
            let _ = row;
        }
    }
    let fix_rows: Vec<&Features> =
        rows.iter().zip(features).filter(|(row, _)| is_fix_row(row)).map(|(_, f)| f).collect();
    if !fix_rows.is_empty() && fix_rows.iter().all(|f| f.hil.is_same()) {
        totals.fix_hidden_by_hil += 1;
        if std::env::var_os("BENCH_HIL_HIDDEN").is_some() {
            for (row, f) in rows.iter().zip(features).filter(|(row, _)| is_fix_row(row)) {
                println!(
                    "HIL-SAME fix {:?} {:?} score {:.2} edits {:?}",
                    row.before, row.changed, f.score, f.edits
                );
            }
        }
    }
}

type Order = fn(&Features) -> f64;

fn guards(f: &Features) -> f64 {
    (f.added_branches.min(3) + f.added_returns.min(2) + f.added_calls.min(2)) as f64
}

/// The key of the default order of the report, but for the check before
/// an early exit.
fn default_key(f: &Features) -> f64 {
    let rescheduled = f.reordered && !f.control_flow;
    f.edits.added as f64 + if f.bounded > 0 { 1e5 } else { 0.0 }
        - f.score * 1e-3
        - if rescheduled { 1e6 } else { 0.0 }
}

/// `per_exit` for an edit that adds a check before an early exit, and
/// `narrow` more where it also removes or rewrites at most `slack`
/// instructions.
fn exit_bonus(f: &Features, per_exit: f64, narrow: f64, slack: usize) -> f64 {
    match f.exits {
        0 => 0.0,
        _ if narrows(f, slack) => per_exit + narrow,
        _ => per_exit,
    }
}

/// Report whether an edit adds a conditional branch and removes or
/// rewrites at most `slack` instructions.
fn narrows(f: &Features, slack: usize) -> bool {
    f.added_branches > 0 && f.edits.removed + f.edits.edited <= slack
}

/// The key of the default order, over the lines of the high IL that the
/// edit adds or rewrites in place of the instructions it adds.
fn hil_key(f: &Features) -> f64 {
    let rescheduled = f.reordered && !f.control_flow;
    (f.hil.added + f.hil.changed) as f64 + if f.bounded > 0 { 1e5 } else { 0.0 }
        - f.score * 1e-3
        - if rescheduled { 1e6 } else { 0.0 }
        + exit_bonus(f, 5.0, 0.0, 0)
}

/// `measure` and the rules of the default order around it: a bounded call
/// first, a check before an early exit as five more, and a rescheduled
/// pair or one with the same high IL last.
fn hil_defaults(f: &Features, measure: f64) -> f64 {
    let rescheduled = f.reordered && !f.control_flow;
    measure + if f.bounded > 0 { 1e5 } else { 0.0 } + exit_bonus(f, 5.0, 0.0, 0)
        - f.score * 1e-3
        - if rescheduled { 1e6 } else { 0.0 }
        + hil_same_last(f)
}

/// Rank a row with the same high IL on both sides after every other row.
fn hil_same_last(f: &Features) -> f64 {
    if f.hil.is_same() { -1e7 } else { 0.0 }
}

const ORDERS: &[(&str, Order)] = &[
    // The default of the report: a call turned into its bounded form
    // first, a check before an early exit as five instructions added, and
    // a rescheduled pair last.
    ("added", |f| default_key(f) + exit_bonus(f, 5.0, 0.0, 0)),
    ("added, no exit", default_key),
    ("added, bounded not first", |f| {
        let rescheduled = f.reordered && !f.control_flow;
        f.edits.added as f64 - f.score * 1e-3 - if rescheduled { 1e6 } else { 0.0 }
    }),
    ("added, as before", |f| f.edits.added as f64 - f.score * 1e-3),
    ("a+r", |f| {
        let rescheduled = f.reordered && !f.control_flow;
        (f.edits.added + f.referents) as f64 - f.score * 1e-3 - if rescheduled { 1e6 } else { 0.0 }
    }),
    ("a+2r", |f| {
        let rescheduled = f.reordered && !f.control_flow;
        (f.edits.added + 2 * f.referents) as f64
            - f.score * 1e-3
            - if rescheduled { 1e6 } else { 0.0 }
    }),
    ("a+min(r,2)", |f| {
        let rescheduled = f.reordered && !f.control_flow;
        (f.edits.added + f.referents.min(2)) as f64
            - f.score * 1e-3
            - if rescheduled { 1e6 } else { 0.0 }
    }),
    ("a+5r", |f| {
        let rescheduled = f.reordered && !f.control_flow;
        (f.edits.added + 5 * f.referents) as f64
            - f.score * 1e-3
            - if rescheduled { 1e6 } else { 0.0 }
    }),
    ("added, reordered last", |f| {
        f.edits.added as f64 - f.score * 1e-3 - if f.reordered { 1e6 } else { 0.0 }
    }),
    ("a+0.5idf", |f| f.edits.added as f64 + 0.5 * f.idf_added),
    ("a+1idf", |f| f.edits.added as f64 + f.idf_added),
    ("bm25 k0.5", |f| f.bm25[0]),
    ("bm25 k1.2", |f| f.bm25[1]),
    ("bm25 k3", |f| f.bm25[2]),
    ("a+bm25 k1.2", |f| f.edits.added as f64 + f.bm25[1]),
    ("a*outlier", |f| f.edits.added as f64 * f.outlier),
    ("rarity*outlier", |f| f.rarity * f.outlier),
    ("rarity*(0.5+outlier)", |f| f.rarity * (0.5 + f.outlier)),
    ("a+2bm25 k1.2", |f| f.edits.added as f64 + 2.0 * f.bm25[1]),
    ("rarity", |f| f.rarity),
    ("a+2idf", |f| f.edits.added as f64 + 2.0 * f.idf_added),
    ("idf-added", |f| f.idf_added),
    ("a+1idf+2g", |f| f.edits.added as f64 + f.idf_added + 2.0 * guards(f)),
    ("a+1idf+5g", |f| f.edits.added as f64 + f.idf_added + 5.0 * guards(f)),
    ("a+2g", |f| f.edits.added as f64 + 2.0 * guards(f)),
    ("ln(a+idf)+g", |f| (1.0 + f.edits.added as f64 + f.idf_added).ln() + 0.5 * guards(f)),
    ("ln(a+idf)+.25g", |f| (1.0 + f.edits.added as f64 + f.idf_added).ln() + 0.25 * guards(f)),
    ("added, hil-same last", |f| default_key(f) + exit_bonus(f, 5.0, 0.0, 0) + hil_same_last(f)),
    ("hil a+c", hil_key),
    ("hil a+c, same last", |f| hil_key(f) + hil_same_last(f)),
    ("hil added", |f| f.hil.added as f64 - f.score * 1e-3),
    ("hil total", |f| f.hil.total() as f64 - f.score * 1e-3),
    ("hil a+c, raw", |f| (f.hil.added + f.hil.changed) as f64 - f.score * 1e-3),
    ("a+hil a+c", |f| {
        default_key(f) + exit_bonus(f, 5.0, 0.0, 0) + (f.hil.added + f.hil.changed) as f64
    }),
    ("hil total, defaults", |f| hil_defaults(f, f.hil.total() as f64)),
    ("hil idf", |f| f.hil.idf - f.score * 1e-3),
    ("hil idf, defaults", |f| hil_defaults(f, f.hil.idf)),
    ("hil total/hunks", |f| hil_defaults(f, f.hil.total() as f64 / f.hil.hunks.max(1) as f64)),
    ("hil total, few hunks", |f| hil_defaults(f, f.hil.total() as f64 - 2.0 * f.hil.hunks as f64)),
    ("hil share", |f| hil_defaults(f, f.hil.total() as f64 / f.hil.lines.max(1) as f64)),
    ("hil idf/share", |f| {
        hil_defaults(f, f.hil.idf * (1.0 - f.hil.total() as f64 / f.hil.lines.max(1) as f64))
    }),
    ("sqrt hil total", |f| hil_defaults(f, (f.hil.total() as f64).sqrt())),
    ("ln hil idf", |f| hil_defaults(f, (1.0 + f.hil.idf).ln())),
    ("hil total^0.75", |f| hil_defaults(f, (f.hil.total() as f64).powf(0.75))),
    ("hil total^0.4", |f| hil_defaults(f, (f.hil.total() as f64).powf(0.4))),
    ("sqrt hil, exit 2", |f| {
        hil_defaults(f, (f.hil.total() as f64).sqrt()) - exit_bonus(f, 3.0, 0.0, 0)
    }),
    ("sqrt hil, exit 10", |f| {
        hil_defaults(f, (f.hil.total() as f64).sqrt()) + exit_bonus(f, 5.0, 0.0, 0)
    }),
    ("sqrt hil a+c", |f| hil_defaults(f, ((f.hil.added + f.hil.changed) as f64).sqrt())),
    ("sqrt hil idf", |f| hil_defaults(f, f.hil.idf.sqrt())),
    ("hil a, defaults", |f| hil_defaults(f, f.hil.added as f64)),
    // `--sort hil` as the report ranks: the same rules as `added` around
    // the smaller count, with no rule for a row whose high IL is the same.
    ("sort hil", |f| {
        default_key(f) - f.edits.added as f64
            + f.edits.added.min(f.hil.library_new) as f64
            + exit_bonus(f, 5.0, 0.0, 0)
    }),
    ("hil new", |f| hil_defaults(f, f.hil.new as f64)),
    ("sqrt hil new", |f| hil_defaults(f, (f.hil.new as f64).sqrt())),
    ("hil new^0.75", |f| hil_defaults(f, (f.hil.new as f64).powf(0.75))),
    ("hil new+gone", |f| hil_defaults(f, (f.hil.new + f.hil.gone) as f64)),
    ("sqrt hil new+gone", |f| hil_defaults(f, ((f.hil.new + f.hil.gone) as f64).sqrt())),
    ("min(a, hil new)", |f| hil_defaults(f, f.edits.added.min(f.hil.new) as f64)),
    ("a + hil new", |f| hil_defaults(f, (f.edits.added + f.hil.new) as f64)),
    ("new, same last", |f| {
        hil_defaults(f, f.hil.new as f64) - if f.hil.new + f.hil.gone == 0 { 1e6 } else { 0.0 }
    }),
    ("sqrt hil a", |f| hil_defaults(f, (f.hil.added as f64).sqrt())),
    ("hil a^0.75", |f| hil_defaults(f, (f.hil.added as f64).powf(0.75))),
    ("hil a+r, defaults", |f| hil_defaults(f, (f.hil.added + f.hil.removed) as f64)),
    ("sqrt hil a+r", |f| hil_defaults(f, ((f.hil.added + f.hil.removed) as f64).sqrt())),
    ("hil (a+r)^0.75", |f| hil_defaults(f, ((f.hil.added + f.hil.removed) as f64).powf(0.75))),
    ("a + hil a", |f| hil_defaults(f, (f.edits.added + f.hil.added) as f64)),
    ("max(a, hil a)", |f| hil_defaults(f, f.edits.added.max(f.hil.added) as f64)),
    ("min(a, hil a)", |f| hil_defaults(f, f.edits.added.min(f.hil.added) as f64)),
    ("min(a, hil a+c)", |f| {
        hil_key(f) - (f.hil.added + f.hil.changed) as f64
            + f.edits.added.min(f.hil.added + f.hil.changed) as f64
    }),
];

fn body_tokens(binary: &Binary, index: usize) -> Vec<(u64, hereticus::norm::FlowShape)> {
    use core::hash::{Hash, Hasher};
    let function = &binary.functions[index];
    let arch = binary.isa_of(function).arch();
    let (insns, _) = hereticus::recovery::arch::decode_all(arch, &function.code, function.address);
    hereticus::norm::normalize_body_in(arch, &function.code, &insns, &binary.addresses)
        .into_iter()
        .map(|insn| {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            insn.hash(&mut hasher);
            (hasher.finish(), insn.flow)
        })
        .collect()
}

/// The items of `after` that `before` lacks, and those of `before` that
/// `after` lacks, each counted as a bag.
fn bag_difference<T: Ord + Clone>(before: &[T], after: &[T]) -> (Vec<T>, Vec<T>) {
    let mut counts: std::collections::BTreeMap<T, isize> = std::collections::BTreeMap::new();
    for item in after {
        *counts.entry(item.clone()).or_default() += 1;
    }
    for item in before {
        *counts.entry(item.clone()).or_default() -= 1;
    }
    let (mut added, mut removed) = (Vec::new(), Vec::new());
    for (item, count) in counts {
        for _ in 0..count.max(0) {
            added.push(item.clone());
        }
        for _ in 0..(-count).max(0) {
            removed.push(item.clone());
        }
    }
    (added, removed)
}

/// The features of each row. The IDF counts over the rows, as
/// `Match::rarity` counts over the changed pairs.
fn features_of(rows: &[&Match], stripped: &[Binary; 2], diff: &Diff) -> Vec<Features> {
    use hereticus::norm::FlowShape;
    use rayon::prelude::*;
    let paired = diff.paired_labels(&stripped[0], &stripped[1]);
    let (mut hil, hil_tokens): (Vec<HilEdits>, Vec<Vec<u64>>) = rows
        .par_iter()
        .map(|pair| {
            let lines = instruction_diff_in(
                View::Hil,
                Some(&paired),
                &stripped[0],
                pair.before,
                &stripped[1],
                pair.after,
            );
            (HilEdits::of(&lines), HilEdits::tokens(&lines))
        })
        .unzip();
    let mut hil_df: HashMap<u64, usize> = HashMap::new();
    for tokens in &hil_tokens {
        for &token in tokens.iter().collect::<BTreeSet<_>>() {
            *hil_df.entry(token).or_default() += 1;
        }
    }
    let hil_idf = |df: usize| ((rows.len() as f64 + 1.0) / (df as f64 + 1.0)).ln();
    for (edits, tokens) in hil.iter_mut().zip(&hil_tokens) {
        edits.idf = tokens.iter().map(|token| hil_idf(hil_df[token])).sum();
    }
    let added: Vec<Vec<(u64, FlowShape)>> = rows
        .iter()
        .map(|pair| {
            let before = body_tokens(&stripped[0], pair.before);
            let after = body_tokens(&stripped[1], pair.after);
            bag_difference(&before, &after).0
        })
        .collect();
    let mut df: HashMap<u64, usize> = HashMap::new();
    for tokens in &added {
        for token in tokens.iter().map(|t| t.0).collect::<BTreeSet<_>>() {
            *df.entry(token).or_default() += 1;
        }
    }
    let idf = |df: usize| ((rows.len() as f64 + 1.0) / (df as f64 + 1.0)).ln();
    let mut centroid: HashMap<u64, f64> = HashMap::new();
    for tokens in &added {
        for token in tokens {
            *centroid.entry(token.0).or_default() += 1.0;
        }
    }
    let centroid_norm = centroid.values().map(|v| v * v).sum::<f64>().sqrt();
    let outlier = |tokens: &[(u64, FlowShape)]| {
        let mut counts: HashMap<u64, f64> = HashMap::new();
        for token in tokens {
            *counts.entry(token.0).or_default() += 1.0;
        }
        let norm = counts.values().map(|v| v * v).sum::<f64>().sqrt();
        if norm == 0.0 || centroid_norm == 0.0 {
            return 0.0;
        }
        let dot: f64 = counts.iter().map(|(t, c)| c * centroid[t]).sum();
        1.0 - dot / (norm * centroid_norm)
    };
    rows.iter()
        .zip(&added)
        .zip(&hil)
        .map(|((pair, tokens), &hil)| {
            let count = |flow: FlowShape| tokens.iter().filter(|t| t.1 == flow).count();
            Features {
                edits: pair.edits,
                reordered: pair.changed == Changed::Reordered,
                control_flow: pair.kinds.touches_control_flow(),
                score: pair.score,
                rarity: pair.rarity,
                idf_added: tokens.iter().map(|t| idf(df[&t.0])).sum(),
                outlier: outlier(tokens),
                bm25: [0.5, 1.2, 3.0].map(|k1| {
                    let mut counts: HashMap<u64, f64> = HashMap::new();
                    for token in tokens {
                        *counts.entry(token.0).or_default() += 1.0;
                    }
                    counts
                        .iter()
                        .map(|(token, &tf)| idf(df[token]) * tf * (k1 + 1.0) / (tf + k1))
                        .sum()
                }),
                added_branches: count(FlowShape::Branch),
                added_calls: count(FlowShape::Call),
                added_returns: count(FlowShape::Return) + count(FlowShape::Jump),
                referents: pair.kinds.callees + pair.kinds.texts,
                bounded: pair.bounded_calls,
                exits: pair.early_exits,
                hil,
            }
        })
        .collect()
}

/// The rows the report shows by default, in its default order: most
/// instructions added first, then the lowest score.
fn rows(diff: &Diff) -> Vec<&Match> {
    let mut shown: Vec<&Match> = diff
        .changed()
        .filter(|pair| pair.changed != Changed::Data)
        .filter(|pair| {
            !(pair.edits.total() == 0
                && pair.kinds.callees == 0
                && pair.kinds.texts == 0
                && pair.score >= 1.0)
        })
        .collect();
    shown.sort_by(|a, b| {
        b.edits
            .added
            .cmp(&a.edits.added)
            .then_with(|| a.score.partial_cmp(&b.score).unwrap_or(core::cmp::Ordering::Equal))
    });
    shown
}

/// A published fix in two shipped releases: the files, and the function of
/// the first release that the fix edits, by address or by name.
const CVES: &[(&str, &str, &str, &str)] = &[
    (
        "CVE-2024-23265",
        "hereticus-apple/cve/17.3.1/com.apple.driver.AppleDiskImages2",
        "hereticus-apple/cve/17.4/com.apple.driver.AppleDiskImages2",
        "0xfffffff028a156c8",
    ),
    (
        "CVE-2025-24257",
        "hereticus-apple/cve/18.3.2/com.apple.iokit.IOGPUFamily",
        "hereticus-apple/cve/18.4/com.apple.iokit.IOGPUFamily",
        "0xfffffff009a765c0",
    ),
    (
        "CVE-2026-28825",
        "hereticus-apple/cve/26.3.1/com.apple.filesystems.smbfs",
        "hereticus-apple/cve/25E246/com.apple.filesystems.smbfs",
        "_smb2_rq_decompress_read",
    ),
    (
        "CVE-2025-62526",
        "hereticus-openwrt-cve/24.10.3/armsr-armv8/sbin/ubusd",
        "hereticus-openwrt-cve/24.10.4/armsr-armv8/sbin/ubusd",
        "0x4a3c",
    ),
    (
        "CVE-2025-62526 A32",
        "hereticus-openwrt-cve/24.10.3/armsr-armv7/sbin/ubusd",
        "hereticus-openwrt-cve/24.10.4/armsr-armv7/sbin/ubusd",
        "0x3e34",
    ),
    (
        "CVE-2025-62526 MIPS16e BE",
        "hereticus-openwrt-cve/24.10.3/malta-be/sbin/ubusd",
        "hereticus-openwrt-cve/24.10.4/malta-be/sbin/ubusd",
        "0x39e0",
    ),
    (
        "CVE-2025-62526 MIPS16e LE",
        "hereticus-openwrt-cve/24.10.3/malta-le/sbin/ubusd",
        "hereticus-openwrt-cve/24.10.4/malta-le/sbin/ubusd",
        "0x3b0c",
    ),
    (
        "CVE-2025-14282",
        "hereticus-openwrt-cve/24.10.4/armsr-armv8/usr/sbin/dropbear",
        "hereticus-openwrt-cve/24.10.5/armsr-armv8/usr/sbin/dropbear",
        "0x15048",
    ),
    (
        "CVE-2025-14282 A32",
        "hereticus-openwrt-cve/24.10.4/armsr-armv7/usr/sbin/dropbear",
        "hereticus-openwrt-cve/24.10.5/armsr-armv7/usr/sbin/dropbear",
        "0x148b8",
    ),
    (
        "CVE-2025-14282 MIPS32 BE",
        "hereticus-openwrt-cve/24.10.4/malta-be/usr/sbin/dropbear",
        "hereticus-openwrt-cve/24.10.5/malta-be/usr/sbin/dropbear",
        "0x18eb0",
    ),
    (
        "CVE-2025-14282 MIPS32 LE",
        "hereticus-openwrt-cve/24.10.4/malta-le/usr/sbin/dropbear",
        "hereticus-openwrt-cve/24.10.5/malta-le/usr/sbin/dropbear",
        "0x190dc",
    ),
    (
        "CVE-2026-55614",
        "hereticus-openwrt-cve/24.10.7/armsr-armv8/usr/sbin/uhttpd",
        "hereticus-openwrt-cve/24.10.8/armsr-armv8/usr/sbin/uhttpd",
        "0x5d78",
    ),
    (
        "CVE-2026-55614 A32",
        "hereticus-openwrt-cve/24.10.7/armsr-armv7/usr/sbin/uhttpd",
        "hereticus-openwrt-cve/24.10.8/armsr-armv7/usr/sbin/uhttpd",
        "0x4218",
    ),
    (
        "CVE-2026-55614 MIPS16e BE",
        "hereticus-openwrt-cve/24.10.7/malta-be/usr/sbin/uhttpd",
        "hereticus-openwrt-cve/24.10.8/malta-be/usr/sbin/uhttpd",
        "0x3f74",
    ),
    (
        "CVE-2026-55614 MIPS16e LE",
        "hereticus-openwrt-cve/24.10.7/malta-le/usr/sbin/uhttpd",
        "hereticus-openwrt-cve/24.10.8/malta-le/usr/sbin/uhttpd",
        "0x3fc4",
    ),
    (
        "CVE-2026-53921",
        "hereticus-openwrt-cve/24.10.7/armsr-armv8/usr/sbin/odhcpd",
        "hereticus-openwrt-cve/24.10.8/armsr-armv8/usr/sbin/odhcpd",
        "0xe12c",
    ),
    (
        "CVE-2026-53921 A32",
        "hereticus-openwrt-cve/24.10.7/armsr-armv7/usr/sbin/odhcpd",
        "hereticus-openwrt-cve/24.10.8/armsr-armv7/usr/sbin/odhcpd",
        "0xc1b8",
    ),
    (
        "CVE-2026-53921 MIPS16e BE",
        "hereticus-openwrt-cve/24.10.7/malta-be/usr/sbin/odhcpd",
        "hereticus-openwrt-cve/24.10.8/malta-be/usr/sbin/odhcpd",
        "0xbb5c",
    ),
    (
        "CVE-2026-53921 MIPS16e LE",
        "hereticus-openwrt-cve/24.10.7/malta-le/usr/sbin/odhcpd",
        "hereticus-openwrt-cve/24.10.8/malta-le/usr/sbin/odhcpd",
        "0xbba8",
    ),
    (
        "CVE-2026-35385",
        "hereticus-openwrt-cve/24.10.7/armsr-armv8/usr/sbin/dropbear",
        "hereticus-openwrt-cve/24.10.8/armsr-armv8/usr/sbin/dropbear",
        "0x1650c",
    ),
    (
        "CVE-2026-35385 A32",
        "hereticus-openwrt-cve/24.10.7/armsr-armv7/usr/sbin/dropbear",
        "hereticus-openwrt-cve/24.10.8/armsr-armv7/usr/sbin/dropbear",
        "0x157bc",
    ),
    (
        "CVE-2026-35385 MIPS32 BE",
        "hereticus-openwrt-cve/24.10.7/malta-be/usr/sbin/dropbear",
        "hereticus-openwrt-cve/24.10.8/malta-be/usr/sbin/dropbear",
        "0x1a378",
    ),
    (
        "CVE-2026-35385 MIPS32 LE",
        "hereticus-openwrt-cve/24.10.7/malta-le/usr/sbin/dropbear",
        "hereticus-openwrt-cve/24.10.8/malta-le/usr/sbin/dropbear",
        "0x1a34c",
    ),
    (
        "CVE-2025-62525",
        "hereticus-openwrt-cve/24.10.3/lantiq-xrx200/kmod/kmod-ltq-ptm-vr9/ltq_ptm_vr9.ko",
        "hereticus-openwrt-cve/24.10.4/lantiq-xrx200/kmod/kmod-ltq-ptm-vr9/ltq_ptm_vr9.ko",
        "0x267c",
    ),
    (
        "CVE-2026-30874",
        "hereticus-openwrt-cve/24.10.5/armsr-armv8/sbin/procd",
        "hereticus-openwrt-cve/24.10.6/armsr-armv8/sbin/procd",
        "0x7630",
    ),
    (
        "CVE-2026-30874 A32",
        "hereticus-openwrt-cve/24.10.5/armsr-armv7/sbin/procd",
        "hereticus-openwrt-cve/24.10.6/armsr-armv7/sbin/procd",
        "0x5254",
    ),
    (
        "CVE-2026-30874 MIPS32 BE",
        "hereticus-openwrt-cve/24.10.5/malta-be/sbin/procd",
        "hereticus-openwrt-cve/24.10.6/malta-be/sbin/procd",
        "0x4528",
    ),
    (
        "CVE-2026-30874 MIPS32 LE",
        "hereticus-openwrt-cve/24.10.5/malta-le/sbin/procd",
        "hereticus-openwrt-cve/24.10.6/malta-le/sbin/procd",
        "0x45b8",
    ),
    (
        "CVE-2026-30873",
        "hereticus-openwrt-cve/24.10.5/armsr-armv8/usr/bin/jsonfilter",
        "hereticus-openwrt-cve/24.10.6/armsr-armv8/usr/bin/jsonfilter",
        "0x402c48",
    ),
    (
        "CVE-2026-30873 A32",
        "hereticus-openwrt-cve/24.10.5/armsr-armv7/usr/bin/jsonfilter",
        "hereticus-openwrt-cve/24.10.6/armsr-armv7/usr/bin/jsonfilter",
        "0x12580",
    ),
    (
        "CVE-2026-30873 MIPS16e BE",
        "hereticus-openwrt-cve/24.10.5/malta-be/usr/bin/jsonfilter",
        "hereticus-openwrt-cve/24.10.6/malta-be/usr/bin/jsonfilter",
        "0x401c2c",
    ),
    (
        "CVE-2026-30873 MIPS16e LE",
        "hereticus-openwrt-cve/24.10.5/malta-le/usr/bin/jsonfilter",
        "hereticus-openwrt-cve/24.10.6/malta-le/usr/bin/jsonfilter",
        "0x401c2c",
    ),
    (
        "CVE-2021-30883",
        "hereticus-apple/cve/15.0.1/19A348__iPhone12,1/kernelcache.release.iPhone12,1",
        "hereticus-apple/cve/15.0.2/19A404__iPhone12,1/kernelcache.release.iPhone12,1",
        "0xfffffff009c0b13c",
    ),
    (
        "CVE-2020-7248 A64",
        "hereticus-openwrt-cve/19.07.0/armvirt-64/lib/libblobmsg_json.so",
        "hereticus-openwrt-cve/19.07.1/armvirt-64/lib/libblobmsg_json.so",
        "0x1184",
    ),
    (
        "CVE-2020-7248 A32",
        "hereticus-openwrt-cve/19.07.0/armvirt-32/lib/libblobmsg_json.so",
        "hereticus-openwrt-cve/19.07.1/armvirt-32/lib/libblobmsg_json.so",
        "0xe80",
    ),
    (
        "CVE-2019-19945 A64",
        "hereticus-openwrt-cve/18.06.5/armvirt-64/usr/sbin/uhttpd",
        "hereticus-openwrt-cve/18.06.6/armvirt-64/usr/sbin/uhttpd",
        "0x404288",
    ),
    (
        "CVE-2019-19945 A32",
        "hereticus-openwrt-cve/18.06.5/armvirt-32/usr/sbin/uhttpd",
        "hereticus-openwrt-cve/18.06.6/armvirt-32/usr/sbin/uhttpd",
        "0x134d8",
    ),
    (
        "CVE-2020-7248 MIPS16e BE",
        "hereticus-openwrt-cve/19.07.0/malta-be/lib/libblobmsg_json.so",
        "hereticus-openwrt-cve/19.07.1/malta-be/lib/libblobmsg_json.so",
        "0xe50",
    ),
    (
        "CVE-2019-19945 MIPS16e BE",
        "hereticus-openwrt-cve/18.06.5/malta-be/usr/sbin/uhttpd",
        "hereticus-openwrt-cve/18.06.6/malta-be/usr/sbin/uhttpd",
        "0x402aac",
    ),
];

/// Rank each published fix under each order, with names as the tool uses
/// them by default.
fn measure_cves() {
    let cache = Path::new(&std::env::var("HOME").expect("a home")).join(".cache");
    for &(cve, before, after, fix) in CVES {
        let parse = |path: &str| {
            let data = std::fs::read(cache.join(path)).expect("the binary is cached");
            Binary::parse(&data).expect("the binary parses")
        };
        let stripped = [parse(before), parse(after)];
        let diff = hereticus::matching::diff(&stripped[0], &stripped[1]);
        let ranked = rows(&diff);
        let is_fix = |pair: &Match| {
            let function = &stripped[0].functions[pair.before];
            match fix.strip_prefix("0x") {
                Some(hex) => function.address == u64::from_str_radix(hex, 16).expect("hex"),
                None => function.name == fix,
            }
        };
        let features = features_of(&ranked, &stripped, &diff);
        let bounded = ranked.iter().filter(|pair| pair.bounded_calls > 0).count();
        let fix_bounded = ranked.iter().any(|pair| is_fix(pair) && pair.bounded_calls > 0);
        let mut line =
            format!("{cve} ({} rows, {bounded} bounded, fix bounded {fix_bounded}):", ranked.len());
        if std::env::var("BENCH_CASE").is_ok_and(|want| cve == want) {
            for (row, f) in ranked.iter().zip(&features) {
                println!(
                    "  fix {:5} {:?} a{} r{} e{} | hil +{} -{} ~{} new {} gone {} | {}",
                    is_fix(row),
                    row.changed,
                    f.edits.added,
                    f.edits.removed,
                    f.edits.edited,
                    f.hil.added,
                    f.hil.removed,
                    f.hil.changed,
                    f.hil.new,
                    f.hil.gone,
                    stripped[0].functions[row.before].name,
                );
            }
        }
        for (name, order) in ORDERS {
            let mut keyed: Vec<(f64, usize)> =
                features.iter().enumerate().map(|(row, f)| (order(f), row)).collect();
            keyed.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap().then(a.1.cmp(&b.1)));
            let rank = keyed.iter().position(|&(_, row)| is_fix(ranked[row]));
            line +=
                &format!(" {name}={}", rank.map_or("-".to_owned(), |rank| (rank + 1).to_string()));
        }
        println!("{line}");
    }
}

/// A board of `tests/openwrt.rs`: the name its files carry, the target
/// whose kernel it runs, how its code reads, and where its kernel is linked.
const BOARDS: &[(&str, &str, hereticus::obj::Isa, u64)] = {
    use hereticus::obj::Isa;
    &[
        ("arm-ex6100v2", "ipq40xx-generic", Isa::Arm32, 0xc020_8000),
        ("mipsbe-eap245v3", "ath79-generic", Isa::Mips32Be, 0x8006_0000),
        ("mipsel-r6220", "ramips-mt7621", Isa::Mips32, 0x8000_1000),
        ("arm-a385dbap", "mvebu-cortexa9", Isa::Arm32, 0xc000_8000),
        ("mipsbe-vr200", "lantiq-xrx200", Isa::Mips32Be, 0x8000_2000),
        ("mipsel-mt300nv2", "ramips-mt76x8", Isa::Mips32, 0x8000_0000),
    ]
};

/// The releases `tests/openwrt.rs` compares, and the boards it compares
/// them on: the point release on all, the two kernel upgrades on three.
const KERNEL_RELEASES: &[(&str, &str, usize)] =
    &[("22.03.2", "22.03.5", 6), ("21.02.7", "22.03.2", 3), ("22.03.5", "23.05.5", 3)];

/// The names of the symbols that overlap `range`, from symbols sorted by
/// their start.
fn names_in(symbols: &[(u64, u64, String)], range: core::ops::Range<u64>) -> BTreeSet<String> {
    let first = symbols.partition_point(|symbol| symbol.0 <= range.start).saturating_sub(1);
    symbols[first..]
        .iter()
        .take_while(|symbol| symbol.0 < range.end)
        .filter(|symbol| symbol.1 > range.start)
        .map(|symbol| symbol.2.clone())
        .collect()
}

/// Check the pairs of each OpenWrt kernel of `tests/openwrt.rs` against the
/// symbols of its build, which `fixtures/openwrt_debug.py` fetched, by the
/// stage that paired them.
///
/// A wrong pair counts as proven where its true partner exists by name;
/// the others can be one function renamed. `BENCH_WHERE=1` shows where
/// the true partner of each wrong pair went: absent, free, or paired.
fn measure_kernels() {
    use std::collections::BTreeMap;
    let firmware = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/openwrt");
    let debug =
        Path::new(&std::env::var("HOME").expect("a home")).join(".cache/hereticus-openwrt-debug");
    let mut stages: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    println!(
        "{:36} {:>7} {:>7} {:>6} {:>6} {:>6} {:>6}",
        "kernel", "starts", "right", "wrong", "proven", "gone", "new"
    );
    let only = std::env::var("BENCH_ONLY").ok();
    for &(first, second, boards) in KERNEL_RELEASES {
        for &(board, target, isa, base) in &BOARDS[..boards] {
            if only.as_deref().is_some_and(|only| !format!("{board} {first}").contains(only)) {
                continue;
            }
            let read = |release: &str| {
                let path = firmware.join(format!("{board}-kernel-{release}.bin"));
                let data = std::fs::read(&path).expect("run `just firmware`");
                Binary::parse_raw(&data, base, isa).expect("the kernel reads")
            };
            let symbols = |release: &str| {
                let path = debug.join(release).join(target).join("vmlinux");
                debug_symbols(path.to_str().expect("a path"))
            };
            let kernels = [read(first), read(second)];
            let answers = [symbols(first), symbols(second)];
            // How many recovered functions start where a symbol does: the
            // debug file belongs to the same build only where most do.
            let starts: usize = (0..2)
                .map(|side| {
                    let known: BTreeSet<u64> =
                        answers[side].iter().map(|symbol| symbol.0).collect();
                    kernels[side].functions.iter().filter(|f| known.contains(&f.address)).count()
                })
                .sum();
            let functions = kernels[0].functions.len() + kernels[1].functions.len();
            let diff = diff_with(
                &kernels[0],
                &kernels[1],
                Options { use_names: UseNames::No, ..Default::default() },
            );
            let names = |side: usize, index: usize| {
                let function = &kernels[side].functions[index];
                names_in(
                    &answers[side],
                    function.address..function.address + function.code.len() as u64,
                )
            };
            // A wrong pair is proven wrong where a name of one side lives on
            // in the other build: the true partner exists. Otherwise it can
            // be one function renamed.
            let all_names: [BTreeSet<&str>; 2] =
                [0, 1].map(|side| answers[side].iter().map(|symbol| symbol.2.as_str()).collect());
            let mut proven = 0;
            // Where the true partner of each wrong pair is.
            let after_of_name: HashMap<String, usize> = (0..kernels[1].functions.len())
                .flat_map(|y| names(1, y).into_iter().map(move |name| (name, y)))
                .collect();
            let partner_of_after: HashMap<usize, usize> =
                diff.matched.iter().map(|pair| (pair.after, pair.before)).collect();
            let (mut right, mut wrong) = (0, 0);
            for pair in &diff.matched {
                let (left, right_names) = (names(0, pair.before), names(1, pair.after));
                if left.is_empty() || right_names.is_empty() {
                    continue;
                }
                let stage = stages.entry(format!("{:?}", pair.confidence)).or_default();
                if left.is_disjoint(&right_names) {
                    wrong += 1;
                    stage.1 += 1;
                    let is_proven = left.iter().any(|name| all_names[1].contains(name.as_str()))
                        || right_names.iter().any(|name| all_names[0].contains(name.as_str()));
                    proven += usize::from(is_proven);
                    stage.2 += usize::from(is_proven);
                    let truth = left.iter().find_map(|name| after_of_name.get(name)).copied();
                    let place = match truth {
                        None => "absent",
                        Some(y) => match partner_of_after.get(&y) {
                            None => "free",
                            Some(&x) if !names(0, x).is_disjoint(&names(1, y)) => "paired-right",
                            Some(_) => "paired-wrong",
                        },
                    };
                    if std::env::var_os("BENCH_WHERE").is_some() {
                        println!("WHERE {:?} {place}", pair.confidence);
                    }
                    if std::env::var_os("BENCH_WRONG").is_some() {
                        println!(
                            "WRONG {:?} {:.2} {} {} {is_proven} {left:?} {right_names:?}",
                            pair.confidence,
                            pair.score,
                            kernels[0].functions[pair.before].code.len(),
                            kernels[1].functions[pair.after].code.len(),
                        );
                    }
                } else {
                    right += 1;
                    stage.0 += 1;
                    if std::env::var_os("BENCH_RIGHT").is_some() {
                        println!(
                            "RIGHT {:?} {:.2} {} {}",
                            pair.confidence,
                            pair.score,
                            kernels[0].functions[pair.before].code.len(),
                            kernels[1].functions[pair.after].code.len(),
                        );
                    }
                }
            }
            println!(
                "{:36} {:>6.1}% {right:>7} {wrong:>6} {proven:>6} {:>6} {:>6}",
                format!("{board} {first}/{second}"),
                100.0 * starts as f64 / functions as f64,
                diff.removed.len(),
                diff.added.len()
            );
        }
    }
    for (stage, (right, wrong, proven)) in &stages {
        println!("stage {stage:16} right {right:>7} wrong {wrong:>5} proven {proven:>5}");
    }
}

/// The functions of a debug file: start, end and name.
fn debug_symbols(path: &str) -> Vec<(u64, u64, String)> {
    use object::{Object, ObjectSymbol, SymbolKind};
    let data = std::fs::read(path).expect("the debug file is cached");
    let file = object::File::parse(&*data).expect("the debug file parses");
    let mut symbols: Vec<(u64, u64, String)> = file
        .symbols()
        .filter(|symbol| symbol.kind() == SymbolKind::Text && symbol.size() > 0)
        .filter_map(|symbol| {
            let name = symbol.name().ok()?;
            // GNU ld names each veneer of the Cortex-A53 erratum 843419 by
            // where it sits, so one veneer has another name in each build.
            if name.starts_with("e843419@") {
                return None;
            }
            let name = function_name(name).to_owned();
            // A Thumb symbol has its low bit set.
            let start = symbol.address() & !1;
            Some((start, start + symbol.size(), name))
        })
        .collect();
    symbols.sort();
    symbols
}

/// Whether the names of a pair agree.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Right,
    Wrong,
}

/// One case of [`measure_ubuntu`]: its library, its counts, its line, and
/// a hash and verdict for each pair it judged.
type CaseResult = (String, Totals, String, Vec<(u64, Verdict)>);

/// A hash of `value`, to count a pair of name sets once without keeping
/// the names.
fn hash_of<Value: core::hash::Hash>(value: &Value) -> u64 {
    use core::hash::Hasher;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Which pairs of two differing names [`measure_ubuntu`] counts as wrong.
#[derive(Clone, Copy)]
enum Judge {
    /// Every pair. A C library keeps the names of its functions.
    EveryPair,
    /// A pair where one of its names is in both files. A C++ name holds
    /// its namespace, and a library as fmt (`fmt::v9` to `fmt::v10`) or
    /// Abseil puts its version in that namespace, so a function and its
    /// next release have no name in common.
    NameInBoth,
}

/// Measure each pair of `cases.json` in `cache`, which `script` writes:
/// the pairs of the libraries, checked against the debug symbols, and the
/// rank of the first function of the fix. `fixtures/ubuntu_cves.py` writes
/// the Ubuntu security updates, and `fixtures/assemblage.py` the versions
/// of Assemblage-DeepHistory.
fn measure_ubuntu(cache: &str, script: &str, judge: Judge) {
    let cache = Path::new(&std::env::var("HOME").expect("a home")).join(cache);
    let text = std::fs::read_to_string(cache.join("cases.json"))
        .unwrap_or_else(|err| panic!("run {script}: {err}"));
    let cases = parse_cases(&text);
    let use_names = match std::env::var("NAMES").as_deref() {
        Ok("yes") => UseNames::Yes,
        _ => UseNames::No,
    };
    use rayon::prelude::*;
    let mut all = Totals::default();
    let mut libraries: std::collections::BTreeMap<String, Totals> = Default::default();
    let results: Vec<CaseResult> =
        cases.par_iter().map(|case| measure_ubuntu_case(case, use_names, judge)).collect();
    // A package can link one library into many files, as nng does into
    // about 100 tests, so the same pair of functions counts once for each
    // file. Count each such pair once per release too.
    let mut seen = std::collections::HashSet::new();
    let (mut distinct_right, mut distinct_wrong) = (0, 0);
    for ((key, one, line, verdicts), case) in results.into_iter().zip(&cases) {
        if std::env::var_os("BENCH_VERBOSE").is_some() {
            println!("{line}");
        }
        add(libraries.entry(key).or_default(), &one);
        let release = (&case.library, case.before.rsplit(' ').next(), &case.after);
        for (pair, verdict) in verdicts {
            if seen.insert((release, pair)) {
                match verdict {
                    Verdict::Right => distinct_right += 1,
                    Verdict::Wrong => distinct_wrong += 1,
                }
            }
        }
    }
    println!(
        "{:28} {:>6} {:>6} {:>6} {:>6} {:>6}",
        "library", "right", "wrong", "gone", "new", "cases"
    );
    for (library, totals) in &libraries {
        println!(
            "{library:28} {:>6} {:>6} {:>6} {:>6} {:>6}",
            totals.right, totals.wrong, totals.gone, totals.new, totals.cases
        );
        add(&mut all, totals);
    }
    println!(
        "{:28} {:>6} {:>6} {:>6} {:>6} {:>6}  (fix found in {} of {})",
        "all",
        all.right,
        all.wrong,
        all.gone,
        all.new,
        all.cases,
        all.cases - all.missed,
        all.cases
    );
    println!(
        "{:28} {distinct_right:>6} {distinct_wrong:>6}  (each pair of names once per release)",
        "distinct"
    );
    println!(
        "high IL the same: {} of {} rows; the fix only on such rows in {} cases",
        all.hil_same_rows, all.rows, all.fix_hidden_by_hil
    );
    let ranked_cases = (all.cases - all.missed) as f64;
    for ((name, _), (ranks, top1, top5, mrr)) in ORDERS.iter().zip(&all.orders) {
        println!(
            "order {name:16} ranks {ranks:>5} top1 {top1:>3} top5 {top5:>3} mrr {:.3}",
            mrr / ranked_cases
        );
    }
}

/// One case of [`measure_ubuntu`].
fn measure_ubuntu_case(case: &Case, use_names: UseNames, judge: Judge) -> CaseResult {
    let binaries = [0, 1].map(|side| {
        let data = std::fs::read(&case.files[side].0).expect("cached");
        Binary::parse(&data).expect("the library parses")
    });
    let symbols = [0, 1].map(|side| debug_symbols(&case.files[side].1));
    let all_names = [0, 1].map(|side| -> BTreeSet<&str> {
        symbols[side].iter().map(|(_, _, name)| name.as_str()).collect()
    });
    let in_both = |name: &String| all_names.iter().all(|names| names.contains(name.as_str()));
    let diff = diff_with(&binaries[0], &binaries[1], Options { use_names, ..Default::default() });
    let names = |side: usize, index: usize| -> BTreeSet<String> {
        let function = &binaries[side].functions[index];
        let (start, end) =
            (function.address & !1, (function.address & !1) + function.code.len() as u64);
        symbols[side]
            .iter()
            .filter(|(low, high, _)| *low < end && *high > start)
            .map(|(_, _, name)| name.clone())
            .collect()
    };
    let show_wrong = std::env::var_os("BENCH_WRONG").is_some();
    let partners = if show_wrong { Some(Partners::new(&binaries, &symbols, &diff)) } else { None };
    let mut one = Totals::default();
    let mut verdicts = Vec::new();
    let totals = &mut one;
    totals.gone += diff.removed.len();
    totals.new += diff.added.len();
    for pair in &diff.matched {
        let (left, right) = (names(0, pair.before), names(1, pair.after));
        let judged = match judge {
            Judge::EveryPair => true,
            Judge::NameInBoth => left.iter().chain(&right).any(in_both),
        };
        if left.is_empty() || right.is_empty() || !judged {
            continue;
        }
        let verdict = match left.is_disjoint(&right) {
            true => Verdict::Wrong,
            false => Verdict::Right,
        };
        verdicts.push((hash_of(&(&left, &right)), verdict));
        if verdict == Verdict::Wrong {
            totals.wrong += 1;
            if let Some(partners) = &partners {
                println!(
                    "WRONG {} {} {} -> {} {:?} {:.2} {left:?} {right:?} | {} | {} | {}B {}B",
                    case.library,
                    case.arch,
                    case.before,
                    case.after,
                    pair.confidence,
                    pair.score,
                    partners.fate(1, &left),
                    partners.fate(0, &right),
                    partners.sizes[0][pair.before],
                    partners.sizes[1][pair.after],
                );
            }
        } else {
            totals.right += 1;
        }
    }

    totals.cases += 1;
    let ranked = rows(&diff);
    let is_fix_row = |pair: &Match| {
        names(0, pair.before)
            .iter()
            .chain(&names(1, pair.after))
            .any(|name| case.fixes.contains(name))
    };
    let features = features_of(&ranked, &binaries, &diff);
    count_hil_same(&ranked, &features, is_fix_row, totals);
    if totals.orders.is_empty() {
        totals.orders = vec![(0, 0, 0, 0.0); ORDERS.len()];
    }
    let mut line = format!(
        "{} {} {} -> {} ({} rows):",
        case.library,
        case.arch,
        case.before,
        case.after,
        ranked.len()
    );
    // `BENCH_CASE=<text>` prints each row of the cases whose line holds it.
    if std::env::var("BENCH_CASE").is_ok_and(|want| line.contains(&want)) {
        println!("{line}");
        for (row, f) in ranked.iter().zip(&features) {
            println!(
                "  fix {:5} {:?} a{} r{} e{} | hil +{} -{} ~{} hunks {} lines {} | {:?} {:?}",
                is_fix_row(row),
                row.changed,
                f.edits.added,
                f.edits.removed,
                f.edits.edited,
                f.hil.added,
                f.hil.removed,
                f.hil.changed,
                f.hil.hunks,
                f.hil.lines,
                names(0, row.before),
                names(1, row.after),
            );
        }
    }
    let mut any = false;
    for (slot, (name, order)) in ORDERS.iter().enumerate() {
        let mut keyed: Vec<(f64, usize)> =
            features.iter().enumerate().map(|(row, f)| (order(f), row)).collect();
        keyed.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap().then(a.1.cmp(&b.1)));
        let rank = keyed.iter().position(|&(_, row)| is_fix_row(ranked[row]));
        if let Some(rank) = rank {
            any = true;
            totals.orders[slot].0 += rank + 1;
            totals.orders[slot].1 += usize::from(rank == 0);
            totals.orders[slot].2 += usize::from(rank < 5);
            totals.orders[slot].3 += 1.0 / (rank + 1) as f64;
        }
        line += &format!(" {name}={}", rank.map_or("-".to_owned(), |rank| (rank + 1).to_string()));
    }
    if !any {
        totals.missed += 1;
        if std::env::var_os("BENCH_MISSED").is_some() {
            println!("MISSED {}", why_missed(case, &binaries, &diff, &names));
        }
    }
    (format!("{} {}", case.library, case.arch), one, line, verdicts)
}

/// Where the true partner of each side of a wrong pair went, for
/// `BENCH_WRONG`.
struct Partners<'a> {
    /// For each side, the functions that each name covers.
    functions: [std::collections::HashMap<&'a str, Vec<usize>>; 2],
    /// For each side, the pair that holds each function.
    pairs: [std::collections::HashMap<usize, &'a Match>; 2],
    /// For each side, the size of each function in bytes.
    sizes: [Vec<usize>; 2],
}

impl<'a> Partners<'a> {
    fn new(
        binaries: &[Binary; 2],
        symbols: &'a [Vec<(u64, u64, String)>; 2],
        diff: &'a Diff,
    ) -> Self {
        let functions = [0, 1].map(|side| {
            let mut spans: Vec<(u64, u64, usize)> = binaries[side]
                .functions
                .iter()
                .enumerate()
                .map(|(index, function)| {
                    let start = function.address & !1;
                    (start, start + function.code.len() as u64, index)
                })
                .collect();
            spans.sort_unstable();
            let mut by_name: std::collections::HashMap<&str, Vec<usize>> = Default::default();
            for (low, high, name) in &symbols[side] {
                // The spans do not overlap, so those that overlap a symbol
                // follow the last one that starts at or before it.
                let first = spans.partition_point(|span| span.1 <= *low);
                for span in spans[first..].iter().take_while(|span| span.0 < *high) {
                    by_name.entry(name.as_str()).or_default().push(span.2);
                }
            }
            by_name
        });
        let pairs = [
            diff.matched.iter().map(|pair| (pair.before, pair)).collect(),
            diff.matched.iter().map(|pair| (pair.after, pair)).collect(),
        ];
        let sizes = [0, 1].map(|side| {
            binaries[side].functions.iter().map(|function| function.code.len()).collect()
        });
        Self { functions, pairs, sizes }
    }

    /// What became of the functions on `side` that one of `names` covers:
    /// `absent` where none does, `free` where one is unpaired, and else the
    /// reason and score of the pair that took it.
    fn fate(&self, side: usize, names: &BTreeSet<String>) -> String {
        let mut fates: Vec<String> = names
            .iter()
            .filter_map(|name| self.functions[side].get(name.as_str()))
            .flatten()
            .map(|index| match self.pairs[side].get(index) {
                None => format!("free {}B", self.sizes[side][*index]),
                Some(pair) => format!("taken {:?} {:.2}", pair.confidence, pair.score),
            })
            .collect();
        fates.sort();
        fates.dedup();
        match fates.is_empty() {
            true => "absent".to_owned(),
            false => fates.join(", "),
        }
    }
}

/// Why no row of `diff` shows a fix of `case`: what became of each
/// function of the earlier build that a fixed symbol covers, and of each
/// of the later build.
fn why_missed(
    case: &Case,
    binaries: &[Binary; 2],
    diff: &Diff,
    names: &dyn Fn(usize, usize) -> BTreeSet<String>,
) -> String {
    let holds_fix =
        |side: usize, index: usize| names(side, index).iter().any(|n| case.fixes.contains(n));
    let mut out = format!(
        "{} {} {} -> {} fixes {:?}:",
        case.library, case.arch, case.before, case.after, case.fixes
    );
    let mut found = false;
    for side in [0, 1] {
        for index in (0..binaries[side].functions.len()).filter(|&i| holds_fix(side, i)) {
            found = true;
            let pair = diff.matched.iter().find(|pair| match side {
                0 => pair.before == index,
                _ => pair.after == index,
            });
            let state = match pair {
                None => "unpaired".to_owned(),
                Some(pair) => {
                    let other = match side {
                        0 => pair.after,
                        _ => pair.before,
                    };
                    let right = holds_fix(1 - side, other);
                    format!(
                        "{} {:?} {:.2} +{}/-{}/~{} c{} t{} k{}",
                        if right { "paired" } else { "WRONG" },
                        pair.changed,
                        pair.score,
                        pair.edits.added,
                        pair.edits.removed,
                        pair.edits.edited,
                        pair.kinds.callees,
                        pair.kinds.texts,
                        pair.kinds.constants,
                    )
                }
            };
            let size = binaries[side].functions[index].code.len();
            out += &format!(" [{side} {index} {size}B {state}]");
        }
    }
    if !found {
        out += " NO-SYMBOL";
    }
    out
}

fn add(all: &mut Totals, one: &Totals) {
    all.right += one.right;
    all.wrong += one.wrong;
    all.gone += one.gone;
    all.new += one.new;
    all.missed += one.missed;
    all.cases += one.cases;
    all.rows += one.rows;
    all.hil_same_rows += one.hil_same_rows;
    all.fix_hidden_by_hil += one.fix_hidden_by_hil;
    if all.orders.is_empty() {
        all.orders = vec![(0, 0, 0, 0.0); ORDERS.len()];
    }
    for (sum, one) in all.orders.iter_mut().zip(&one.orders) {
        sum.0 += one.0;
        sum.1 += one.1;
        sum.2 += one.2;
        sum.3 += one.3;
    }
}

struct Case {
    library: String,
    arch: String,
    before: String,
    after: String,
    /// The library and its debug file, before and after.
    files: [(String, String); 2],
    fixes: BTreeSet<String>,
}

/// Read `cases.json` without a JSON crate: each field is a string or a
/// list of strings.
fn parse_cases(text: &str) -> Vec<Case> {
    let strings = |object: &str, key: &str| -> Vec<String> {
        let start = object.find(&format!("\"{key}\":")).expect(key) + key.len() + 3;
        let rest = &object[start..];
        let end = if rest.trim_start().starts_with('[') {
            let mut depth = 0;
            rest.char_indices()
                .find(|&(_, c)| {
                    depth += match c {
                        '[' => 1,
                        ']' => -1,
                        _ => 0,
                    };
                    c == ']' && depth == 0
                })
                .map_or(rest.len(), |(at, _)| at + 1)
        } else {
            rest.find(['\n', ',']).unwrap_or(rest.len())
        };
        rest[..end].split('"').skip(1).step_by(2).map(str::to_owned).collect()
    };
    text.split("\n {")
        .skip(1)
        .map(|object| {
            let files = strings(object, "files");
            Case {
                library: strings(object, "library").remove(0),
                arch: strings(object, "arch").remove(0),
                before: strings(object, "before").remove(0),
                after: strings(object, "after").remove(0),
                files: [(files[0].clone(), files[1].clone()), (files[2].clone(), files[3].clone())],
                fixes: strings(object, "fixes").into_iter().collect(),
            }
        })
        .collect()
}

fn main() {
    if std::env::args().any(|arg| arg == "--ubuntu") {
        measure_ubuntu(".cache/hereticus-ubuntu-cve", "fixtures/ubuntu_cves.py", Judge::EveryPair);
        return;
    }
    if std::env::args().any(|arg| arg == "--assemblage") {
        measure_ubuntu(".cache/hereticus-assemblage", "fixtures/assemblage.py", Judge::NameInBoth);
        return;
    }
    if std::env::args().any(|arg| arg == "--kernels") {
        measure_kernels();
        return;
    }
    if std::env::args().any(|arg| arg == "--cves") {
        measure_cves();
        return;
    }
    println!(
        "{:16} {:>6} {:>6} {:>6} {:>6} | {:>5} {:>4} {:>4} {:>6}",
        "levels", "right", "wrong", "gone", "new", "ranks", "top1", "top5", "missed"
    );
    let mut all = Totals::default();
    for &(first, second) in LEVELS {
        let built_by_gcc = first.starts_with("gcc") || second.starts_with("gcc");
        let projects: &[&str] = if built_by_gcc {
            &["zlib", "lua", "tinyxml2"]
        } else {
            &["zlib", "lua", "tinyxml2", "smallvec"]
        };
        let mut totals = Totals::default();
        for project in projects {
            for arch in ARCHES {
                measure(project, arch, first, second, &mut totals);
            }
        }
        println!(
            "{:16} {:>6} {:>6} {:>6} {:>6} | {:>5} {:>4} {:>4} {:>6}",
            format!("{first}/{second}"),
            totals.right,
            totals.wrong,
            totals.gone,
            totals.new,
            totals.rank_sum,
            totals.top1,
            totals.top5,
            totals.missed
        );
        all.right += totals.right;
        all.wrong += totals.wrong;
        all.gone += totals.gone;
        all.new += totals.new;
        all.rank_sum += totals.rank_sum;
        all.top1 += totals.top1;
        all.top5 += totals.top5;
        all.missed += totals.missed;
        all.found_in_place += totals.found_in_place;
        all.places_right += totals.places_right;
        all.places_wrong += totals.places_wrong;
        all.cases += totals.cases;
        all.rows += totals.rows;
        all.hil_same_rows += totals.hil_same_rows;
        all.fix_hidden_by_hil += totals.fix_hidden_by_hil;
        if all.orders.is_empty() {
            all.orders = vec![(0, 0, 0, 0.0); ORDERS.len()];
        }
        for (sum, one) in all.orders.iter_mut().zip(&totals.orders) {
            sum.0 += one.0;
            sum.1 += one.1;
            sum.2 += one.2;
            sum.3 += one.3;
        }
    }
    println!(
        "{:16} {:>6} {:>6} {:>6} {:>6} | {:>5} {:>4} {:>4} {:>6}  ({} cases)",
        "all",
        all.right,
        all.wrong,
        all.gone,
        all.new,
        all.rank_sum,
        all.top1,
        all.top5,
        all.missed,
        all.cases
    );
    println!(
        "in place: {} right, {} wrong; the fix found in place in {} of {} missed",
        all.places_right, all.places_wrong, all.found_in_place, all.missed
    );
    println!(
        "high IL the same: {} of {} rows; the fix only on such rows in {} cases",
        all.hil_same_rows, all.rows, all.fix_hidden_by_hil
    );
    for ((name, _), (ranks, top1, top5, mrr)) in ORDERS.iter().zip(&all.orders) {
        println!(
            "order {name:16} ranks {ranks:>5} top1 {top1:>3} top5 {top5:>3} mrr {:.3}",
            mrr / all.cases as f64
        );
    }
}
