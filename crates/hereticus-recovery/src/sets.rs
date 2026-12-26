//! Tell which parts of the code are in the other instruction set, where a
//! binary mixes two: A32 and T32 on ARM, MIPS32 and MIPS16e on MIPS.
//!
//! With symbols, the name of each function says its set. A stripped library
//! says it for what it exports alone, and a raw image for nothing, so the
//! code has to. Three sources tell it:
//!
//! 1. **How the words look.** Nearly nine words in ten of A32 hold `0xe` in
//!    their top four bits, for "always", and one in ten of T32. So
//!    [`Recovery::set_weight`] says of each word which set it looks like,
//!    and [`runs`] cuts the code where the sum of the weights is best, with
//!    a price for each cut. A linker lays out one object file after another,
//!    and each is in one set, so the runs are long.
//! 2. **The calls that switch.** `blx` with a target and `jalx` change the
//!    set, so where one lands is code of the other set. Data can look like
//!    T32, as most text does, but no code calls it. So an image is mixed
//!    only where such calls, the exports, an entry sequence or the calls
//!    inside a run say so.
//! 3. **Where a function ends.** The words around a cut can look like
//!    either set, as a literal pool does. The code before the cut ends with
//!    a return or a jump, and with the pool that it loads, so
//!    [`Sides::settle`] moves the cut there.
//!
//! See RESEARCH.md, "Two instruction sets in one image".

use core::ops::Range;
use std::collections::BTreeSet;

use crate::arch::{Memory, Recovery, decode_all};
use hereticus_il::arch::{Insn, InsnKind};

/// The width of the words that [`Recovery::set_weight`] judges. A section
/// starts at a multiple of it.
const WORD: usize = 4;

/// The price of a cut between two sets, in the tenths of a nat that
/// [`Recovery::set_weight`] counts in. Ten words of A32 among T32 pay for the
/// two cuts around them.
const CUT: i32 = 125;

/// The weight of a word that is sure to be in one set. It pays for two cuts
/// alone, and is more than all that [`Sides::best_cut`] can add to a place, so
/// no cut moves past such a word.
const SURE: i32 = 8 * CUT;

/// The word that LLD fills the gaps of ARM code with.
const LLD_FILL: [u8; WORD] = [0xd4; WORD];

/// What an export adds to each word of its function.
const EXPORTED: i32 = 30;

/// Which of the two sets of an image a run is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    /// The set the image is read in.
    Main,
    /// The set [`Recovery::other_set`] names.
    Other,
}

impl Side {
    fn flipped(self) -> Self {
        match self {
            Self::Main => Self::Other,
            Self::Other => Self::Main,
        }
    }
}

/// A run of code in one set, as offsets into its region.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Run {
    side: Side,
    range: Range<usize>,
}

/// What is known of the set of some functions before the code is read.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Hints<'a> {
    /// Where each exported function lies.
    pub exported: &'a [Range<u64>],
    /// The starts of those in the other set.
    pub in_other: &'a BTreeSet<u64>,
}

/// The parts of `regions` that hold code of [`Recovery::other_set`] of
/// `arch`, in order, or none where the image holds one set.
pub(crate) fn other_ranges(
    arch: &dyn Recovery,
    regions: &[(u64, &[u8])],
    hints: Hints<'_>,
) -> Vec<Range<u64>> {
    let Some(other) = arch.other_set() else { return Vec::new() };
    // A core with a vector table of T32 handlers runs no A32.
    if regions.iter().any(|&(base, code)| arch.vector_table(code, base).is_some()) {
        return Vec::new();
    }
    let sides = Sides { main: arch, other };
    let mut parts: Vec<Part<'_>> =
        regions.iter().map(|&(base, code)| sides.part(base, code, hints)).collect();
    // Most images hold one set, and nothing in them looks like another.
    if !parts.iter().any(|part| part.runs.iter().any(|run| run.side == Side::Other)) {
        return Vec::new();
    }
    if !sides.keep_code(&mut parts, hints) {
        return Vec::new();
    }
    let known = sides.known_starts(&parts, hints);
    parts
        .iter()
        .flat_map(|part| {
            let runs = sides.settle(part, sides.without_islands(part, &known), &known);
            let base = part.base;
            runs.into_iter()
                .filter(|run| run.side == Side::Other)
                .map(move |run| base + run.range.start as u64..base + run.range.end as u64)
        })
        .collect()
}

/// A region, cut into runs.
struct Part<'a> {
    base: u64,
    code: &'a [u8],
    weights: Vec<i32>,
    runs: Vec<Run>,
}

impl Part<'_> {
    fn end(&self) -> u64 {
        self.base + self.code.len() as u64
    }

    /// Whether a word of `run` is sure to be in its set.
    fn is_sure(&self, run: &Run) -> bool {
        self.sure_end(run) > run.range.start
    }

    /// The end of the last word of `run` that is sure to be in its set, or
    /// the start of `run` where none is. Data that follows the stubs of a
    /// linker can look like their set.
    fn sure_end(&self, run: &Run) -> usize {
        let start = run.range.start;
        let words = start / WORD..(run.range.end / WORD).min(self.weights.len());
        self.weights[words]
            .iter()
            .rposition(|&weight| match run.side {
                Side::Main => weight <= -SURE,
                Side::Other => weight >= SURE,
            })
            .map_or(start, |last| start + (last + 1) * WORD)
    }

    fn address(&self, offset: usize) -> u64 {
        self.base + offset as u64
    }

    /// The offset of `address`, where the region holds it.
    fn offset(&self, address: u64) -> Option<usize> {
        (self.base..self.end()).contains(&address).then(|| (address - self.base) as usize)
    }

    fn side_at(&self, offset: usize) -> Side {
        let after = self.runs.partition_point(|run| run.range.start <= offset);
        self.runs[..after].last().map_or(Side::Main, |run| run.side)
    }
}

/// Where functions start, as calls and exports say, in each set.
struct KnownStarts {
    main: BTreeSet<u64>,
    other: BTreeSet<u64>,
}

impl KnownStarts {
    fn of(&self, side: Side) -> &BTreeSet<u64> {
        match side {
            Side::Main => &self.main,
            Side::Other => &self.other,
        }
    }
}

/// The instructions of a run.
struct Counts {
    all: usize,
    /// Those the decoder does not read, but for the words of a pool.
    unread: usize,
    returns: usize,
}

/// The two sets an image can mix.
struct Sides<'a> {
    main: &'a dyn Recovery,
    other: &'a dyn Recovery,
}

impl Sides<'_> {
    fn arch(&self, side: Side) -> &dyn Recovery {
        match side {
            Side::Main => self.main,
            Side::Other => self.other,
        }
    }

    fn part<'a>(&self, base: u64, code: &'a [u8], hints: Hints<'_>) -> Part<'a> {
        let weights = self.weights(base, code, hints);
        let runs = runs(&weights)
            .into_iter()
            .map(|(side, words)| Run { side, range: words.start * WORD..words.end * WORD })
            .collect();
        Part { base, code, weights, runs }
    }

    /// How much each word of `code` looks like the other set.
    fn weights(&self, base: u64, code: &[u8], hints: Hints<'_>) -> Vec<i32> {
        let (words, _) = code.as_chunks::<WORD>();
        let mut weights: Vec<i32> =
            words.iter().map(|&word| i32::from(self.other.set_weight(word))).collect();
        let words_of = |range: &Range<u64>| {
            let index_of = |address: u64| {
                let offset = usize::try_from(address.saturating_sub(base)).unwrap_or(usize::MAX);
                (offset / WORD).min(words.len())
            };
            index_of(range.start)..index_of(range.end).max(index_of(range.start))
        };
        for range in hints.exported {
            let weight = match hints.in_other.contains(&range.start) {
                true => EXPORTED,
                false => -EXPORTED,
            };
            weights[words_of(range)].iter_mut().for_each(|word| *word += weight);
        }
        for (arch, sign) in [(self.main, -SURE), (self.other, SURE)] {
            for entry in arch.entry_sequences(code, base) {
                weights[words_of(&(entry..entry + WORD as u64))].fill(sign);
            }
        }
        for veneer in self.main.veneers(code, base) {
            weights[words_of(&veneer)].fill(-SURE);
        }
        for veneer in self.other.veneers(code, base) {
            weights[words_of(&veneer)].fill(SURE);
        }
        // The stubs of a PLT are listed one by one already.
        for stub in self.main.plt_entries(code, base) {
            let offset = (stub.start - base) as usize;
            let opens_in_other = self.other.switch_at_start(&code[offset..], stub.start).is_some();
            weights[words_of(&stub)].fill(if opens_in_other { SURE } else { -SURE });
        }
        weights
    }

    /// Give each run that looks like the other set and holds no code of it
    /// back to the main set. Reports whether the image mixes two sets at all.
    ///
    /// Data looks like T32 more than like A32: a text does, and so does what
    /// is compressed. But no code calls it, and most calls that switch lead
    /// to code. Measured on the raw A32 kernels of OpenWrt, the words of
    /// pools that read as `blx` lead to nothing that opens a function.
    fn keep_code(&self, parts: &mut [Part<'_>], hints: Hints<'_>) -> bool {
        /// One call may be a word of data.
        const FEWEST_CALLS: usize = 2;

        let is_exported = hints.exported.iter().any(|range| hints.in_other.contains(&range.start));
        let mut signs: BTreeSet<u64> = hints.in_other.clone();
        let calls: BTreeSet<u64> = parts
            .iter()
            .flat_map(|part| part.runs.iter().map(move |run| (part, run)))
            .filter(|(_, run)| run.side == Side::Main)
            .flat_map(|(part, run)| {
                self.main
                    .switching_calls(&part.code[run.range.clone()], part.address(run.range.start))
            })
            .collect();
        let landings: Vec<u64> = calls
            .into_iter()
            .filter(|&target| {
                parts.iter().any(|part| {
                    part.offset(target).is_some_and(|offset| part.side_at(offset) == Side::Other)
                })
            })
            .collect();
        let code: Vec<u64> = landings
            .iter()
            .copied()
            .filter(|&target| parts.iter().any(|part| self.opens_a_function(part, target)))
            .collect();
        let calls_tell = code.len() >= FEWEST_CALLS && code.len() * 2 > landings.len();
        let entries: Vec<u64> = parts
            .iter()
            .flat_map(|part| self.other.entry_sequences(part.code, part.base))
            .collect();
        if !is_exported && !calls_tell && entries.is_empty() && !self.holds_functions(parts) {
            return false;
        }
        signs.extend(code);
        signs.extend(entries);
        for part in &mut *parts {
            let kept: Vec<Run> = part
                .runs
                .iter()
                .flat_map(|run| {
                    let range = part.address(run.range.start)..part.address(run.range.end);
                    let is_code = run.side == Side::Main
                        || signs.range(range).next().is_some()
                        || self.is_mostly_read(part, run);
                    let code_end = if is_code { run.range.end } else { part.sure_end(run) };
                    [
                        Run { side: run.side, range: run.range.start..code_end },
                        Run { side: Side::Main, range: code_end..run.range.end },
                    ]
                })
                .filter(|run| !run.range.is_empty())
                .collect();
            part.runs = joined(kept);
        }
        true
    }

    /// Whether the code at `target`, read in the other set, opens a function:
    /// it makes a frame, and what follows reads as code up to where it ends.
    fn opens_a_function(&self, part: &Part<'_>, target: u64) -> bool {
        /// Where the frame comes, past work the compiler puts before it.
        const MOST_BEFORE_FRAME: usize = 4;
        /// A function longer than this shows enough.
        const MOST_READ: usize = 0x100;

        let Some(offset) = part.offset(target) else { return false };
        let code = &part.code[offset..(offset + MOST_READ).min(part.code.len())];
        let (insns, _) = decode_all(self.other, code, target);
        let body = insns
            .iter()
            .position(|insn| matches!(insn.kind, InsnKind::Return | InsnKind::Jump { .. }))
            .map_or(insns.as_slice(), |end| &insns[..=end]);
        let returns = body.last().is_some_and(|insn| insn.kind == InsnKind::Return);
        let makes_a_frame =
            body.iter().take(MOST_BEFORE_FRAME).any(|insn| self.other.is_prologue(insn));
        (returns || makes_a_frame)
            && body
                .iter()
                .all(|insn| insn.kind != InsnKind::Unknown || self.other.is_unread_extension(insn))
    }

    /// Whether the runs of the other set hold functions that call each other.
    /// Two sets of a library that call only through its PLT need no call that
    /// switches, so this is the sign of them.
    ///
    /// A table of random words, as the CRC tables of zlib, reads as T32 with
    /// returns and frames in it, but its calls lead nowhere. Of the calls of
    /// the T32 functions of zlib and Lua, about nine in ten lead to a frame
    /// or a stub, and none of those in the tables does.
    fn holds_functions(&self, parts: &[Part<'_>]) -> bool {
        /// How much is read at once: enough for a few functions.
        const WINDOW: usize = 0x1000;
        /// How many windows are read, spread over what looks like the other
        /// set: a kernel holds megabytes of data that does.
        const MOST_WINDOWS: usize = 256;
        /// How many functions must be called.
        const FEWEST_FUNCTIONS: usize = 3;

        let windows: Vec<(&Part<'_>, Run)> = parts
            .iter()
            .flat_map(|part| part.runs.iter().map(move |run| (part, run)))
            .filter(|(_, run)| run.side == Side::Other)
            .flat_map(|(part, run)| {
                let end = run.range.end;
                run.range.clone().step_by(WINDOW).map(move |from| {
                    (part, Run { side: run.side, range: from..(from + WINDOW).min(end) })
                })
            })
            .collect();
        let stubs: BTreeSet<u64> = parts
            .iter()
            .flat_map(|part| self.main.plt_entries(part.code, part.base))
            .map(|stub| stub.start)
            .collect();
        let calls: BTreeSet<u64> = windows
            .iter()
            .step_by(windows.len().div_ceil(MOST_WINDOWS).max(1))
            .filter(|(part, window)| self.reads_as_code(part, window))
            .flat_map(|(part, window)| {
                let address = part.address(window.range.start);
                decode_all(self.other, &part.code[window.range.clone()], address).0
            })
            .filter_map(|insn| match insn.kind {
                InsnKind::Call { target } => target,
                InsnKind::Normal
                | InsnKind::Unknown
                | InsnKind::Jump { .. }
                | InsnKind::Branch { .. }
                | InsnKind::Return => None,
            })
            .collect();
        let functions = calls
            .iter()
            .filter(|&&target| {
                stubs.contains(&target)
                    || parts.iter().any(|part| self.opens_a_function(part, target))
            })
            .count();
        functions >= FEWEST_FUNCTIONS && functions * 2 > calls.len()
    }

    /// How many instructions come before the one that makes a frame, in the
    /// code at `offset`, read in `side`, or `None` where none of the first
    /// few does.
    fn before_frame(&self, part: &Part<'_>, side: Side, offset: usize) -> Option<usize> {
        /// Where the frame comes, past work the compiler puts before it.
        const MOST_BEFORE_FRAME: usize = 3;

        let end = (offset + MOST_BEFORE_FRAME * WORD).min(part.code.len());
        let arch = self.arch(side);
        let (insns, _) = decode_all(arch, &part.code[offset..end], part.address(offset));
        insns.iter().take(MOST_BEFORE_FRAME).position(|insn| arch.is_prologue(insn))
    }

    /// Whether `run` reads as code of its set: nearly every instruction is
    /// one, and functions end in it.
    fn reads_as_code(&self, part: &Part<'_>, run: &Run) -> bool {
        /// One in so many instructions may be a word the decoder does not
        /// read.
        const FEWEST_READ: usize = 50;
        /// Few functions are longer.
        const MOST_TO_A_RETURN: usize = 0x1000;

        let read = self.count(part, run);
        read.returns * MOST_TO_A_RETURN >= run.range.len().max(1)
            && read.unread * FEWEST_READ <= read.all
    }

    /// Whether most instructions of `run` are ones of its set. In an image
    /// that is known to mix two, that and the look of its words are enough.
    fn is_mostly_read(&self, part: &Part<'_>, run: &Run) -> bool {
        const FEWEST_READ: usize = 10;
        let read = self.count(part, run);
        read.unread * FEWEST_READ <= read.all
    }

    fn count(&self, part: &Part<'_>, run: &Run) -> Counts {
        let arch = self.arch(run.side);
        let address = part.address(run.range.start);
        let (insns, _) = decode_all(arch, &part.code[run.range.clone()], address);
        let pool: BTreeSet<u64> = arch.literal_pool_words(&insns).into_iter().collect();
        let is_unread = |insn: &&Insn| {
            insn.kind == InsnKind::Unknown
                && !arch.is_unread_extension(insn)
                && !pool.contains(&insn.address)
        };
        Counts {
            all: insns.len(),
            unread: insns.iter().filter(is_unread).count(),
            returns: insns.iter().filter(|insn| insn.kind == InsnKind::Return).count(),
        }
    }

    /// The starts that the exports and the calls of each run name, in the set
    /// of the callee.
    fn known_starts(&self, parts: &[Part<'_>], hints: Hints<'_>) -> KnownStarts {
        let (other, main): (BTreeSet<u64>, BTreeSet<u64>) = hints
            .exported
            .iter()
            .map(|range| range.start)
            .partition(|start| hints.in_other.contains(start));
        let mut known = KnownStarts { main, other };
        for (part, run) in
            parts.iter().flat_map(|part| part.runs.iter().map(move |run| (part, run)))
        {
            let arch = self.arch(run.side);
            let code = &part.code[run.range.clone()];
            let address = part.address(run.range.start);
            let switching = arch.switching_calls(code, address);
            let (insns, _) = decode_all(arch, code, address);
            let calls = insns
                .iter()
                .filter_map(|insn| match insn.kind {
                    InsnKind::Call { target } => target,
                    InsnKind::Normal
                    | InsnKind::Unknown
                    | InsnKind::Jump { .. }
                    | InsnKind::Branch { .. }
                    | InsnKind::Return => None,
                })
                .filter(|target| !switching.contains(target));
            let (same, flipped) = match run.side {
                Side::Main => (&mut known.main, &mut known.other),
                Side::Other => (&mut known.other, &mut known.main),
            };
            same.extend(calls);
            flipped.extend(switching.iter().copied());
        }
        known
    }

    /// The runs of `part`, but for those inside a function of the set around
    /// them: a table of a `switch`, or a run of odd code. A branch before such
    /// a run goes past it, or it is short and no function ends where it starts.
    fn without_islands(&self, part: &Part<'_>, known: &KnownStarts) -> Vec<Run> {
        /// A longer run shows by its words alone that it is of its set.
        const LONGEST_ADRIFT: usize = 0x80;

        let mut runs = part.runs.clone();
        for index in 1..runs.len().saturating_sub(1) {
            let around = runs[index].side.flipped();
            let (before, island) = (&runs[index - 1], &runs[index]);
            if before.side != around || part.is_sure(island) {
                continue;
            }
            let is_adrift = island.range.len() <= LONGEST_ADRIFT
                && self.best_cut(part, before, island, known).is_none();
            if is_adrift || self.is_branched_across(part, before, island) {
                runs[index].side = around;
            }
        }
        joined(runs)
    }

    /// Whether a conditional branch at the end of `before` goes past `island`,
    /// which follows it.
    fn is_branched_across(&self, part: &Part<'_>, before: &Run, island: &Run) -> bool {
        /// How far a branch inside a function reaches, at the most that is
        /// looked for.
        const FARTHEST: usize = 0x1000;

        let around = self.arch(before.side);
        let from = before.range.start.max(island.range.start.saturating_sub(FARTHEST));
        let Some(code) = part.code.get(from..island.range.start) else { return false };
        let past = part.address(island.range.end)..part.address(island.range.end + FARTHEST);
        decode_all(around, code, part.address(from)).0.iter().any(|insn| {
            matches!(insn.kind, InsnKind::Branch { target: Some(target) } if past.contains(&target))
        })
    }

    /// Move each cut to where the function before it ends.
    fn settle(&self, part: &Part<'_>, runs: Vec<Run>, known: &KnownStarts) -> Vec<Run> {
        let mut settled: Vec<Run> = Vec::with_capacity(runs.len());
        let mut start = 0;
        for (index, run) in runs.iter().enumerate() {
            let end = match runs.get(index + 1) {
                Some(next) => {
                    let run = Run { side: run.side, range: start..run.range.end.max(start) };
                    self.best_cut(part, &run, next, known).unwrap_or(run.range.end)
                }
                None => part.code.len(),
            };
            if end > start {
                settled.push(Run { side: run.side, range: start..end });
                start = end;
            }
        }
        joined(settled)
    }

    /// The offset near the end of `before` where its code ends with a whole
    /// function and `after`, the run that follows, opens one, or `None` where
    /// there is no such place.
    fn best_cut(
        &self,
        part: &Part<'_>,
        before: &Run,
        after: &Run,
        known: &KnownStarts,
    ) -> Option<usize> {
        /// How much code before a cut is read. A load reaches a pool 4 KB
        /// ahead.
        const LOOK_BACK: usize = 0x1400;
        /// How far a cut can move.
        const FARTHEST: usize = 0x200;
        /// What a call or an export of the function after the cut is worth.
        const KNOWN: i32 = 400;
        /// What a frame that the function after the cut makes is worth.
        const FRAME: i32 = 200;
        /// What it is worth that the function before ends at the cut.
        const END: i32 = 150;
        /// What each instruction before that frame takes off.
        const LATE: i32 = 50;
        let (side, next) = (before.side, after.side);
        let (start, cut, end) = (before.range.start, before.range.end, after.range.end);
        let near = cut.saturating_sub(FARTHEST).max(start)..(cut + FARTHEST).min(end);
        let mut places =
            self.ends_of_functions(part, side, start.max(cut.saturating_sub(LOOK_BACK))..near.end);
        let starts = known.of(next);
        places.extend(
            starts
                .range(part.address(near.start)..part.address(near.end))
                .filter_map(|&address| part.offset(address)),
        );
        let ends: BTreeSet<usize> = places.iter().copied().collect();
        // A pool that the decoder does not connect to its load can hide the
        // end of a function. A frame made at once shows where the next opens.
        places.extend(
            near.clone()
                .step_by(WORD)
                .filter(|&place| self.before_frame(part, next, place) == Some(0)),
        );
        // What the words between the cut and `place` say against it.
        let cost = |place: usize| -> i32 {
            let (from, to) = (cut.min(place) / WORD, cut.max(place) / WORD);
            let sum: i32 = part.weights[from..to].iter().sum();
            let toward_next = if next == Side::Other { sum } else { -sum };
            // The words before the cut look like `side`, and those after it
            // like `next`.
            if place < cut { -toward_next } else { toward_next }
        };
        let opens = |place: usize| -> i32 {
            self.before_frame(part, next, place).map_or(0, |late| FRAME - LATE * late as i32)
                + i32::from(starts.contains(&part.address(place))) * KNOWN
                + i32::from(ends.contains(&place)) * END
        };
        let best = places
            .into_iter()
            .filter(|place| near.contains(place) && place.is_multiple_of(WORD))
            .max_by_key(|&place| {
                (opens(place) - cost(place), core::cmp::Reverse(place.abs_diff(cut)))
            })?;
        // The fill before a function goes with it: T32 pads with it, and in
        // A32 it reads as one more word of the function before.
        let (words, _) = part.code[start..best].as_chunks::<WORD>();
        let fill = words.iter().rev().take_while(|&&word| word == LLD_FILL).count();
        Some(best - fill * WORD)
    }

    /// The offsets in `range` where the code, read in `side`, has just
    /// returned or jumped away, past the pool and the padding that follow.
    fn ends_of_functions(&self, part: &Part<'_>, side: Side, range: Range<usize>) -> Vec<usize> {
        let arch = self.arch(side);
        let (insns, _) = decode_all(arch, &part.code[range.clone()], part.address(range.start));
        let regions = [(part.base, part.code)];
        let memory = Memory::new(&regions);
        let tables = arch.jump_tables(&memory, part.base..part.end(), &insns);
        let mut data: BTreeSet<u64> = arch.literal_pool_words(&insns).into_iter().collect();
        data.extend(tables.iter().flat_map(|table| table.words.clone().step_by(WORD)));
        insns
            .iter()
            .enumerate()
            .filter(|(_, insn)| matches!(insn.kind, InsnKind::Return | InsnKind::Jump { .. }))
            .filter_map(|(at, insn)| {
                let mut after = at + 1 + arch.delay_slots(insn);
                while insns
                    .get(after)
                    .is_some_and(|insn| data.contains(&insn.address) || arch.is_padding(insn))
                {
                    after += 1;
                }
                let last = insns.get(after - 1)?;
                part.offset(last.address + last.bytes_len as u64)
            })
            .map(|offset| offset.next_multiple_of(WORD))
            .collect()
    }
}

/// `runs`, with neighbours in one set joined.
fn joined(runs: Vec<Run>) -> Vec<Run> {
    let mut out: Vec<Run> = Vec::with_capacity(runs.len());
    for run in runs {
        match out.last_mut() {
            Some(last) if last.side == run.side => last.range.end = run.range.end,
            _ => out.push(run),
        }
    }
    out
}

/// Cut words of these `weights`, each positive where it looks like the other
/// set, into runs of one set, where the sum of the weights less the price of
/// the cuts is best.
fn runs(weights: &[i32]) -> Vec<(Side, Range<usize>)> {
    // The best sum of a cut into runs whose last is in each set, and for each
    // word and set, whether that run starts at the word.
    let (mut main, mut other) = (0i64, 0i64);
    let price = i64::from(CUT);
    let starts: Vec<(bool, bool)> = weights
        .iter()
        .map(|&weight| {
            let (from_other, from_main) = (other - price > main, main - price > other);
            let best_main = main.max(other - price) - i64::from(weight);
            let best_other = other.max(main - price) + i64::from(weight);
            (main, other) = (best_main, best_other);
            (from_other, from_main)
        })
        .collect();
    let mut side = if other > main { Side::Other } else { Side::Main };
    let mut end = weights.len();
    let mut runs = Vec::new();
    for (index, &(main_starts, other_starts)) in starts.iter().enumerate().rev() {
        let starts_here = match side {
            Side::Main => main_starts,
            Side::Other => other_starts,
        };
        if starts_here && index > 0 {
            runs.push((side, index..end));
            (side, end) = (side.flipped(), index);
        }
    }
    if end > 0 {
        runs.push((side, 0..end));
    }
    runs.reverse();
    runs
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)] // an image can hold one run
mod tests {
    use super::*;
    use hereticus_il::arch::arm32::{ARM32_BE8, ARM32_BE32, Arm32};
    use hereticus_il::arch::mips::Mips32;
    use hereticus_il::arch::mips16::Mips16;
    use hereticus_il::arch::thumb::Thumb2;

    const BASE: u64 = 0x1_0000;
    /// The bytes of each function of the images below.
    const FUNCTION: usize = 0x40;
    /// How many functions each run of the images below holds.
    const FUNCTIONS: usize = 8;
    /// Where the second run of an image starts.
    const SECOND: u64 = BASE + (FUNCTIONS * FUNCTION) as u64;
    const END: u64 = SECOND + (FUNCTIONS * FUNCTION) as u64;

    fn address_of(function: usize) -> u64 {
        BASE + (function * FUNCTION) as u64
    }

    /// `push {r4, lr}`, a call to `callee`, moves, and `pop {r4, pc}`.
    fn a32_function(address: u64, callee: u64) -> Vec<u8> {
        let distance = callee.wrapping_sub(address + 12);
        let call = match callee < SECOND {
            true => 0xeb00_0000 | (distance >> 2) as u32 & 0xff_ffff,
            false => 0xfa00_0000 | (distance >> 2) as u32 & 0xff_ffff,
        };
        let mut words = vec![0xe1a0_4000u32; FUNCTION / WORD];
        (words[0], words[1], words[FUNCTION / WORD - 1]) = (0xe92d_4010, call, 0xe8bd_8010);
        words.into_iter().flat_map(u32::to_le_bytes).collect()
    }

    /// The same in T32: `push {r4, lr}; mov r4, r0`, `bl`, loads and moves,
    /// and `pop {r4, pc}`.
    fn t32_function(address: u64, callee: u64) -> Vec<u8> {
        let distance = callee.wrapping_sub(address + 8);
        let mut halfwords = [0x4604u16, 0x6820].repeat(FUNCTION / WORD);
        halfwords[0] = 0xb510;
        halfwords[1] = 0x4604;
        halfwords[2] = 0xf000 | (distance >> 12) as u16 & 0x7ff;
        halfwords[3] = 0xf800 | (distance >> 1) as u16 & 0x7ff;
        halfwords[FUNCTION / 2 - 1] = 0xbd10;
        halfwords.into_iter().flat_map(u16::to_le_bytes).collect()
    }

    /// A run of A32 functions, then one of T32, where each function of a run
    /// calls the one that `callee` gives.
    fn arm_image<Callee: Fn(usize) -> usize>(callee: Callee) -> Vec<u8> {
        (0..2 * FUNCTIONS)
            .flat_map(|at| {
                let (address, callee) = (address_of(at), address_of(callee(at)));
                match at < FUNCTIONS {
                    true => a32_function(address, callee),
                    false => t32_function(address, callee),
                }
            })
            .collect()
    }

    /// `at` calls the function after it in its own run.
    fn neighbour(at: usize) -> usize {
        at / FUNCTIONS * FUNCTIONS + (at + 1) % FUNCTIONS
    }

    /// The parts in the other set, with no function exported.
    fn found(arch: &dyn Recovery, code: &[u8]) -> Vec<Range<u64>> {
        let hints = Hints { exported: &[], in_other: &BTreeSet::new() };
        other_ranges(arch, &[(BASE, code)], hints)
    }

    /// `code` with the bytes of each word, or halfword, in the other order.
    fn swapped(code: &[u8], width: usize) -> Vec<u8> {
        code.chunks(width).flat_map(|unit| unit.iter().rev().copied()).collect()
    }

    #[test]
    fn a_run_that_blx_calls_is_in_the_other_set() {
        let image = arm_image(|at| if at < FUNCTIONS { at + FUNCTIONS } else { neighbour(at) });
        assert_eq!(found(&Arm32, &image), [SECOND..END]);
    }

    /// The libraries that call each other through a PLT alone have no `blx`.
    #[test]
    fn a_run_whose_functions_call_each_other_is_in_the_other_set() {
        assert_eq!(found(&Arm32, &arm_image(neighbour)), [SECOND..END]);
    }

    /// Whichever set the image is read in, the cut is the same.
    #[test]
    fn the_main_set_is_a_guess() {
        assert_eq!(found(&Thumb2, &arm_image(neighbour)), [BASE..SECOND]);
    }

    /// A BE8 image stores its code little endian, and a BE32 image big endian.
    #[test]
    fn a_big_endian_image_is_cut_as_well() {
        let image = arm_image(neighbour);
        let (a32, t32) = image.split_at((SECOND - BASE) as usize);
        let big = [swapped(a32, 4), swapped(t32, 2)].concat();
        assert_eq!(found(&ARM32_BE32, &big), [SECOND..END]);
        assert_eq!(found(&ARM32_BE8, &image), [SECOND..END]);
    }

    #[test]
    fn an_image_of_one_set_is_not_cut() {
        let image = arm_image(neighbour);
        let (a32, t32) = image.split_at((SECOND - BASE) as usize);
        assert_eq!(found(&Arm32, a32), []);
        assert_eq!(found(&Thumb2, t32), []);
    }

    /// Text and random words look like T32, but no call leads to a function
    /// in them.
    #[test]
    fn data_after_a32_code_is_not_code() {
        let mut image = arm_image(neighbour);
        image.truncate((SECOND - BASE) as usize);
        image.extend(b"cannot open the file: no such file or directory\0".repeat(40));
        assert_eq!(found(&Arm32, &image), []);
    }

    /// One exported function names the set of the run around it.
    #[test]
    fn an_export_in_the_other_set_is_enough() {
        let nowhere = 1000;
        let image = arm_image(|_| nowhere);
        assert_eq!(found(&Arm32, &image), []);
        let export = SECOND..SECOND + FUNCTION as u64;
        let in_other = BTreeSet::from([SECOND]);
        let hints = Hints { exported: &[export], in_other: &in_other };
        assert_eq!(other_ranges(&Arm32, &[(BASE, &image)], hints), [SECOND..END]);
    }

    /// `addiu sp, sp, -32`, `sw ra`, a `jalx` to the MIPS16e function
    /// `callee`, moves, and the return.
    fn mips32_function(callee: u64) -> Vec<u32> {
        let mut words = vec![0x0080_8025; FUNCTION / WORD];
        words[0] = 0x27bd_ffe0;
        words[1] = 0xafbf_001c;
        words[2] = 0x7400_0000 | (callee >> 2) as u32 & 0x3ff_ffff;
        words[3] = 0;
        let last = words.len();
        words[last - 3] = 0x8fbf_001c;
        words[last - 2] = 0x03e0_0008;
        words[last - 1] = 0x27bd_0020;
        words
    }

    /// `save ra, 32`, loads and moves, `restore ra, 32` and `jrc ra`.
    fn mips16_function() -> Vec<u16> {
        let mut halfwords = [0x9a40u16, 0x6702].repeat(FUNCTION / WORD);
        halfwords[0] = 0x64c4;
        halfwords[FUNCTION / 2 - 2] = 0x6444;
        halfwords[FUNCTION / 2 - 1] = 0xe8a0;
        halfwords
    }

    #[test]
    fn a_run_that_jalx_calls_is_in_the_other_set() {
        let words: Vec<u32> =
            (FUNCTIONS..2 * FUNCTIONS).flat_map(|at| mips32_function(address_of(at))).collect();
        let halfwords: Vec<u16> = (0..FUNCTIONS).flat_map(|_| mips16_function()).collect();
        let little: Vec<u8> = words
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .chain(halfwords.iter().flat_map(|half| half.to_le_bytes()))
            .collect();
        let big: Vec<u8> = words
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .chain(halfwords.iter().flat_map(|half| half.to_be_bytes()))
            .collect();
        assert_eq!(found(&Mips32::LITTLE, &little), [SECOND..END]);
        assert_eq!(found(&Mips32::BIG, &big), [SECOND..END]);
    }

    /// Any bytes at any address give ranges that are in order, whole words
    /// and inside the image.
    #[test]
    fn any_bytes_give_ranges_inside_the_image() {
        bolero::check!().with_type::<(Vec<u32>, u16, bool)>().for_each(|(words, base, is_high)| {
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let low = u64::from(*base) * WORD as u64;
            let base = if *is_high { u64::from(u32::MAX - 3) - low } else { low };
            let image = arm_image(neighbour);
            let regions = [(base, code.as_slice()), (BASE << 8, image.as_slice())];
            let hints = Hints { exported: &[], in_other: &BTreeSet::new() };
            for arch in [&Arm32 as &dyn Recovery, &Thumb2, &Mips32::LITTLE, &Mips16::BIG] {
                let ranges = other_ranges(arch, &regions, hints);
                for (region, bytes) in regions {
                    let end = region + bytes.len() as u64;
                    let mut last = region;
                    for range in ranges.iter().filter(|range| (region..end).contains(&range.start))
                    {
                        assert!(last <= range.start && range.start < range.end);
                        assert!(range.end <= end);
                        assert!((range.start - region).is_multiple_of(WORD as u64));
                        last = range.end;
                    }
                }
            }
        });
    }

    /// The runs cover the words in order, in sets that alternate, and no cut
    /// into one run has a better sum.
    #[test]
    fn runs_cover_the_words_and_beat_one_run() {
        bolero::check!().with_type::<Vec<i16>>().for_each(|weights| {
            let weights: Vec<i32> = weights.iter().map(|&weight| weight.into()).collect();
            let runs = runs(&weights);
            let covered: Vec<usize> = runs.iter().flat_map(|(_, words)| words.clone()).collect();
            assert!(covered.into_iter().eq(0..weights.len()));
            assert!(runs.windows(2).all(|pair| pair[0].0 != pair[1].0));
            let sum: i64 = runs
                .iter()
                .map(|(side, words)| {
                    let sum: i64 = weights[words.clone()].iter().copied().map(i64::from).sum();
                    if *side == Side::Other { sum } else { -sum }
                })
                .sum();
            let whole: i64 = weights.iter().copied().map(i64::from).sum();
            let price = i64::from(CUT) * (runs.len() as i64 - 1).max(0);
            assert!(sum - price >= whole.abs());
        });
    }

    /// A stub of the linker between two runs of the other set stays in its
    /// own, though nothing shows that a function ends before it.
    #[test]
    fn a_veneer_among_the_other_set_is_not_merged() {
        let image = arm_image(neighbour);
        let (a32, t32) = image.split_at((SECOND - BASE) as usize);
        let veneer: Vec<u8> = [0xe59f_c004u32, 0xe08f_c00c, 0xe12f_ff1c, 0x1235]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let pool = 0x0001_4b0cu32.to_le_bytes();
        let mixed = [a32, t32, &pool, &veneer, t32].concat();
        let stub = END + 4;
        let ranges = found(&Arm32, &mixed);
        assert!(ranges.iter().any(|range| range.start == stub + veneer.len() as u64));
        assert!(ranges.iter().all(|range| !range.contains(&stub)));
    }

    #[test]
    fn a_few_odd_words_make_no_run() {
        let mut weights = vec![-20; 100];
        weights[50..55].fill(20);
        assert_eq!(runs(&weights), [(Side::Main, 0..100)]);
        weights[50..70].fill(20);
        assert_eq!(
            runs(&weights),
            [(Side::Main, 0..50), (Side::Other, 50..70), (Side::Main, 70..100)]
        );
    }

    /// Each stub between the two sets, as each linker writes it, is known by
    /// its shape.
    #[test]
    fn veneers_are_known_by_their_shape() {
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        let gnu_pic = [0xe59f_c004, 0xe08f_c00c, 0xe12f_ff1c, 0x0000_1235];
        let gnu = [0xe59f_c000, 0xe12f_ff1c, 0x0000_1235];
        let lld = [0xe301_c234, 0xe340_c001, 0xe08c_c00f, 0xe12f_ff1c];
        for stub in [&gnu_pic[..], &gnu, &lld] {
            let code = [words(&[0xe1a0_0000]), words(stub)].concat();
            assert_eq!(Arm32.veneers(&code, BASE), [BASE + 4..BASE + code.len() as u64]);
        }
        assert_eq!(Arm32.veneers(&words(&[0xe59f_c004, 0xe08f_c00c]), BASE), []);

        // `movw ip, 0; movt ip, 0; add ip, pc; bx ip`.
        let thunk = words(&[0x0c00_f240, 0x0c00_f2c0, 0x4760_44fc]);
        assert_eq!(Thumb2.veneers(&thunk, BASE), [BASE..BASE + 12]);
        assert_eq!(Thumb2.veneers(&thunk[..8], BASE), []);
    }

    #[test]
    fn a_call_that_switches_names_where_it_lands() {
        // `blx` to 0x10010, and with bit 24 set to the halfword after.
        let code: Vec<u8> =
            [0xfa00_0002u32, 0xfb00_0001].iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(Arm32.switching_calls(&code, BASE), [BASE + 0x10, BASE + 0x12]);
        // `jalx 0x10040`.
        let jalx = (0x7400_0000u32 | 0x1_0040 >> 2).to_le_bytes();
        assert_eq!(Mips32::LITTLE.switching_calls(&jalx, BASE), [BASE + 0x40]);
    }

    /// `ldr r0, [pc, 4]; add r0, pc, r0; bx lr` and the distance.
    #[test]
    fn a_pool_word_that_a32_adds_to_pc_is_a_distance() {
        let code: Vec<u8> = [0xe59f_0004u32, 0xe08f_0000, 0xe12f_ff1e, 0xab89]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let (insns, _) = decode_all(&Arm32, &code, BASE);
        assert_eq!(Arm32.distance_words(&code, &insns), BTreeSet::from([BASE + 12]));
    }

    #[test]
    fn the_preamble_of_the_global_pointer_opens_mips32_code() {
        let code: Vec<u8> = [0, 0x3c1c_0002u32, 0x279c_8000, 0x0399_e021]
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect();
        assert_eq!(Mips32::BIG.entry_sequences(&code, BASE), [BASE + 4]);
        assert_eq!(Mips32::LITTLE.entry_sequences(&code, BASE), []);
    }
}
