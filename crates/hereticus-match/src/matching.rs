//! Pair the functions of one binary with the functions of another.
//!
//! Matching runs as an ordered cascade. Each stage pairs the functions it is
//! sure about, removes them from the pool, and leaves the rest to the next
//! stage. Stages run from most reliable to least, so a confident answer is
//! never overruled by a guess.
//!
//! The order matters for cost as well as accuracy. Early stages are hashes and
//! run in linear time. Only what survives them reaches the scoring stage,
//! which compares every remaining pair.
//!
//! Matching says *which* function became which. It does not say whether the
//! function changed: two matched functions can still differ, and
//! [`Match::changed`] reports that.
//!
//! The cascade and its stages are in `cascade`, and the scores they choose
//! by in `score`. `change` tells how a pair differs, `near_miss` finds the
//! closest candidate of a function left unpaired, `align` aligns two bodies,
//! and `lines` shows the diff of a pair.

use core::hash::BuildHasherDefault;
use std::collections::HashMap;

use hereticus_memory::{AddressSpace, Contents};
use rayon::prelude::*;
use smallvec::SmallVec;

use crate::norm::{
    FlowShape, NormInsn, OperandShape, constant_signature, flow_features,
    normalize_body_with_sources,
};
use hereticus_callees::{Callee, call_sites_in};
use hereticus_il::arch::InsnKind;
use hereticus_image::{Binary, FoundBy, Function, Isa};
use hereticus_recovery::arch::{Memory, decode_all};
pub use hereticus_view::PairedLabels;

mod align;
mod bounded;
mod cascade;
mod change;
mod excerpt;
mod exits;
mod files;
mod lines;
mod motion;
mod moved;
mod near_miss;
mod score;
mod tables;

use cascade::Cascade;
pub use excerpt::{Excerpt, ExcerptError, ExcerptLine, Extent, Start, excerpt};
pub use lines::{
    DiffLine, LinePlace, View, decode_shown, instruction_diff, instruction_diff_in, line_places,
};
pub use motion::{FEWEST_MOVED_LINES, Motion, motions};
pub use score::similarity;
use score::{CLOSE_SIMILARITY, FLOW_DEPTH, LARGEST_PLAIN_CONSTANT, sorted_shared};

/// How confident a pairing is, and what justified it.
///
/// The order of the variants is the order of the cascade, so a stronger reason
/// sorts before a weaker one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Confidence {
    /// Two stubs of one import, as the linker names it. See
    /// `Cascade::pair_stubs_by_import`.
    SameImport,
    /// The machine code is byte for byte the same.
    IdenticalCode,
    /// The normalized instructions agree exactly.
    IdenticalShape,
    /// The names agree, and no stronger reason applied.
    SameName,
    /// One of a group of functions with the same normalized instructions,
    /// paired with its counterpart by the texts beside it in a record of
    /// the data, as the name of an option. See `Cascade::twins_by_rows`.
    SameRowText,
    /// One of a group of functions with the same normalized instructions,
    /// paired with its counterpart by its slot in the vtable of a class
    /// that its type information names. See `Cascade::twins_by_classes`.
    SameClassSlot,
    /// One of a group of functions with the same normalized instructions,
    /// paired with the one counterpart that holds the same field offsets
    /// and constants. See `Cascade::twins_by_values`.
    TwinByValues,
    /// One of a group of functions with the same normalized instructions,
    /// paired with its counterpart by position. See
    /// `Cascade::match_twins_in_order`.
    TwinInOrder,
    /// Twins in the same slot of two tables of functions that firmer pairs
    /// join, as a vtable. See `Cascade::pair_by_tables`.
    SameTable,
    /// The two alone hold a text or a constant on both sides. See
    /// `Cascade::pair_by_unique_references`.
    SameReferences,
    /// Calls from functions paired on firmer ground reach these two, where a
    /// weaker reason had paired each with another. See
    /// `Cascade::pair_by_callers`.
    SameCallers,
    /// The two sit in the same place between pairs on both sides. See
    /// `Cascade::pair_by_layout`.
    SameLayout,
    /// The normalized instructions are similar enough to pair.
    Similar,
}

impl Confidence {
    /// Report whether this pairing used the symbol name.
    ///
    /// A stripped binary has no names to use, so a caller that wants to know
    /// how it would do without them can ask.
    pub fn used_name(self) -> bool {
        self == Self::SameName
    }

    /// Report whether this pairing rests on evidence that other pairs, or
    /// the source files, can overrule: similar code, a place, callers or
    /// references.
    fn is_weak(self) -> bool {
        match self {
            Self::Similar | Self::SameLayout | Self::SameCallers | Self::SameReferences => true,
            Self::SameImport
            | Self::IdenticalCode
            | Self::IdenticalShape
            | Self::SameName
            | Self::SameRowText
            | Self::SameClassSlot
            | Self::TwinByValues
            | Self::TwinInOrder
            | Self::SameTable => false,
        }
    }

    /// What this pairing rests on.
    pub fn evidence(self) -> Evidence {
        match self {
            Self::SameCallers | Self::SameReferences | Self::SameLayout => Evidence::Context,
            Self::SameImport
            | Self::IdenticalCode
            | Self::IdenticalShape
            | Self::SameName
            | Self::SameRowText
            | Self::SameClassSlot
            | Self::TwinByValues
            | Self::TwinInOrder
            | Self::SameTable
            | Self::Similar => Evidence::Code,
        }
    }
}

/// What a pairing rests on.
///
/// Over the OpenWrt kernels, as `tests/truth_kernels.rs` judges them, the
/// pairs by callers were wrong 8.3% of the time, by references 3.9% and by
/// place 2.8%, where each stage that compares the code was wrong 1.0% of
/// the time or less. Within a stage, the score does not tell a right pair
/// from a wrong one (RESEARCH.md, "The kernel upgrades, checked again").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// The code of the two functions, or their names.
    Code,
    /// Only what calls them, what they point at, or where they sit.
    Context,
}

/// One pair of functions, and what happened to it.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Match {
    /// Index into the functions of the first binary.
    pub before: usize,
    /// Index into the functions of the second binary.
    pub after: usize,
    /// Why these two were paired.
    pub confidence: Confidence,
    /// Similarity of the normalized bodies, from 0.0 to 1.0.
    pub score: f64,
    /// Whether the pair differs in any way a reader would care about.
    pub changed: Changed,
    /// How many instructions the edit added, removed and rewrote.
    pub edits: Edits,
    /// What kind of code the edit touched.
    pub kinds: EditKinds,
    /// The instructions the later build added, with more weight where the
    /// addition is rare among the changed pairs.
    ///
    /// This is [`Edits::added`], plus ln((N + 1) / (n + 1)) for each
    /// instruction the later body holds more of, where N is the number of
    /// changed pairs and n the number of those that add the same
    /// instruction, with many copies of one instruction weighed as
    /// `saturated` says. Another compiler or another flag adds the same
    /// instructions to many functions, and a fix adds its own to few. Zero
    /// for a pair that did not change.
    ///
    /// Measured on four published fixes, this put the fix of
    /// CVE-2025-24257 at row 6 where [`Edits::added`] put it at row 19, and
    /// the others within one row of where they were. Over the backports
    /// built two ways, it lifts the fixes that rank worst, but some fall
    /// from row 1 to row 2.
    ///
    /// See RESEARCH.md, entry 6: this is the inverse document frequency of
    /// information retrieval, over the instructions each pair added.
    pub rarity: f64,
    /// Calls that the edit kept in place but turned into their bounded
    /// form, as `strcmp` into `strncmp`: see [`bounded`].
    pub bounded_calls: usize,
    /// Conditional branches that the edit added, and from which one way
    /// leaves the function within a few instructions: the check that a fix
    /// adds before an early return. See [`exits`].
    pub early_exits: usize,
    /// The added lines of the high IL whose shape no removed line of the
    /// pair has, as [`new_lines`] counts them, once
    /// [`Diff::count_new_high_il`] has run. It counts only the pairs that
    /// add an instruction, and leaves the rest `None`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub new_high_il: Option<usize>,
}

/// The size of an edit, in normalized instructions.
///
/// The score says how alike two functions are; this says how much work the
/// difference amounts to. A function at 0.98 that rewrote forty instructions
/// deserves a reader's attention before one at 0.98 that rewrote one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Edits {
    /// Instructions the later build has and the earlier one does not.
    pub added: usize,
    /// Instructions the earlier build has and the later one does not.
    pub removed: usize,
    /// Instructions present in both, in the same place, that differ.
    pub edited: usize,
}

impl Edits {
    /// Report whether the two bodies are the same size.
    ///
    /// A function that only rewrote instructions kept its length, which is a
    /// different kind of edit from one that grew or shrank.
    pub fn same_length(self) -> bool {
        self.added == 0 && self.removed == 0
    }

    /// How many instructions the edit touched in total.
    pub fn total(self) -> usize {
        self.added + self.removed + self.edited
    }
}

/// What kind of code an edit touched.
///
/// [`Edits`] says how much changed and [`Changed`] says how much to care. This
/// says *what*: a function that gained a branch reads differently from one
/// that moved a constant, even when both touched one instruction.
///
/// An instruction falls in exactly one kind, chosen by the order the variants
/// are declared, so the counts sum to the instructions the edit touched. The
/// order puts control flow first because it is what changes behavior.
///
/// See RESEARCH.md, A12.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum EditKind {
    /// A conditional branch: a gate the code did not have, or lost.
    Branch,
    /// A call to another function.
    Call,
    /// A call kept in place that now reaches a different function.
    ///
    /// Reported on its own axis, as [`EditKind::Constant`] is: normalizing
    /// hides a call target on purpose, because a callee moves whenever code
    /// before it grows, so such a call is never added, removed or rewritten.
    /// See [`EditKinds::callees`].
    Callee,
    /// An unconditional jump or a return.
    Jump,
    /// A read or write through memory.
    Memory,
    /// A stored value, with the instructions around it untouched.
    ///
    /// Reported on its own axis from the rest: a changed threshold leaves
    /// every instruction in place, so it never reaches the counts in
    /// [`Edits`]. See [`EditKinds::constants`].
    Constant,
    /// A text the function points at, such as a format or a message.
    ///
    /// Reported on its own axis, as [`EditKind::Constant`] is: normalizing
    /// hides the address of the text, so no instruction changes. See
    /// [`EditKinds::texts`].
    Text,
    /// Anything the decoder could read that fits no other kind.
    Other,
    /// Bytes the decoder cannot read, which may be data rather than code.
    Opaque,
}

/// How many instructions of each kind an edit touched.
///
/// The first six counts partition the instructions [`Edits`] counted, so they
/// sum to `Edits::total`. The constant count stands apart: normalizing hides a
/// constant on purpose, so an instruction whose value changed stays in place
/// and is never added, removed or rewritten.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct EditKinds {
    /// Conditional branches added, removed or rewritten.
    pub branches: usize,
    /// Calls added, removed or rewritten.
    pub calls: usize,
    /// Jumps and returns added, removed or rewritten.
    pub jumps: usize,
    /// Memory accesses added, removed or rewritten.
    pub memory: usize,
    /// Other readable instructions added, removed or rewritten.
    pub other: usize,
    /// Undecodable words added, removed or rewritten.
    pub opaque: usize,
    /// Instructions kept in place whose stored constants changed.
    ///
    /// Outside the sum above, because such an instruction did not move.
    pub constants: usize,
    /// Calls kept in place that reach a different function.
    ///
    /// Outside the sum above, for the same reason as `constants`.
    pub callees: usize,
    /// Texts the function points at that differ.
    ///
    /// Outside the sum above, for the same reason as `constants`.
    pub texts: usize,
    /// Calls the later build added, or put where the earlier build had
    /// another kind of instruction.
    ///
    /// This less `calls_removed` is how many more calls the later body
    /// holds than the earlier one.
    /// `calls` counts a rewrite by the later instruction only, so it can
    /// leave out a call that `calls_removed` counts.
    pub calls_added: usize,
    /// Calls the later build removed, or put another kind of instruction in
    /// the place of.
    pub calls_removed: usize,
    /// Conditional branches the later build added, or put where the earlier
    /// build had another kind of instruction. As `calls_added`.
    pub branches_added: usize,
    /// Conditional branches the later build removed, or put another kind of
    /// instruction in the place of.
    pub branches_removed: usize,
}

impl EditKinds {
    /// Add one instruction of the given kind.
    fn add(&mut self, kind: EditKind) {
        let count = match kind {
            EditKind::Branch => &mut self.branches,
            EditKind::Call => &mut self.calls,
            EditKind::Callee => &mut self.callees,
            EditKind::Jump => &mut self.jumps,
            EditKind::Memory => &mut self.memory,
            EditKind::Constant => &mut self.constants,
            EditKind::Text => &mut self.texts,
            EditKind::Other => &mut self.other,
            EditKind::Opaque => &mut self.opaque,
        };
        *count += 1;
    }

    /// Count an instruction that only the later build has, in the place
    /// of `replaced` where it took the place of one.
    fn add_gained(&mut self, gained: EditKind, replaced: Option<EditKind>) {
        self.add(gained);
        if replaced == Some(gained) {
            return;
        }
        if let Some(replaced) = replaced {
            self.count_lost(replaced);
        }
        match gained {
            EditKind::Call => self.calls_added += 1,
            EditKind::Branch => self.branches_added += 1,
            EditKind::Callee
            | EditKind::Jump
            | EditKind::Memory
            | EditKind::Constant
            | EditKind::Text
            | EditKind::Other
            | EditKind::Opaque => {}
        }
    }

    /// Count an instruction that only the earlier build has.
    fn add_lost(&mut self, lost: EditKind) {
        self.add(lost);
        self.count_lost(lost);
    }

    fn count_lost(&mut self, lost: EditKind) {
        match lost {
            EditKind::Call => self.calls_removed += 1,
            EditKind::Branch => self.branches_removed += 1,
            EditKind::Callee
            | EditKind::Jump
            | EditKind::Memory
            | EditKind::Constant
            | EditKind::Text
            | EditKind::Other
            | EditKind::Opaque => {}
        }
    }

    /// Every kind that appears, most telling first.
    ///
    /// The order follows [`EditKind`], so a reader sees control flow before
    /// bookkeeping.
    pub fn present(self) -> impl Iterator<Item = (EditKind, usize)> {
        [
            (EditKind::Branch, self.branches),
            (EditKind::Call, self.calls),
            (EditKind::Callee, self.callees),
            (EditKind::Jump, self.jumps),
            (EditKind::Memory, self.memory),
            (EditKind::Constant, self.constants),
            (EditKind::Text, self.texts),
            (EditKind::Other, self.other),
            (EditKind::Opaque, self.opaque),
        ]
        .into_iter()
        .filter(|(_, count)| *count > 0)
    }

    /// Report whether the edit touched control flow.
    ///
    /// A changed branch, call or jump can change what the function does for
    /// some input, which a changed constant or a moved load cannot.
    pub fn touches_control_flow(self) -> bool {
        self.branches > 0 || self.calls > 0 || self.callees > 0 || self.jumps > 0
    }
}

/// Work out which kind an instruction belongs to.
///
/// Control flow decides first, because it is what changes behavior. An
/// instruction that moves no control is classified by its operands, where a
/// memory reference outranks the rest.
fn kind_of(insn: &NormInsn) -> EditKind {
    match insn.flow {
        FlowShape::Branch => return EditKind::Branch,
        FlowShape::Call => return EditKind::Call,
        FlowShape::Jump | FlowShape::Return => return EditKind::Jump,
        FlowShape::Opaque => return EditKind::Opaque,
        FlowShape::Linear => {}
    }

    let touches_memory = insn.operands.iter().any(|shape| match shape {
        OperandShape::Memory | OperandShape::StackSlot => true,
        OperandShape::Register
        | OperandShape::VectorRegister
        | OperandShape::StackPointer
        | OperandShape::Immediate(_)
        | OperandShape::Target
        | OperandShape::RegisterList
        | OperandShape::Other => false,
    });

    if touches_memory { EditKind::Memory } else { EditKind::Other }
}

/// Whether a matched pair differs, and how.
///
/// A pair can match and still differ. Normalizing hides the detail a compiler
/// picks freely, so two functions that normalize alike can still hold
/// different constants.
///
/// The variants rise in how much a reader should care, so
/// `Changed::No < Changed::Reordered < Changed::Data < Changed::InDetail <
/// Changed::Unreadable < Changed::Yes`.
///
/// See RESEARCH.md, A12.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Changed {
    /// Nothing a reader would call a change.
    ///
    /// Either the machine code is identical, or it differs only in what
    /// normalizing hides on purpose, such as which register holds a value.
    No,
    /// The same instructions in a different order.
    ///
    /// A compiler reorders freely, so this is usually not a real edit. It is
    /// reported separately rather than hidden, because a reordering can also
    /// come from an edit that moved code.
    Reordered,
    /// The pair looks like data rather than code, and its bytes differ.
    ///
    /// A scan reads the tables after the last function of a region as more of
    /// that function. Every release changes thousands of their words, which
    /// would put them above every real edit. See [`hereticus_arch::Arch::contents`].
    Data,
    /// The instructions agree but their constants do not.
    ///
    /// This is the shape a changed threshold or a changed magic number takes.
    InDetail,
    /// The difference sits in bytes the decoder cannot read.
    ///
    /// Two unrelated things produce this, and nothing local tells them apart:
    /// a word of **data** stored among the code, and an **instruction** from
    /// an extension the decoder does not implement. Measured on the test
    /// corpus, `array_max` rewritten as `array_min` differs in three opaque
    /// words of NEON, which is the same shape a changed table entry takes.
    ///
    /// So this variant claims only what it can prove: the bytes differ, and
    /// the tool cannot say what they mean. A reader who needs to know must
    /// open a disassembler. Saying that plainly is worth a variant, because
    /// 1039 of the 5650 differing functions in a measured kernel
    /// pair are in this position and were previously indistinguishable from
    /// the 1513 that hold a readable edit.
    Unreadable,
    /// The instructions themselves differ.
    Yes,
}

/// Count the added lines of a diff whose shape no removed line has.
///
/// The shape of a line takes each number out, and with it the number of
/// each register, so `r1 = 0` removed and `r0 = 0` added cancel. Each
/// removed line cancels one added line of its shape at most. A line kept
/// in place with another constant, [`DiffLine::Changed`], is not added.
pub fn new_lines(lines: &[DiffLine]) -> usize {
    let mut balance: HashMap<String, isize> = HashMap::new();
    for line in lines {
        match line {
            DiffLine::Added(text) => *balance.entry(shape(text)).or_default() += 1,
            DiffLine::Removed(text) => *balance.entry(shape(text)).or_default() -= 1,
            DiffLine::Same(_) | DiffLine::Changed { .. } => {}
        }
    }
    balance.values().map(|&count| count.max(0).unsigned_abs()).sum()
}

/// `text` with each number as `#`: a run that starts with a digit, and
/// goes on through the hex digits and the `x` of `0x` after it.
fn shape(text: &str) -> String {
    let mut shaped = String::with_capacity(text.len());
    let mut in_number = false;
    for c in text.chars() {
        let goes_on = in_number && (c.is_ascii_hexdigit() || c == 'x');
        if c.is_ascii_digit() || goes_on {
            if !in_number {
                shaped.push('#');
            }
            in_number = true;
        } else {
            in_number = false;
            shaped.push(c);
        }
    }
    shaped
}

/// A function with no counterpart, and the closest thing to one.
///
/// A function can go unmatched because it really was removed or added, or
/// because the two builds compiled it too differently to recognize. Those need
/// different responses from a reader, and the score separates them: a near miss
/// at 0.38 is worth opening a disassembler for, one at 0.02 is not.
///
/// The same shape serves both directions. For a removed function the candidate
/// is in the second binary; for an added one it is in the first. Which binary
/// each index reads holds is fixed by the list the miss came from.
///
/// Reporting the score costs nothing. It was computed while matching and then
/// thrown away.
///
/// See RESEARCH.md, A14.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NearMiss {
    /// The unmatched function this candidate is for, in its own binary.
    pub unmatched: usize,
    /// The closest candidate in the other binary, if any was scored.
    pub best: Option<usize>,
    /// How close that candidate came, from 0.0 to 1.0.
    pub score: f64,
    /// The unmatched function of the other binary that sits in the same
    /// place, between the same two pairs, if one does.
    ///
    /// A fix can rewrite a function so much that no score pairs it, or split
    /// it in two. Its place still shows where it went. This is a hint, not a
    /// pair: measured over the backports, 61% of these hints are right. See
    /// `Cascade::same_places` and RESEARCH.md, entry 7.
    pub in_place: Option<usize>,
}

/// The result of comparing two binaries.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Diff {
    /// Pairs of functions, strongest reason first.
    pub matched: Vec<Match>,
    /// Functions of the first binary with no counterpart.
    pub removed: Vec<usize>,
    /// Functions of the second binary with no counterpart.
    pub added: Vec<usize>,
    /// Whether each removed function holds code or data, in the same order
    /// as [`Diff::removed`].
    ///
    /// A raw image holds its headers and read-only data among its code, and
    /// they move when the code before them grows, so data goes and comes as
    /// code does. See [`hereticus_arch::Arch::contents`].
    pub removed_contents: Vec<Contents>,
    /// Whether each added function holds code or data, in the same order as
    /// [`Diff::added`].
    pub added_contents: Vec<Contents>,
    /// For each removed function, the candidate that came closest.
    ///
    /// In the same order as [`Diff::removed`].
    pub near_misses: Vec<NearMiss>,
    /// For each added function, the candidate that came closest.
    ///
    /// The mirror of [`Diff::near_misses`]: the candidate is a function of the
    /// first binary. An added function with no close candidate is real new
    /// code; one with a close candidate is likely a function the cascade could
    /// not pair, not truly new. In the same order as [`Diff::added`].
    pub added_near_misses: Vec<NearMiss>,
}

impl Diff {
    /// The label of each stripped function of `after`, as its pair in
    /// `before` names it.
    pub fn paired_labels(&self, before: &Binary, after: &Binary) -> PairedLabels {
        PairedLabels::of_pairs(
            self.matched
                .iter()
                .map(|pair| (&before.functions[pair.before], &after.functions[pair.after])),
        )
    }

    /// Mark as unchanged each changed pair whose high IL is the same on both
    /// sides, and return how many it marked.
    ///
    /// Such a pair moved only registers, stack slots or the order of its
    /// code, which a compiler does on its own. Measured on the Ubuntu
    /// security updates, these were 17% of the changed pairs, and no fix
    /// was among them. A data region and an unreadable difference keep
    /// their verdict: the high IL cannot show what changed in them. The
    /// high IL of a large function takes long, so this is a step to ask
    /// for. See RESEARCH.md, "Ranking and hiding the changed rows by the
    /// high IL".
    pub fn settle_same_high_il(&mut self, before: &Binary, after: &Binary) -> usize {
        let paired = self.paired_labels(before, after);
        // Filled here, before the parallel work, so that no thread of the
        // global pool stops to wait while another fills the `OnceLock`.
        before.calls.get_or_init(|| hereticus_view::call_facts(before));
        after.calls.get_or_init(|| hereticus_view::call_facts(after));
        let same: Vec<usize> = self
            .matched
            .par_iter()
            .enumerate()
            .filter(|(_, pair)| match pair.changed {
                Changed::Reordered | Changed::InDetail | Changed::Yes => true,
                Changed::No | Changed::Data | Changed::Unreadable => false,
            })
            // A call or a conditional branch added or removed is a line of
            // the high IL too. This skips half of the pairs at no cost: on
            // the backports and the Ubuntu updates, 5 of 1531 pairs that
            // read the same as high IL added or removed one.
            .filter(|(_, pair)| {
                let kinds = pair.kinds;
                kinds.calls_added
                    + kinds.calls_removed
                    + kinds.branches_added
                    + kinds.branches_removed
                    == 0
            })
            // An instruction in the same place with a different constant changed a
            // value, which the high IL can miss. On the backports and the Ubuntu
            // updates, 24 of 1526 pairs that read the same changed a constant.
            .filter(|(_, pair)| pair.kinds.constants == 0)
            .filter(|(_, pair)| {
                let lines = instruction_diff_in(
                    View::Hil,
                    Some(&paired),
                    before,
                    pair.before,
                    after,
                    pair.after,
                );
                // A high IL that shows no line says nothing of the code.
                !lines.is_empty()
                    && lines.iter().all(|line| match line {
                        DiffLine::Same(_) => true,
                        DiffLine::Added(_) | DiffLine::Removed(_) | DiffLine::Changed { .. } => {
                            false
                        }
                    })
            })
            .map(|(index, _)| index)
            .collect();
        for &index in &same {
            self.matched[index].changed = Changed::No;
        }
        same.len()
    }

    /// Count the new lines of the high IL of each changed pair that adds an
    /// instruction, into [`Match::new_high_il`].
    ///
    /// An order by the smaller of this count and [`Edits::added`] ranks a
    /// pair high only where both views see new code. Another allocation of
    /// the registers adds and removes lines that differ only in a register
    /// number, which cancel here; a field put into a structure moves the
    /// constants of many lines, which the high IL shows as rewritten, not
    /// added. A pair that adds no instruction ranks by 0 whatever this
    /// count is, so it is not counted. See RESEARCH.md, "Ranking and hiding
    /// the changed rows by the high IL".
    pub fn count_new_high_il(&mut self, before: &Binary, after: &Binary) {
        let paired = self.paired_labels(before, after);
        let counts: Vec<Option<usize>> = self
            .matched
            .par_iter()
            .map(|pair| {
                (pair.changed != Changed::No && pair.edits.added > 0).then(|| {
                    new_lines(&instruction_diff_in(
                        View::Hil,
                        Some(&paired),
                        before,
                        pair.before,
                        after,
                        pair.after,
                    ))
                })
            })
            .collect();
        for (pair, count) in self.matched.iter_mut().zip(counts) {
            pair.new_high_il = count;
        }
    }

    /// Matched pairs that differ in any way.
    pub fn changed(&self) -> impl Iterator<Item = &Match> {
        self.matched.iter().filter(|pair| pair.changed != Changed::No)
    }

    /// The near miss for a removed function, if one was found.
    pub fn near_miss(&self, before: usize) -> Option<&NearMiss> {
        self.near_misses.iter().find(|miss| miss.unmatched == before)
    }

    /// The near miss for an added function, if one was found.
    pub fn added_near_miss(&self, after: usize) -> Option<&NearMiss> {
        self.added_near_misses.iter().find(|miss| miss.unmatched == after)
    }

    /// Removed functions, each with what it holds.
    pub fn removed_with_contents(&self) -> impl Iterator<Item = (usize, Contents)> + '_ {
        self.removed.iter().copied().zip(self.removed_contents.iter().copied())
    }

    /// Added functions, each with what it holds.
    pub fn added_with_contents(&self) -> impl Iterator<Item = (usize, Contents)> + '_ {
        self.added.iter().copied().zip(self.added_contents.iter().copied())
    }
}

/// How willing the cascade is to pair two functions on similarity alone.
///
/// Below this score a pair is left unmatched rather than guessed at. The
/// default separates the test corpus: functions that belong together score at
/// or near 1.00 there, and the closest unrelated pair scores 0.50.
const DEFAULT_THRESHOLD: f64 = 0.65;

/// The lowest score at which a caller alone pairs two unpaired functions.
///
/// A fix can rewrite a function past [`DEFAULT_THRESHOLD`], and a caller
/// whose code agrees then shows the two are one. Measured on smallvec built
/// by Rust for ARM at `-O1`, the edited `insert_many` for `u64` scored 0.54
/// against itself. This floor keeps a caller from pairing two functions that
/// share nothing.
const LOWEST_JOINED_SIMILARITY: f64 = 0.5;

/// Settings for a comparison.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Lowest similarity that still counts as a match.
    pub threshold: f64,
    /// Whether the cascade may pair functions by name.
    ///
    /// Turn this off to see how the cascade performs on a stripped binary
    /// while still having names available to check the answer.
    pub use_names: UseNames,
}

/// Whether symbol names may be used for matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UseNames {
    Yes,
    No,
}

impl Default for Options {
    fn default() -> Self {
        Self { threshold: DEFAULT_THRESHOLD, use_names: UseNames::Yes }
    }
}

/// A distinct normalized instruction, as a number.
///
/// Two instructions carry the same symbol exactly when they compare equal.
type Symbol = u32;

/// Give each distinct normalized instruction a number.
///
/// The scoring stage compares every remaining pair, and comparing two bodies
/// directly means hashing an operation name and an operand list once per
/// instruction per pair. The same few thousand instructions are hashed over and
/// over that way.
///
/// Numbering them once turns the comparison into counting over small integers.
/// Both binaries share one interner, so a symbol means the same thing on either
/// side.
///
/// The numbering runs on one thread, in order, so that each symbol is the
/// same in every run. Hashing an instruction took most of that time, so
/// the caller hashes each with [`hash_of`] beforehand, on every core.
#[derive(Default)]
struct Interner {
    /// The symbols of each hash: more than one only where two instructions
    /// share a hash.
    by_hash: HashMap<u64, SmallVec<[Symbol; 1]>, BuildHasherDefault<HashIsKey>>,
    /// Each instruction numbered, at its symbol.
    insns: Vec<NormInsn>,
}

impl Interner {
    /// The symbol for an instruction, assigning one when it is new.
    #[cfg(test)]
    fn intern(&mut self, insn: &NormInsn) -> Symbol {
        self.intern_hashed(hash_of(insn), insn)
    }

    /// [`Self::intern`], for an instruction whose [`hash_of`] is `hash`.
    fn intern_hashed(&mut self, hash: u64, insn: &NormInsn) -> Symbol {
        let symbols = self.by_hash.entry(hash).or_default();
        if let Some(&symbol) = symbols.iter().find(|&&symbol| self.insns[symbol as usize] == *insn)
        {
            return symbol;
        }
        let next = self.insns.len() as Symbol;
        symbols.push(next);
        self.insns.push(insn.clone());
        next
    }

    /// How many distinct instructions have been numbered.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.insns.len()
    }
}

/// The hash by which [`Interner`] finds an instruction.
fn hash_of(insn: &NormInsn) -> u64 {
    use core::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    insn.hash(&mut hasher);
    hasher.finish()
}

/// A hasher for a key that is a hash already: it gives the key back.
#[derive(Default)]
struct HashIsKey(u64);

impl core::hash::Hasher for HashIsKey {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(byte);
        }
    }

    fn write_u64(&mut self, key: u64) {
        self.0 = key;
    }
}

/// A function together with the forms the cascade compares.
struct Prepared<'a> {
    function: &'a Function,
    /// The body as symbols, sorted.
    ///
    /// Sorted so that [`similarity`] can walk two bodies together instead of
    /// building a map for each comparison. Order is already irrelevant to the
    /// score, which counts shared instructions rather than matching positions.
    symbols: Vec<Symbol>,
    /// The same symbols in the order the instructions run.
    ///
    /// Two functions of identical shape carry identical sequences, because a
    /// symbol stands for one distinct normalized instruction. That answers the
    /// shape stage by comparing four bytes an instruction, where a `NormInsn`
    /// compares field by field.
    ordered: Vec<Symbol>,
    /// Which decoder read this function, so the printed form can be recovered.
    isa: Isa,
    /// Where the binary sits, so the body normalizes again the same way.
    addresses: &'a AddressSpace,
    /// Whether the function holds code or data.
    contents: Contents,
    /// The callee of each call, in order.
    calls: Vec<Callee>,
    /// The callee of each call as the binary names it, where that is not
    /// [`Self::calls`]: without names, a callee the symbol table names is
    /// known only as the function it is. See [`Self::linked_calls`].
    linked_calls: Option<Vec<Callee>>,
    /// The place in [`Self::body`] of each call of [`Self::calls`], where
    /// normalizing kept the call.
    call_places: Vec<Option<usize>>,
    /// The texts the function points at, sorted.
    texts: Vec<&'a str>,
    /// The printable runs that a NUL ends at the other addresses the
    /// function points at, sorted: texts that start where no rule says a
    /// text starts. See [`hereticus_image::links::Links::printable_text`].
    loose_texts: Vec<&'a str>,
    /// Those of [`Self::texts`] sure enough that a change to one is
    /// reported, sorted.
    sure_texts: Vec<&'a str>,
    /// The data-flow features of the body, sorted: see
    /// [`hereticus_il::flow_features`].
    flow: Vec<u64>,
    /// The distinct constants of the body, sorted: see
    /// [`crate::norm::constant_signature`].
    constants: Vec<u64>,
    /// The normalized body, kept so that a pair need not decode and
    /// normalize it again.
    body: Vec<NormInsn>,
    /// The index of the decoded instruction each entry of [`Self::body`]
    /// comes from.
    sources: Vec<u32>,
    /// The import this function jumps to, where it is a PLT stub whose
    /// slot the linker names.
    stub_of: Option<&'a str>,
}

/// What a function refers to that its normalized code does not show.
///
/// Twins of one shape that differ here are different functions: `ToInt` and
/// `ToFloat` in tinyxml2 differ only in the format they pass to `sscanf`, and
/// Lua's `math_exp` and `math_log10` only in the import they call.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Referents<'a> {
    /// The callees the linker or a symbol names, sorted.
    calls: Vec<&'a str>,
    /// See [`Prepared::texts`].
    texts: &'a [&'a str],
}

impl Prepared<'_> {
    /// See [`Referents`].
    fn referents(&self) -> Referents<'_> {
        Referents { calls: self.named_calls(), texts: &self.texts }
    }

    /// The callees the linker or a symbol names, sorted.
    fn named_calls(&self) -> Vec<&str> {
        let mut calls: Vec<&str> = self
            .calls
            .iter()
            .filter_map(|callee| match callee {
                Callee::Named(name) => Some(name.as_str()),
                Callee::Function(_) | Callee::Unknown => None,
            })
            .collect();
        calls.sort_unstable();
        calls
    }

    /// The normalized body.
    fn body(&self) -> &[NormInsn] {
        &self.body
    }

    /// Report whether the two functions share a constant too large to be
    /// an offset or a count, as a magic number or a mask.
    ///
    /// See RESEARCH.md, entry 4 (PLocator): such a constant comes from the
    /// source and survives another build.
    fn shares_an_anchor_with(&self, other: &Prepared<'_>) -> bool {
        sorted_shared(self.anchors(), other.anchors()) > 0
    }

    /// The constants above [`LARGEST_PLAIN_CONSTANT`], sorted.
    fn anchors(&self) -> &[u64] {
        let first = self.constants.partition_point(|&value| value <= LARGEST_PLAIN_CONSTANT);
        &self.constants[first..]
    }

    /// The callee of each call as the binary names it, as
    /// [`hereticus_callees::callees`] gives them.
    fn linked_calls(&self) -> &[Callee] {
        self.linked_calls.as_deref().unwrap_or(&self.calls)
    }

    /// How many functions this one calls, each once.
    fn distinct_callees(&self) -> usize {
        let mut callees: Vec<usize> = self
            .calls
            .iter()
            .filter_map(|callee| match callee {
                Callee::Function(callee) => Some(*callee),
                Callee::Named(_) | Callee::Unknown => None,
            })
            .collect();
        callees.sort_unstable();
        callees.dedup();
        callees.len()
    }

    /// Report whether this function normalized to nothing.
    ///
    /// The symbols carry one entry per normalized instruction, so they answer
    /// this without normalizing again.
    fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }
}

/// Report whether an instruction moves control to a target address.
///
/// Only these may have a `$...` operand that moves for free. A word of data
/// that happens to decode as a branch is excluded by the operation check that
/// runs first, which a changed data word almost always fails.
fn transfers_control(kind: InsnKind) -> bool {
    match kind {
        InsnKind::Call { .. } | InsnKind::Jump { .. } | InsnKind::Branch { .. } => true,
        InsnKind::Normal | InsnKind::Unknown | InsnKind::Return => false,
    }
}

/// Report whether two normalized bodies hold the same constants.
///
/// Call this only on bodies that already compare equal, which fixes their
/// lengths as equal too.
fn same_detail(before: &[NormInsn], after: &[NormInsn]) -> bool {
    before.iter().zip(after).all(|(left, right)| !left.differs_in_detail(right))
}

/// Prepare every function of a binary for matching.
///
/// The interner is shared between the two binaries, so a symbol means the same
/// instruction on either side.
fn prepare<'a>(
    binary: &'a Binary,
    use_names: UseNames,
    interner: &mut Interner,
    progress: &dyn Progress,
) -> Vec<Prepared<'a>> {
    let regions = binary.links.regions();
    let memory = Memory::new(&regions);
    // Without names, a callee the symbol table names is known only as the
    // function it is, as in a stripped binary. What the linker names stays.
    // A stripped binary keeps the names of what it exports, and those stay.
    let own_names: HashMap<&str, usize> = match (use_names, binary.found_by) {
        (UseNames::Yes, _) | (UseNames::No, FoundBy::Scanning) => HashMap::new(),
        (UseNames::No, FoundBy::Symbols) => binary
            .functions
            .iter()
            .enumerate()
            .rev()
            .map(|(index, function)| (function.name.as_str(), index))
            .collect(),
    };
    // The work of each function is its own, so it runs in parallel; only
    // the interning shares state, and runs after, in the order of the
    // functions, so each symbol is the same as in a run on one thread.
    let (mut prepared, hashes): (Vec<Prepared<'a>>, Vec<Vec<u64>>) = binary
        .functions
        .par_iter()
        .map(|function| {
            progress.advance(1);
            let isa = binary.isa_of(function);
            let arch = isa.arch();
            let (insns, _) = decode_all(arch, &function.code, function.address);
            // The body is kept as well as interned. Each changed pair reads
            // both bodies; normalizing them again for it took a sixth of a
            // comparison of a kernel, and keeping them costs a twelfth of
            // its peak memory.
            let (body, sources) =
                normalize_body_with_sources(arch, &function.code, &insns, &binary.addresses);
            let flow = flow_features(arch, &insns, FLOW_DEPTH);
            let contents = arch.contents(&function.code, &insns, &binary.addresses);
            let sites = call_sites_in(arch, &binary.links, &binary.functions, &insns);
            let call_places: Vec<Option<usize>> = sites
                .iter()
                .map(|&(index, _)| {
                    let at = sources.partition_point(|&source| source < index);
                    (sources.get(at) == Some(&index)).then_some(at)
                })
                .collect();
            let linked_calls: Vec<Callee> = sites.into_iter().map(|(_, callee)| callee).collect();
            let calls: Vec<Callee> = linked_calls
                .iter()
                .cloned()
                .map(|callee| match callee {
                    Callee::Named(name) => match own_names.get(name.as_str()) {
                        Some(&index) => Callee::Function(index),
                        None => Callee::Named(name),
                    },
                    // A direct call to an exported function of a stripped
                    // binary names it, as a call through its PLT stub does.
                    Callee::Function(index)
                        if binary.found_by == FoundBy::Scanning
                            && !binary.functions[index].name.is_empty() =>
                    {
                        Callee::Named(binary.functions[index].name.clone())
                    }
                    other @ (Callee::Function(_) | Callee::Unknown) => other,
                })
                .collect();
            let linked_calls = (linked_calls != calls).then_some(linked_calls);

            let addresses = arch.data_addresses(&function.code, &insns, &binary.addresses, &memory);
            let mut found: Vec<(&str, bool)> = Vec::new();
            let mut loose_texts: Vec<&str> = Vec::new();
            for address in addresses {
                match binary.links.text_after_code(arch, address) {
                    Some(text) => found.push((text, binary.links.is_sure_text(address, text))),
                    None => loose_texts.extend(binary.links.printable_text(address)),
                }
            }
            found.sort_unstable();
            loose_texts.sort_unstable();
            let texts: Vec<&str> = found.iter().map(|&(text, _)| text).collect();
            let sure_texts: Vec<&str> =
                found.iter().filter(|&&(_, sure)| sure).map(|&(text, _)| text).collect();

            let constants: Vec<u64> = constant_signature(&body).into_iter().collect();

            // Only a stub is named `free@plt`: by its slot, or on MIPS by
            // the symbol its lazy binding stub resolves.
            let stub_of = binary
                .links
                .stub_callee(arch, function.address)
                .or_else(|| function.name.strip_suffix("@plt"));
            let hashes = body.iter().map(hash_of).collect();
            let prepared = Prepared {
                function,
                symbols: Vec::new(),
                ordered: Vec::new(),
                isa,
                addresses: &binary.addresses,
                contents,
                calls,
                linked_calls,
                call_places,
                texts,
                loose_texts,
                sure_texts,
                flow,
                constants,
                body,
                sources: sources.iter().map(|&source| source as u32).collect(),
                stub_of,
            };
            (prepared, hashes)
        })
        .unzip();
    for (function, hashes) in prepared.iter_mut().zip(hashes) {
        function.ordered = function
            .body
            .iter()
            .zip(hashes)
            .map(|(insn, hash)| interner.intern_hashed(hash, insn))
            .collect();
        function.symbols = function.ordered.clone();
        function.symbols.sort_unstable();
    }
    prepared
}

/// The steps of a comparison, in the order they run.
///
/// Reported so that a caller can say what the tool is doing. The names are for
/// a person to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Decoding and normalizing the functions of both binaries.
    Preparing,
    /// Pairing on identical machine code.
    IdenticalCode,
    /// Pairing on identical normalized instructions.
    IdenticalShape,
    /// Pairing on the symbol name.
    Names,
    /// Scoring every remaining pair.
    ///
    /// The long one. Its step count is the number of functions left to place.
    Similarity,
    /// Finding the closest candidate for each unmatched function.
    NearMisses,
}

impl Phase {
    /// A short description, for a progress display.
    pub fn label(self) -> &'static str {
        match self {
            Self::Preparing => "reading functions",
            Self::IdenticalCode => "matching identical code",
            Self::IdenticalShape => "matching identical shape",
            Self::Names => "matching names",
            Self::Similarity => "scoring pairs",
            Self::NearMisses => "finding near misses",
        }
    }
}

/// Somewhere to report how far a comparison has got.
///
/// A comparison of two large images runs for many seconds with nothing to show
/// for it. Implement this to display progress. The library reports; it does not
/// draw, so nothing here dictates a display or pulls in a dependency.
///
/// Every method takes `&self`, so an implementation holds its own state behind
/// whatever it needs.
///
/// The scoring stages run on several threads, so an implementation must be
/// safe to call from all of them, and must not assume steps arrive in order.
pub trait Progress: Sync {
    /// A phase is starting, and will report `total` steps.
    fn start(&self, phase: Phase, total: usize);

    /// Some steps of the current phase are done.
    fn advance(&self, steps: usize);

    /// The current phase is done.
    fn finish(&self);
}

/// A [`Progress`] that discards everything, for callers that want no display.
pub struct NoProgress;

impl Progress for NoProgress {
    fn start(&self, _phase: Phase, _total: usize) {}
    fn advance(&self, _steps: usize) {}
    fn finish(&self) {}
}

/// Say whether `function`, one of `binary`'s, holds code or data.
///
/// A comparison tells the two apart as it reads each function. This is the
/// same test for a caller that reads one binary and compares nothing, as a
/// list of the functions a scan found.
pub fn contents_of(binary: &Binary, function: &Function) -> Contents {
    let arch = binary.isa_of(function).arch();
    let (insns, _) = decode_all(arch, &function.code, function.address);
    arch.contents(&function.code, &insns, &binary.addresses)
}

/// Compare two binaries with the default settings.
pub fn diff(before: &Binary, after: &Binary) -> Diff {
    diff_with(before, after, Options::default())
}

/// Compare two binaries.
pub fn diff_with(before: &Binary, after: &Binary, options: Options) -> Diff {
    diff_reporting(before, after, options, &NoProgress)
}

/// Compare two binaries, reporting progress as each phase runs.
pub fn diff_reporting(
    before: &Binary,
    after: &Binary,
    options: Options,
    progress: &dyn Progress,
) -> Diff {
    progress.start(Phase::Preparing, before.functions.len() + after.functions.len());
    let mut interner = Interner::default();
    let left = prepare(before, options.use_names, &mut interner, progress);
    let right = prepare(after, options.use_names, &mut interner, progress);
    progress.finish();

    // Each reads one binary alone, and on a kernel each takes a while.
    let ((left_tables, right_tables), ((left_rows, right_rows), (left_classes, right_classes))) =
        rayon::join(
            || rayon::join(|| before.function_tables(), || after.function_tables()),
            || {
                rayon::join(
                    || rayon::join(|| before.row_texts(), || after.row_texts()),
                    || rayon::join(|| before.virtual_slots(), || after.virtual_slots()),
                )
            },
        );
    let mut cascade = Cascade {
        left,
        right,
        left_free: vec![true; before.functions.len()],
        right_free: vec![true; after.functions.len()],
        matched: Vec::new(),
        options,
        left_tables,
        right_tables,
        left_rows,
        right_rows,
        left_classes,
        right_classes,
    };

    cascade.pair_stubs_by_import();
    cascade.match_identical_code(progress);
    cascade.match_identical_shape(progress);
    if options.use_names == UseNames::Yes {
        cascade.match_by_name(progress);
    }
    cascade.match_twins_in_order();
    // The stubs first too, so the similarity stage knows which import each
    // call reaches.
    cascade.align_stubs();
    // Twins that differ in a constant, before similarity pairs them in the
    // order it finds them, and again once their callees are known.
    cascade.pair_leftover_twins();
    // The close pairs first, so their callees tell the rest apart.
    let threshold = cascade.options.threshold;
    cascade.options.threshold = threshold.max(CLOSE_SIMILARITY);
    cascade.match_by_similarity(progress);
    cascade.options.threshold = threshold;
    cascade.match_by_similarity(progress);

    cascade.align_stubs();
    cascade.repair_twins_by_callees();
    // Once the similarity stage has paired the functions that tell two
    // tables apart.
    cascade.pair_by_tables();
    cascade.uncross_by_callees();
    cascade.pair_by_unique_references_until_settled();
    cascade.pair_by_callers();
    cascade.realign_by_context();
    cascade.pair_by_layout();
    // Again, now that the callers and the order paired more of the callees
    // that tell two callers apart.
    cascade.pair_by_unique_references_until_settled();
    cascade.pair_leftover_twins();
    // Again, now that the callers and the order paired more of each table.
    cascade.pair_by_tables();
    // Again, now that more of the functions around each gap have paired.
    cascade.pair_close_code_in_gaps();
    // Once the wrappers and callers that kept the old place have paired.
    cascade.pair_moved_code();
    // Last, so that every pair that can serve as context has paired.
    cascade.unpair_without_context();
    cascade.unpair_across_files();
    cascade.compare_callees();
    cascade.find_early_exits();
    cascade.compare_texts();
    cascade.finish(progress)
}

#[cfg(test)]
mod tests;
