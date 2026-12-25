//! Check that the high IL of a function computes what its IL computes.
//!
//! The high IL folds statements into one another, shows registers by their
//! roles as `arg1` and `ret`, and hides the keeping of the frame. Each of
//! these rewrites must keep what the function does. This module runs the
//! two views of one function on the same registers and memory, and
//! compares what each does that a caller can see: the stores off the
//! stack, the calls and their arguments, the way each branch goes, and the
//! result at the return. Where the two views do the same on many random
//! inputs, the folds are likely right; where they differ on one input, a
//! fold is wrong, or the high IL shows too little to tell.
//!
//! A [`Program`] holds the statements of one view, parsed once. [`check`]
//! runs two of them on the inputs that a seed gives. [`Registers`] names
//! the registers of each architecture, and says where a call finds its
//! arguments. On MIPS, a branch runs its delay slot where the slot follows
//! it in the view.
//!
//! The model of the world outside the function is simple. Memory that the
//! function did not write holds values that a hash of the address gives.
//! A call gives a new result and can change any memory off the stack, so
//! after it that memory reads anew.

mod lines;
mod parts;
mod registers;
pub mod single;

use core::hash::{BuildHasherDefault, Hasher};
use std::collections::{HashMap, HashSet};

use hereticus_arch::{Abi, Arch};
use hereticus_il::Width;
use hereticus_il::arch::{ByteOrder, Insn, InsnKind};

pub use self::registers::Registers;
use self::registers::{
    Arguments, Carry, MOST_REGISTER_ARGUMENTS, Named, Part, QuietFlags, SLOTS, ShiftAmount, Write,
};

use crate::tree::{
    BinaryOp, Expr, FlagsField, Place, Register, Relation, Role, SelectCond, Shift, Signedness,
    StackPlace, Statement as TreeStatement, StoreTarget, Symbol, UnaryOp,
};

use self::lines::{FlagCond, Line, Step};
use crate::Context;
use crate::hil::Save;
use crate::tree::Line as TreeLine;

/// How many statements a run can take before it stops, so that a loop
/// whose end the inputs do not reach does not run for ever.
const STEP_LIMIT: usize = 10_000;

/// A map from an address. A run reads one for each byte of memory and for
/// each statement, so its hash is one mix of the address.
type AddressMap<T> = HashMap<u64, T, BuildHasherDefault<AddressHasher>>;
/// A set of addresses, as [`AddressMap`] holds them.
type AddressSet = HashSet<u64, BuildHasherDefault<AddressHasher>>;

#[derive(Clone, Copy, Debug, Default)]
struct AddressHasher(u64);

impl Hasher for AddressHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = mix(self.0 ^ value);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// The slots of `eax`, `edx` and `ecx`, in which a local function of 32-bit
/// x86 can take its first arguments, as GCC passes them.
const LOCAL_ARGUMENT_SLOTS: [usize; 3] = [0, 2, 1];

/// The orders in which a local function of 32-bit x86 can take its first
/// arguments, by their place in [`LOCAL_ARGUMENT_SLOTS`]: `eax`, `edx` and
/// `ecx` as GCC passes them, and `ecx` and `edx` as LLVM does.
const LOCAL_ARGUMENT_ORDERS: [&[usize]; 2] = [&[0, 1, 2], &[2, 1]];

/// How far below the stack pointer at the entry the frame of the function
/// can reach.
const FRAME_DEPTH: u64 = 1 << 20;

/// The delay slot of a branch, a call or a return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelaySlot {
    /// The address of the branch.
    pub branch: u64,
    /// The address of its slot.
    pub slot: u64,
    /// When the slot runs.
    pub kind: SlotKind,
}

/// When a delay slot runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    /// Whichever way the branch goes.
    Always,
    /// Only where the branch goes to its target, as after a MIPS
    /// branch-likely, as `beql`.
    IfTaken,
}

/// The statements of one view of a function, parsed.
#[derive(Clone, Debug)]
pub struct Program {
    lines: Vec<(u64, String, Line)>,
    /// The index of each line by its address, in the order of the
    /// addresses, to find where a branch goes.
    by_address: Vec<(u64, usize)>,
    /// For each line, how its delay slot runs, where the next line is its
    /// delay slot.
    slots: Vec<Option<SlotKind>>,
    /// For each line, the line that code going to it starts at: the line
    /// before it where that is its delay slot, which the high IL shows
    /// first, as it runs first.
    entries: Vec<usize>,
    registers: Registers,
    /// The addresses of the instructions that write the flags where their
    /// line does not say so, as the x86 `neg esi` that the IL shows as
    /// `esi = -esi`: after such a line, the flags hold nothing known.
    quiet_flags: AddressSet,
    /// The width of each compare narrower than a register, by the address
    /// of its instruction and of each that reads the flags it sets, as the
    /// 32 bits of the 64-bit PowerPC `cmpw`. The IL shows it as
    /// `compare(r9, r10)` and a branch on it as `if (r9 <= r10)`, as it
    /// shows `cmpd`.
    compare_widths: AddressMap<Width>,
    /// The addresses of the compares whose less and greater have no sign,
    /// as the PowerPC `cmplw`. The IL shows it as `compare(r9, r10)`, as it
    /// shows `cmpw`.
    unsigned_compares: AddressSet,
    /// The address of the first instruction of the function. A jump below
    /// it leaves the function, though the high IL can show no line there.
    start: u64,
    /// The addresses of the calls whose callee never returns: a run ends
    /// after such a call, as no code after it runs.
    ending_calls: AddressSet,
    /// The bytes of each table of cases of the code, by the address of its
    /// first: a load from a table reads them, so that a jump through it
    /// goes to one of its cases.
    tables: Vec<(u64, Vec<u8>)>,
    /// The registers that the function saves on the stack where the view
    /// shows no line for the save, as the high IL hides the keeping of the
    /// frame. A run stores what each held at the entry at its place first,
    /// as code that reads past the end of an array on the stack, which the
    /// random inputs can make, reads the saved registers.
    saves: Vec<Save>,
    /// The bytes that the callee of each call pops from the stack as it
    /// returns, by the address of the call, as `ret 4` of 32-bit x86.
    popped: HashMap<u64, i64>,
    /// The places on the stack of the arguments whose stores the view folds
    /// into each call, by the address of the call.
    passed: HashMap<u64, Vec<i64>>,
    /// What each callee that writes no second result register goes by in a
    /// call: its address, and the hash of its name.
    keeps_result_high: HashSet<u64>,
}

impl Program {
    /// The lines of one view of code as trees, by the address of each, with
    /// `delay_slots`, whose registers `registers` names.
    pub fn of_trees(
        trees: Vec<(u64, TreeLine)>,
        delay_slots: &[DelaySlot],
        registers: Registers,
    ) -> Self {
        let lines = trees
            .into_iter()
            .map(|(address, tree)| (address, tree.to_string(), lines::of_tree(tree)))
            .collect();
        Self::of_lines(lines, delay_slots, registers)
    }

    fn of_lines(
        lines: Vec<(u64, String, Line)>,
        delay_slots: &[DelaySlot],
        registers: Registers,
    ) -> Self {
        let mut by_address: Vec<(u64, usize)> =
            lines.iter().enumerate().map(|(index, (address, ..))| (*address, index)).collect();
        by_address.sort_unstable();
        let by_branch: HashMap<u64, &DelaySlot> =
            delay_slots.iter().map(|slot| (slot.branch, slot)).collect();
        let slots = (0..lines.len())
            .map(|index| {
                let slot = by_branch.get(&lines[index].0)?;
                let follows = lines.get(index + 1).is_some_and(|next| next.0 == slot.slot);
                follows.then_some(slot.kind)
            })
            .collect();
        let entries = (0..lines.len())
            .map(|index| {
                let slot_first = index.checked_sub(1).is_some_and(|before| {
                    by_branch.get(&lines[index].0).is_some_and(|slot| lines[before].0 == slot.slot)
                });
                if slot_first { index - 1 } else { index }
            })
            .collect();
        let start = by_address.first().map_or(0, |(address, _)| *address);
        Self {
            start,
            lines,
            by_address,
            slots,
            entries,
            registers,
            quiet_flags: AddressSet::default(),
            compare_widths: AddressMap::default(),
            unsigned_compares: AddressSet::default(),
            ending_calls: AddressSet::default(),
            tables: Vec::new(),
            saves: Vec::new(),
            popped: HashMap::new(),
            passed: HashMap::new(),
            keeps_result_high: HashSet::new(),
        }
    }

    /// The IL of `insns`, decoded from `code`, where this module knows the
    /// registers of `arch`.
    pub fn il(
        arch: &dyn Arch,
        code: &[u8],
        insns: &[Insn],
        context: Option<Context<'_>>,
    ) -> Option<Self> {
        let trees = crate::il_trees_in(arch, code, insns, context);
        Self::of_view(arch, insns, context, trees)
    }

    /// The high IL of `insns`, as [`Program::il`] reads the IL.
    pub fn hil(
        arch: &dyn Arch,
        code: &[u8],
        insns: &[Insn],
        context: Option<Context<'_>>,
    ) -> Option<Self> {
        let view = crate::hil::hil_view_in(arch, code, insns, context);
        let mut program = Self::of_view(arch, insns, context, view.statements)?;
        program.saves = view.saves;
        program.passed = view.passed;
        Some(program)
    }

    fn of_view(
        arch: &dyn Arch,
        insns: &[Insn],
        context: Option<Context<'_>>,
        trees: Vec<(u64, TreeLine)>,
    ) -> Option<Self> {
        let abi = context.map_or(Abi::Unix, |context| context.abi);
        let registers = Registers::of(arch, abi)?;
        let delay_slots: Vec<DelaySlot> = insns
            .iter()
            .zip(insns.iter().skip(1))
            // `delay_slots` counts the slot of a transfer, and of nothing
            // else.
            .filter(|(insn, _)| {
                !matches!(insn.kind, InsnKind::Normal | InsnKind::Unknown)
                    && arch.delay_slots(insn) > 0
            })
            .map(|(insn, slot)| DelaySlot {
                branch: insn.address,
                slot: slot.address,
                kind: match crate::hil::is_branch_likely(insn) {
                    true => SlotKind::IfTaken,
                    false => SlotKind::Always,
                },
            })
            .collect();
        let mut program = Self::of_trees(trees, &delay_slots, registers);
        program.start = insns.first().map_or(program.start, |insn| insn.address);
        program.ending_calls = crate::hil::ending_calls(arch, insns, context).into_iter().collect();
        program.popped = crate::hil::popped_by_callees(arch, insns, context);
        program.tables = crate::hil::case_table_bytes(arch, insns, context);
        let keeping = crate::hil::calls_keeping_result_high(arch, insns, context);
        let pointer = registers.pointer.mask();
        program.keeps_result_high = insns
            .iter()
            .filter(|insn| keeping.contains(&insn.address))
            .filter_map(|insn| match insn.kind {
                InsnKind::Call { target } => target,
                _ => None,
            })
            .flat_map(|target| {
                let name = context.and_then(|context| context.callee_at(arch, target));
                [Some(target), name.map(|name| symbol_hash("&", &name) & pointer)]
            })
            .flatten()
            .collect();
        program.compare_widths = compare_widths(insns, registers.pointer);
        program.unsigned_compares = unsigned_compares(insns);
        program.quiet_flags = insns
            .iter()
            .filter(|insn| {
                hereticus_il::arch::lift_named(insn)
                    .is_some_and(|named| named.lifted.writes.contains(hereticus_il::Reg::Flags))
            })
            .map(|insn| insn.address)
            .filter(|address| {
                program.lines.iter().filter(|(at, ..)| at == address).all(|(.., line)| {
                    !matches!(line, Line::Steps(steps) if steps.iter().any(sets_flags))
                })
            })
            .collect();
        Some(program)
    }

    /// How many lines the parser could not read.
    pub fn unknown_lines(&self) -> usize {
        self.lines.iter().filter(|(.., line)| *line == Line::Unknown).count()
    }

    /// The text of each line the parser could not read.
    pub fn unknown_texts(&self) -> impl Iterator<Item = &str> {
        self.lines
            .iter()
            .filter(|(.., line)| *line == Line::Unknown)
            .map(|(_, text, _)| text.as_str())
    }

    /// The first line at or after `address`, where `address` is in the
    /// function. A branch of the high IL can go to an instruction that it
    /// hides; the code runs on from there to the next line it shows.
    fn index_at(&self, address: u64) -> Option<usize> {
        if address < self.start {
            return None;
        }
        let at = self.by_address.partition_point(|(line, _)| *line < address);
        self.by_address.get(at).map(|(_, index)| self.entries[*index])
    }
}

/// What a function does that its caller can see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A store off the stack.
    Store {
        /// Where.
        address: u64,
        /// How wide.
        width: Width,
        /// What.
        value: u64,
    },
    /// A call, or a jump to another function.
    Call {
        /// The address it goes to, or a hash of the name of the callee.
        callee: u64,
        /// The arguments. The IL passes all argument registers, and the
        /// high IL the arguments it shows.
        arguments: Vec<Word>,
        /// What the registers hold that a local function of 32-bit x86 can
        /// take its first arguments in, `eax`, `edx` and `ecx`, where the
        /// IL passes the arguments on the stack.
        in_registers: Vec<Word>,
        /// Whether each argument register holds what it held before the
        /// last call, which a call can change, so no callee reads it.
        stale: Vec<bool>,
    },
    /// A conditional branch.
    Branch {
        /// The address of the branch.
        at: u64,
        /// Which way it goes.
        way: Way,
    },
    /// The return, with what `x0` holds.
    Return {
        /// The value of `x0`.
        result: u64,
    },
}

/// Which way a conditional branch goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// To its target.
    Taken,
    /// On to the next statement.
    NotTaken,
}

/// A value, with the width that the operation it came from works on. A
/// constant has no width of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Word {
    /// The bits, zero above the width.
    pub bits: u64,
    /// The width, where the value has one.
    pub width: Option<Width>,
}

impl Word {
    fn new(bits: u64, width: Option<Width>) -> Self {
        Self { bits: bits & mask(width), width }
    }

    fn of_width(bits: u64, width: Width) -> Self {
        Self::new(bits, Some(width))
    }

    /// The bits, read as a signed number of the width of the word.
    fn signed(self) -> i64 {
        sign_extend(self.bits, self.width.unwrap_or(Width::Bits64))
    }
}

/// How the check finds the flags of a line that writes them and does not
/// say so: see [`Machine::flags_of_line`].
enum FlagsPlan {
    /// The flags, read from the values before the line ran.
    Known(Nzcv),
    /// The flags of the result in `dest`, which the line puts there, and
    /// the right side of its add or subtract, read before it ran.
    FromResult { dest: String, width: Width, op: Arithmetic, right: Word },
    /// Those of a compare of the result that the line leaves in `dest` with
    /// zero.
    OfResult { dest: String, width: Width },
}

/// An add or a subtract whose flags the check works out.
#[derive(Clone, Copy)]
enum Arithmetic {
    /// An add, whose carry reads as `Carry` says.
    Sum(Carry),
    /// A subtract, which sets the flags as a compare does.
    Difference,
}

impl Arithmetic {
    /// The flags of `left` and `right` at `width`.
    fn flags(self, left: Word, right: Word, width: Width) -> Nzcv {
        match self {
            Self::Sum(carry) => Nzcv::of_sum(left, right, width, carry),
            Self::Difference => Nzcv::of_compare(left, right, width),
        }
    }
}

/// The flags that a compare sets, as AArch64 holds them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Nzcv {
    negative: bool,
    zero: bool,
    carry: bool,
    overflow: bool,
}

impl Nzcv {
    /// The flags of `left - right` at `width`.
    fn of_compare(left: Word, right: Word, width: Width) -> Self {
        let (left, right) = (left.bits & width.mask(), right.bits & width.mask());
        let difference = left.wrapping_sub(right) & width.mask();
        let top = width.bits() - 1;
        Self {
            negative: (difference >> top) & 1 == 1,
            zero: difference == 0,
            carry: left >= right,
            overflow: (((left ^ right) & (left ^ difference)) >> top) & 1 == 1,
        }
    }

    /// The flags of `left + right` at `width`, where `carry` says how the
    /// carry out of the sum reads in the terms of a compare.
    fn of_sum(left: Word, right: Word, width: Width, carry: Carry) -> Self {
        let (left, right) = (left.bits & width.mask(), right.bits & width.mask());
        let sum = left.wrapping_add(right) & width.mask();
        let top = width.bits() - 1;
        let carried = u128::from(left) + u128::from(right) > u128::from(width.mask());
        Self {
            negative: (sum >> top) & 1 == 1,
            zero: sum == 0,
            carry: match carry {
                Carry::OnSum => carried,
                Carry::Borrow => !carried,
            },
            overflow: (((left ^ sum) & (right ^ sum)) >> top) & 1 == 1,
        }
    }

    /// The flags where the signed conditions read the unsigned order. A
    /// field of the PowerPC condition register holds one order, and the
    /// compare that writes it chooses which: `lt` after `cmplw` is less
    /// with no sign.
    fn with_unsigned_order(self) -> Self {
        Self { negative: !self.carry, overflow: false, ..self }
    }

    /// The flags that `nzcv(n)` of `ccmp` names, as four bits.
    fn of_bits(bits: u64) -> Self {
        Self {
            negative: bits & 8 != 0,
            zero: bits & 4 != 0,
            carry: bits & 2 != 0,
            overflow: bits & 1 != 0,
        }
    }

    fn holds(self, cond: FlagCond) -> bool {
        let Self { negative, zero, carry, overflow } = self;
        match cond {
            FlagCond::Equal => zero,
            FlagCond::NotEqual => !zero,
            FlagCond::CarrySet => carry,
            FlagCond::CarryClear => !carry,
            FlagCond::Negative => negative,
            FlagCond::NotNegative => !negative,
            FlagCond::Overflow => overflow,
            FlagCond::NoOverflow => !overflow,
            FlagCond::UnsignedGreater => carry && !zero,
            FlagCond::UnsignedLessOrEqual => !carry || zero,
            FlagCond::SignedGreaterOrEqual => negative == overflow,
            FlagCond::SignedLess => negative != overflow,
            FlagCond::SignedGreater => !zero && negative == overflow,
            FlagCond::SignedLessOrEqual => zero || negative != overflow,
            FlagCond::Always => true,
        }
    }
}

/// What an expression gives.
#[derive(Clone, Copy, Debug)]
enum Value {
    Word(Word),
    Flags(Nzcv),
}

/// Why a run stopped before the function ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    /// A line that the parser cannot read.
    UnknownLine,
    /// A name that is no register, role or symbol this module knows, as a
    /// vector register.
    UnknownName(String),
    /// A read of the flags where no statement set them.
    UnknownFlags,
    /// A read of `ret` before any call.
    NoCallYet,
    /// A form that the evaluator does not model.
    Unsupported(&'static str),
    /// More than [`STEP_LIMIT`] statements ran.
    StepLimit,
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ending {
    /// The function returned, jumped to another function, or ran past its
    /// last line.
    Finished,
    /// The run stopped at a line, for a reason.
    Stopped(usize, Stop),
}

/// What one run of a view did.
#[derive(Clone, Debug)]
struct Run {
    /// Each event, with the index of the line that made it.
    events: Vec<(usize, Event)>,
    ending: Ending,
    /// The addresses whose bytes the run forgot after each call.
    forgotten: Vec<Vec<u64>>,
}

/// Which places on the stack a run forgets after each call: those of the
/// arguments whose stores the high IL does not show.
#[derive(Clone, Copy)]
enum Forgets<'r> {
    /// By the address of the call, as the distance from the stack pointer
    /// at the entry. Each call of the IL is on the line of its address.
    By(&'r HashMap<u64, Vec<i64>>),
    /// The addresses that the run of the other view forgot after the call
    /// of the same number. The high IL can fold a call into a later line.
    As(&'r [Vec<u64>]),
}

/// A line of one view, and what it did there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The text of the line.
    pub line: String,
    /// The event it made, where it made one.
    pub event: Option<Event>,
}

/// The result of a check of two views on the inputs of one seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The two did the same, through to the end of the function.
    Agree,
    /// The two did something different. The side that made no event at
    /// that point holds `None`.
    Differ {
        /// The IL.
        il: Seen,
        /// The high IL.
        hil: Seen,
    },
    /// The two did the same, until one stopped at a line it cannot run.
    Undecided {
        /// The view that stopped.
        view: ViewName,
        /// The line it stopped at.
        line: String,
        /// Why it stopped.
        stop: Stop,
    },
}

/// One of the two views a check compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewName {
    /// The IL.
    Il,
    /// The high IL.
    Hil,
}

/// The values that the arguments and the results of calls take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inputs {
    /// Any 64-bit value.
    Any,
    /// A 32-bit value, sign-extended to 64 bits, and the check compares the
    /// arguments of calls and the result by their low 32 bits. The high IL
    /// shows `w1` and `x1` both as `arg2` where they hold the argument as it
    /// came in, and `ret` names `w0` and `x0` alike, so the width of the
    /// operation does not show. With these inputs both halves agree on each
    /// signed test, and a difference that remains is no matter of the
    /// width.
    SignExtended32,
}

/// Whether the result of the function counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Returns {
    /// The function gives a result in `x0`, which a return must agree on.
    Value,
    /// No caller reads a result, so `x0` can hold anything at the return.
    Nothing,
}

/// How a check runs and compares the two views.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup {
    /// The values the inputs take.
    pub inputs: Inputs,
    /// Whether the result counts.
    pub returns: Returns,
}

impl Inputs {
    /// The value that `seed` gives for `key` of the kind `tag`.
    fn value(self, seed: u64, tag: Tag, key: u64) -> u64 {
        let value = fresh(seed, tag, key);
        match self {
            Self::Any => value,
            Self::SignExtended32 => sign_extend(value, Width::Bits32) as u64,
        }
    }
}

/// Run `il` and `hil` on the registers and memory that `seed` gives, and
/// compare what each does.
pub fn check(il: &Program, hil: &Program, setup: Setup, seed: u64) -> Verdict {
    // The callee owns the places of its arguments and can write them, so
    // what they hold after the call is unknown. The high IL shows no store
    // to the ones it folds into the call, so both views forget those.
    let il_run = Machine::new(il, setup.inputs, seed).run(Forgets::By(&hil.passed));
    let hil_run = Machine::new(hil, setup.inputs, seed).run(Forgets::As(&il_run.forgotten));
    let seen = |program: &Program, run: &Run, at: usize| -> Seen {
        match run.events.get(at) {
            Some((index, event)) => {
                Seen { line: program.lines[*index].1.clone(), event: Some(event.clone()) }
            }
            None => Seen { line: ending_line(program, &run.ending), event: None },
        }
    };
    let shared = il_run.events.len().min(hil_run.events.len());
    let first_difference = (0..shared)
        .find(|&at| !agrees(&il_run.events[at].1, &hil_run.events[at].1, setup))
        .or_else(|| {
            // A view that finished made all its events, so the other making
            // more is a difference.
            let il_more = hil_run.ending == Ending::Finished && il_run.events.len() > shared;
            let hil_more = il_run.ending == Ending::Finished && hil_run.events.len() > shared;
            (il_more || hil_more).then_some(shared)
        });
    if let Some(at) = first_difference {
        return Verdict::Differ { il: seen(il, &il_run, at), hil: seen(hil, &hil_run, at) };
    }
    match (&il_run.ending, &hil_run.ending) {
        (Ending::Finished, Ending::Finished) => Verdict::Agree,
        (Ending::Stopped(index, stop), _) => Verdict::Undecided {
            view: ViewName::Il,
            line: il.lines[*index].1.clone(),
            stop: stop.clone(),
        },
        (_, Ending::Stopped(index, stop)) => Verdict::Undecided {
            view: ViewName::Hil,
            line: hil.lines[*index].1.clone(),
            stop: stop.clone(),
        },
    }
}

/// The text of the line where a run ended, or an empty one.
fn ending_line(program: &Program, ending: &Ending) -> String {
    match ending {
        Ending::Stopped(index, _) => program.lines[*index].1.clone(),
        Ending::Finished => String::new(),
    }
}

/// Whether an event of the IL and one of the high IL are the same.
fn agrees(il: &Event, hil: &Event, setup: Setup) -> bool {
    match (il, hil) {
        (
            Event::Call { callee: il_callee, arguments: il_arguments, in_registers, stale },
            Event::Call { callee: hil_callee, arguments: hil_arguments, .. },
        ) => {
            // The first `taken` arguments come from the registers, in one
            // of the orders, and the others from the stack.
            let passed = |order: &[usize], taken: usize| {
                hil_arguments.iter().enumerate().all(|(at, hil)| {
                    let il = match at < taken {
                        true => order.get(at).and_then(|&slot| in_registers.get(slot)),
                        false if stale.get(at - taken) == Some(&true) => None,
                        false => il_arguments.get(at - taken),
                    };
                    il.is_none_or(|il| same_argument(il.bits, *hil, setup.inputs))
                })
            };
            // Where the IL passes no register, no argument comes from one.
            let most = |order: &[usize]| match in_registers.is_empty() {
                true => 0,
                false => order.len(),
            };
            il_callee == hil_callee
                && LOCAL_ARGUMENT_ORDERS
                    .iter()
                    .any(|order| (0..=most(order)).any(|taken| passed(order, taken)))
        }
        (Event::Return { result: il_result }, Event::Return { result: hil_result }) => {
            match (setup.returns, setup.inputs) {
                (Returns::Nothing, _) => true,
                (Returns::Value, Inputs::Any) => il_result == hil_result,
                (Returns::Value, Inputs::SignExtended32) => {
                    low_half(*il_result) == low_half(*hil_result)
                }
            }
        }
        _ => il == hil,
    }
}

/// Whether the high IL shows the value an argument register holds. The
/// high IL shows an argument at the width of its operation, and a
/// constant at no width, so a constant matches at 32 or 64 bits.
fn same_argument(register: u64, shown: Word, inputs: Inputs) -> bool {
    match (inputs, shown.width) {
        (Inputs::SignExtended32, Some(width)) if width < Width::Bits32 => {
            register & width.mask() == shown.bits
        }
        (Inputs::SignExtended32, _) => low_half(register) == low_half(shown.bits),
        (Inputs::Any, Some(width)) => register & width.mask() == shown.bits,
        (Inputs::Any, None) => register == shown.bits || low_half(register) == low_half(shown.bits),
    }
}

/// The low 32 bits of a value.
fn low_half(value: u64) -> u64 {
    value & Width::Bits32.mask()
}

/// Where the code goes after a statement.
enum Flow {
    Next,
    Jump(u64),
    End,
}

/// The state of one run of one view.
struct Machine<'p> {
    program: &'p Program,
    file: Registers,
    inputs: Inputs,
    seed: u64,
    registers: [u64; SLOTS],
    /// How many calls ran before the last write of each register.
    written: [u64; SLOTS],
    /// The flags of each field, as `cr2` of PowerPC. Other architectures
    /// use the first alone.
    flags: [Option<Nzcv>; FlagsField::COUNT],
    /// The bytes that the function wrote: since the last call, or at any
    /// time on the stack.
    memory: AddressMap<u8>,
    /// The name of each slot of the global offset table that a line named,
    /// by its address.
    slots: AddressMap<String>,
    /// How many calls ran: the memory off the stack after each reads anew.
    calls: u64,
    /// What the last call gave back.
    result: Option<u64>,
    /// The registers at the entry.
    entry: [u64; SLOTS],
    entry_stack: u64,
    events: Vec<(usize, Event)>,
    /// The line that runs.
    line: usize,
    forgets: Forgets<'p>,
    /// The addresses that this run forgot after each call.
    forgotten: Vec<Vec<u64>>,
    /// What the last write of each whole register put there.
    whole: [Whole; SLOTS],
}

/// What a write of a whole register put there, for the bits that a later
/// write of its low bits keeps, as `mov al, 1` keeps the rest of `eax`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Whole {
    /// Zero, as `xor eax, eax` before `sete al`, or a value whose high byte
    /// the code wrote by its own name, as `ch`: the bits above count.
    Kept,
    /// Any other value. Code that writes `al` over it wants no bits above,
    /// as a function that gives back a `bool` does.
    Value,
}

/// The fields of the flags that a callee keeps: `cr2` to `cr4`, as the
/// PowerPC ABIs require. Other architectures have the first field alone,
/// which a call changes.
const FIELDS_KEPT_OVER_A_CALL: core::ops::RangeInclusive<usize> = 2..=4;

impl<'p> Machine<'p> {
    fn new(program: &'p Program, inputs: Inputs, seed: u64) -> Self {
        let file = program.registers;
        let pointer = file.pointer.mask();
        let mut registers: [u64; SLOTS] =
            core::array::from_fn(|slot| inputs.value(seed, Tag::Register, slot as u64) & pointer);
        // A stack pointer is a multiple of 16, high in the address space.
        let stack = match file.address {
            Width::Bits64 => 0x7ff0_0000_0000 + (mix(seed) & 0xffff_fff0),
            _ => 0x7ff0_0000 + (mix(seed) & 0x000f_fff0),
        };
        registers[file.stack] = stack;
        let mut machine = Self {
            program,
            file,
            inputs,
            seed,
            registers,
            written: [0; SLOTS],
            flags: [None; FlagsField::COUNT],
            memory: AddressMap::default(),
            slots: AddressMap::default(),
            calls: 0,
            result: None,
            entry: registers,
            entry_stack: stack,
            events: Vec::new(),
            line: 0,
            forgets: Forgets::As(&[]),
            forgotten: Vec::new(),
            whole: [Whole::Value; SLOTS],
        };
        for save in &program.saves {
            let Some(Named::Part(part)) = file.named(save.register.name()) else { continue };
            let at = stack.wrapping_add_signed(save.at);
            machine
                .store(at, file.pointer, registers[part.slot])
                .expect("a pointer is stored whole");
        }
        // Where the caller keeps a home for each register argument, a
        // MIPS16e `save` stores the arguments there, and the high IL, which
        // hides the `save`, reads them there as `arg_4`.
        if let Some(homes) = file.argument_homes() {
            for (number, slot) in homes.iter().enumerate() {
                let at = stack.wrapping_add(number as u64 * pointer_bytes(file.pointer));
                machine
                    .store(at, file.pointer, registers[*slot])
                    .expect("a pointer is stored whole");
            }
        }
        machine
    }

    fn run(mut self, forgets: Forgets<'p>) -> Run {
        self.forgets = forgets;
        let program = self.program;
        let mut taken = 0;
        let ending = loop {
            let Some((address, _, line)) = program.lines.get(self.line) else {
                break Ending::Finished;
            };
            taken += 1;
            if taken > STEP_LIMIT {
                break Ending::Stopped(self.line, Stop::StepLimit);
            }
            let Line::Steps(steps) = line else {
                break Ending::Stopped(self.line, Stop::UnknownLine);
            };
            // A line that writes the flags and does not say so leaves the
            // flags of its add or subtract, read before it runs, or else
            // nothing known.
            let quiet = program.quiet_flags.contains(address);
            let plan = if quiet { self.flags_of_line(steps) } else { None };
            let flow = self.line_flow(*address, steps);
            if quiet {
                self.flags[FlagsField::FIRST.index()] =
                    plan.and_then(|plan| self.flags_after(plan));
            }
            match flow {
                // A delay slot that follows its line ran with it, or does
                // not run at all.
                Ok(Flow::Next) if program.ending_calls.contains(address) => {
                    break Ending::Finished;
                }
                Ok(Flow::Next) => {
                    self.line += 1 + usize::from(program.slots[self.line].is_some());
                }
                Ok(Flow::Jump(target)) => match program.index_at(target) {
                    Some(index) => self.line = index,
                    None => break Ending::Finished,
                },
                Ok(Flow::End) => break Ending::Finished,
                Err(stop) => break Ending::Stopped(self.line, stop),
            }
        };
        Run { events: self.events, ending, forgotten: self.forgotten }
    }

    /// How to find the flags that the add or the subtract of `steps`
    /// leaves, as `subs r0, r0, #0` does, which shows as `r0 = r0 - 0`,
    /// where the architecture writes them as a compare does: see
    /// [`Registers::quiet_flags`]. The values read before the line runs.
    fn flags_of_line(&mut self, steps: &[Step]) -> Option<FlagsPlan> {
        let quiet = self.file.quiet_flags();
        let [Step::Statement(TreeStatement::Assign { places, value })] = steps else {
            return None;
        };
        let [dest] = places.as_slice() else { return None };
        let dest = register_name(dest)?;
        let width = self.register_width(dest)?;
        let carry = match quiet {
            QuietFlags::Arithmetic(carry) => carry,
            QuietFlags::ComparedWithZero => {
                return Some(FlagsPlan::OfResult { dest: dest.to_string(), width });
            }
            QuietFlags::Unknown => return None,
        };
        let mut value = value;
        while let Expr::Group(inner) = value {
            value = inner;
        }
        let Expr::Binary(op @ (BinaryOp::Add | BinaryOp::Subtract), left, right) = value else {
            return None;
        };
        let calls = |expr: &Expr| expr.any(&|part| matches!(part, Expr::Apply(..)));
        // A call in the right side would run twice, and a load there can
        // read what a call in the left side changes.
        if calls(right) || right.any(&|part| matches!(part, Expr::Load { .. })) {
            return None;
        }
        let right = self.word(right, width).ok()?;
        let op = match op {
            BinaryOp::Add => Arithmetic::Sum(carry),
            _ => Arithmetic::Difference,
        };
        // A call in the left side, as the high IL folds into `r0 =
        // symbexec(…) - 0`, runs with the line: the left side then comes
        // from the result.
        if calls(left) {
            return Some(FlagsPlan::FromResult { dest: dest.to_string(), width, op, right });
        }
        let left = self.word(left, width).ok()?;
        Some(FlagsPlan::Known(op.flags(left, right, width)))
    }

    /// The flags that `plan` gives, after its line ran.
    fn flags_after(&self, plan: FlagsPlan) -> Option<Nzcv> {
        match plan {
            FlagsPlan::Known(flags) => Some(flags),
            FlagsPlan::OfResult { dest, width } => {
                let result = self.read_name(&dest).ok()?.bits;
                let zero = Word::of_width(0, width);
                Some(Nzcv::of_compare(Word::of_width(result, width), zero, width))
            }
            FlagsPlan::FromResult { dest, width, op, right } => {
                let result = self.read_name(&dest).ok()?.bits;
                let left = match op {
                    Arithmetic::Sum(_) => result.wrapping_sub(right.bits),
                    Arithmetic::Difference => result.wrapping_add(right.bits),
                };
                Some(op.flags(Word::of_width(left, width), right, width))
            }
        }
    }

    fn line_flow(&mut self, address: u64, steps: &[Step]) -> Result<Flow, Stop> {
        for step in steps {
            match self.step(address, step)? {
                Flow::Next => {}
                flow => return Ok(flow),
            }
        }
        Ok(Flow::Next)
    }

    /// Run the delay slot of the line that runs, where the slot follows it
    /// in this view. The high IL shows most slots before their branch, so
    /// there they already ran.
    fn run_slot(&mut self, taken: Way) -> Result<(), Stop> {
        let program = self.program;
        let runs = match program.slots[self.line] {
            Some(SlotKind::Always) => true,
            Some(SlotKind::IfTaken) => taken == Way::Taken,
            None => false,
        };
        if !runs {
            return Ok(());
        }
        let branch = self.line;
        self.line += 1;
        let (address, _, line) = &program.lines[self.line];
        let ran = match line {
            Line::Steps(steps) => match self.line_flow(*address, steps) {
                Ok(Flow::Next) => Ok(()),
                Ok(_) => Err(Stop::Unsupported("a transfer in a delay slot")),
                Err(stop) => Err(stop),
            },
            Line::Unknown => Err(Stop::UnknownLine),
        };
        self.line = branch;
        ran
    }

    fn emit(&mut self, event: Event) {
        self.events.push((self.line, event));
    }

    fn step(&mut self, address: u64, step: &Step) -> Result<Flow, Stop> {
        match step {
            Step::Statement(statement) => self.statement(address, statement),
        }
    }

    fn statement(&mut self, address: u64, statement: &TreeStatement) -> Result<Flow, Stop> {
        let pointer = self.file.pointer;
        match statement {
            // An operation on a place in memory, as the x86 `add dword ptr
            // [esi + 8], 1`, writes the width that it loads there: `[esi +
            // 0x8] = load.32 [esi + 0x8] + 1`.
            TreeStatement::Assign { places, value }
                if let [Place::Memory(address)] = places.as_slice() =>
            {
                let width = loaded_width(value, address)
                    .ok_or(Stop::Unsupported("a write to memory of no width"))?;
                let at = self.word(address, pointer)?.bits;
                let value = self.word(value, width)?;
                self.store(at, width, value.bits)?;
            }
            TreeStatement::Assign { places, value }
                if let [Place::Part(Expr::Pair { high, low })] = places.as_slice() =>
            {
                self.assign_pair(high, low, value)?;
            }
            TreeStatement::Assign { places, value } => {
                for place in places {
                    match place {
                        Place::Name(_) | Place::Register(_) | Place::Stack(_) => {}
                        Place::Memory(_) => {
                            return Err(Stop::Unsupported("a write to memory of no width"));
                        }
                        Place::Part(_) => {
                            return Err(Stop::Unsupported("a write to a pair or a lane"));
                        }
                    }
                }
                // A write of `pc` that reads `pc`, as the ARM `add pc, pc, r0,
                // lsl 2` of a table of branches, jumps there, and so does a sum,
                // as `pc = r1 + r0` of a table of distances. Any other, as
                // `pop {r4, pc}`, returns.
                let is_program_counter =
                    |register: &Register| register.reg() == Some(hereticus_il::Reg::ProgramCounter);
                let returns = places.iter().filter_map(Place::register).any(is_program_counter);
                let reads_counter = |part: &Expr| matches!(part, Expr::Register(register) if is_program_counter(register));
                let jumps = returns
                    && (matches!(value, Expr::Binary(BinaryOp::Add, ..))
                        || value.any(&reads_counter));
                if jumps {
                    let target = self.word(value, pointer)?.bits;
                    return Ok(Flow::Jump(target));
                }
                self.assign(places, value)?;
                if returns {
                    return self.ret();
                }
            }
            TreeStatement::Store { width, target, values } => {
                let first = match target {
                    StoreTarget::Memory(address) => self.word(address, pointer)?.bits,
                    StoreTarget::Place(place) => self.stack_place(*place)?,
                };
                let size = u64::from(width.bits() / 8);
                // Each value is read before the first store, as `strd r3,
                // r0, [r1, 0x4]` stores registers that hold their values
                // already, though the high IL can show a load in their place.
                let values: Vec<Word> = values
                    .iter()
                    .map(|value| self.word(value, *width))
                    .collect::<Result<_, _>>()?;
                for (at, value) in (0..).map(|n| first.wrapping_add(n * size)).zip(values) {
                    self.store(at, *width, value.bits)?;
                }
            }
            // A call or a jump through a register reads the register before
            // its delay slot runs, as `jr v0` before `move v0, at` of
            // MIPS16 in `chunk` of Lua; the slot sets the arguments.
            TreeStatement::Call { callee, arguments, result: _ } => {
                let callee = self.callee(callee)?;
                self.run_slot(Way::Taken)?;
                let arguments = arguments
                    .iter()
                    .map(|argument| self.word(argument, pointer))
                    .collect::<Result<Vec<_>, _>>()?;
                self.call(callee, arguments);
                self.pop_after(address);
            }
            TreeStatement::CallRegisters(callee) => {
                let callee = self.callee(callee)?;
                self.run_slot(Way::Taken)?;
                let arguments = self.call_arguments()?;
                let stale = match self.file.arguments {
                    Arguments::InRegisters { slots, count } => {
                        slots[..count].iter().map(|&slot| self.written[slot] < self.calls).collect()
                    }
                    Arguments::OnStack { .. } => Vec::new(),
                };
                self.call_with(callee, arguments, stale);
                self.pop_after(address);
            }
            TreeStatement::Goto(Expr::Relative(distance)) => {
                self.run_slot(Way::Taken)?;
                return Ok(Flow::Jump(address.wrapping_add_signed(*distance)));
            }
            // A jump to another function is a call that returns for this
            // one. It shows no arguments, and the registers that it does not
            // pass can hold anything, so only the callee counts.
            TreeStatement::Goto(callee) => {
                let callee = self.callee(callee)?;
                self.run_slot(Way::Taken)?;
                self.emit(Event::Call {
                    callee,
                    arguments: Vec::new(),
                    in_registers: Vec::new(),
                    stale: Vec::new(),
                });
                return Ok(Flow::End);
            }
            TreeStatement::Branch { cond, target: Expr::Relative(distance) } => {
                // The branch tests its registers before its delay slot runs.
                let way = match self.word(cond, pointer)?.bits {
                    0 => Way::NotTaken,
                    _ => Way::Taken,
                };
                self.run_slot(way)?;
                self.emit(Event::Branch { at: address, way });
                if way == Way::Taken {
                    return Ok(Flow::Jump(address.wrapping_add_signed(*distance)));
                }
            }
            TreeStatement::Branch { .. } => {
                return Err(Stop::Unsupported("a branch to another function"));
            }
            TreeStatement::Return => {
                self.run_slot(Way::Taken)?;
                return self.ret();
            }
            TreeStatement::ReturnIf(cond) => {
                let way = match self.word(cond, pointer)?.bits {
                    0 => Way::NotTaken,
                    _ => Way::Taken,
                };
                self.emit(Event::Branch { at: address, way });
                if way == Way::Taken {
                    return self.ret();
                }
            }
            TreeStatement::Conditional { code, body } => {
                let flags = self.flags_of(FlagsField::FIRST)?;
                if flags.holds(FlagCond::of_code(*code)) {
                    for inner in body {
                        match self.statement(address, inner)? {
                            Flow::Next => {}
                            flow => return Ok(flow),
                        }
                    }
                }
            }
        }
        Ok(Flow::Next)
    }

    fn ret(&mut self) -> Result<Flow, Stop> {
        self.emit(Event::Return { result: self.registers[self.file.result] });
        Ok(Flow::End)
    }

    /// The arguments that a call of the IL passes, which names none.
    fn call_arguments(&self) -> Result<Vec<Word>, Stop> {
        let pointer = self.file.pointer;
        match self.file.arguments {
            Arguments::InRegisters { slots, count } => Ok(slots[..count]
                .iter()
                .map(|slot| Word::of_width(self.registers[*slot], pointer))
                .collect()),
            Arguments::OnStack { width, .. } => {
                let stack = self.registers[self.file.stack];
                let width_of = stack_width(width)?;
                (0..MOST_REGISTER_ARGUMENTS as u64)
                    .map(|n| {
                        self.load(stack.wrapping_add(n * width), width_of, Signedness::Unsigned)
                    })
                    .collect()
            }
        }
    }

    fn assign(&mut self, places: &[Place], value: &Expr) -> Result<(), Stop> {
        let hint = match places {
            [place] => register_name(place).and_then(|name| self.register_width(name)),
            _ => None,
        };
        let hint = hint.unwrap_or(self.file.pointer);
        match (places, value) {
            ([place], value) => {
                let is_zero = matches!(value, Expr::Const(constant) if constant.value == 0);
                let value = self.value(value, hint)?;
                self.write(place, value)?;
                if is_zero
                    && let Some(name) = register_name(place)
                    && let Some(Named::Part(Part { slot, write: Write::Clears, .. })) =
                        self.file.named(name)
                {
                    self.whole[slot] = Whole::Kept;
                }
                Ok(())
            }
            // A load of a pair, as `ldp`, fills each place from the next
            // address.
            (places, Expr::Load { width, signed, address }) => {
                let first = self.word(address, self.file.pointer)?.bits;
                let size = u64::from(width.bits() / 8);
                for (at, place) in (0..).map(|n| first.wrapping_add(n * size)).zip(places) {
                    let loaded = self.load(at, *width, *signed)?;
                    self.write(place, Value::Word(loaded))?;
                }
                Ok(())
            }
            ([quotient, remainder], value) => self.assign_divide(quotient, remainder, value),
            _ => Err(Stop::Unsupported("two places for one value that is no load")),
        }
    }

    /// The flags of `field`, where a line before set them.
    fn flags_of(&self, field: FlagsField) -> Result<Nzcv, Stop> {
        self.flags[field.index()].ok_or(Stop::UnknownFlags)
    }

    fn write(&mut self, place: &Place, value: Value) -> Result<(), Stop> {
        match (place, value) {
            (Place::Name(name), Value::Flags(flags))
                if let Some(field) = FlagsField::named(name) =>
            {
                self.flags[field.index()] = Some(flags);
                Ok(())
            }
            // `tst` shows as `flags = x0 & 3`: it sets N and Z by the value,
            // and clears V, and C as the architecture does.
            (Place::Name(name), Value::Word(word)) if name == "flags" => {
                let width = word.width.unwrap_or(self.file.pointer);
                self.flags[FlagsField::FIRST.index()] = Some(Nzcv {
                    negative: (word.bits >> (width.bits() - 1)) & 1 == 1,
                    zero: word.bits == 0,
                    carry: self.file.carry_after_test(),
                    overflow: false,
                });
                Ok(())
            }
            (_, Value::Flags(_)) => Err(Stop::Unsupported("flags written to a register")),
            (Place::Name(name), Value::Word(word)) if self.write_condition(name, word) => Ok(()),
            // A write of an argument that the caller passed on the stack, as
            // `arg1 = esi` before a jump to another function of 32-bit x86,
            // stores the width of its place.
            (Place::Stack(place), Value::Word(word)) => {
                let at = self.stack_place(*place)?;
                let width = match (place, self.file.arguments) {
                    (StackPlace::Argument(_), Arguments::OnStack { width, .. }) => {
                        stack_width(width)?
                    }
                    _ => word.width.unwrap_or(self.file.pointer),
                };
                self.store(at, width, word.bits)
            }
            (Place::Register(register), Value::Word(word)) => {
                self.set_register(register.name(), word.bits)
            }
            (Place::Name(name), Value::Word(word)) => self.set_register(name, word.bits),
            (Place::Memory(_) | Place::Part(_), Value::Word(_)) => {
                Err(Stop::Unsupported("a write to a place that is no name"))
            }
        }
    }

    fn set_register(&mut self, name: &str, bits: u64) -> Result<(), Stop> {
        match self.file.named(name) {
            Some(Named::Part(Part { slot, width, shift, write })) => {
                let part = width.mask() << shift;
                let kept = match (write, self.whole[slot]) {
                    (Write::Clears, _) => {
                        self.whole[slot] = Whole::Value;
                        0
                    }
                    (Write::Keeps, Whole::Kept) => self.registers[slot] & !part,
                    // The bits above hold what the code left there, which
                    // the high IL need not show: both views put the same
                    // unknown bits there.
                    (Write::Keeps, Whole::Value) => {
                        let below = (1 << shift) - 1;
                        let address = self.program.lines[self.line].0;
                        let above = mix(address ^ mix(self.seed));
                        if shift > 0 {
                            self.whole[slot] = Whole::Kept;
                        }
                        (self.registers[slot] & below) | (above & !(part | below))
                    }
                };
                self.registers[slot] = (kept | ((bits << shift) & part)) & self.file.pointer.mask();
                self.written[slot] = self.calls;
                Ok(())
            }
            // The write of `pc` returns, which the step sees.
            Some(Named::Zero(_) | Named::ProgramCounter { .. }) => Ok(()),
            None => Err(Stop::UnknownName(name.to_string())),
        }
    }

    /// The width that a write to the register `name` sets.
    fn register_width(&self, name: &str) -> Option<Width> {
        match self.file.named(name)? {
            Named::Part(Part { width, .. }) | Named::Zero(width) => Some(width),
            Named::ProgramCounter { .. } => Some(self.file.pointer),
        }
    }

    /// The value of `expr` as a word.
    fn word(&mut self, expr: &Expr, hint: Width) -> Result<Word, Stop> {
        match self.value(expr, hint)? {
            Value::Word(word) => Ok(word),
            Value::Flags(_) => Err(Stop::Unsupported("flags read as a value")),
        }
    }

    /// The address of the slot of the global offset table for `name`. The
    /// IL names it `&@name` and the high IL `@name`, where it folds the load.
    fn slot(&mut self, name: &str) -> Word {
        let address = self.symbol("@", name);
        self.slots.insert(address.bits, name.to_string());
        address
    }

    /// A pointer to a symbol, at the width of a pointer.
    fn symbol(&self, kind: &str, name: &str) -> Word {
        Word::of_width(symbol_hash(kind, name), self.file.pointer)
    }

    /// The value of `expr`. `hint` is the width of the place it goes to,
    /// which a place on the stack as `var_8` takes, as it names no width.
    fn value(&mut self, expr: &Expr, hint: Width) -> Result<Value, Stop> {
        let pointer = self.file.pointer;
        let word = match expr {
            Expr::Const(constant) | Expr::Absolute(constant) => Word::new(constant.value, None),
            Expr::Name(name) => self.read_name(name)?,
            Expr::Register(register) => self.read_name(register.name())?,
            Expr::Role(role, width) => self.read_role(*role, *width)?,
            Expr::Stack(place) => {
                let at = self.stack_place(*place)?;
                // The place holds a whole register, whose low part lies last in
                // big-endian memory.
                if self.file.order == ByteOrder::Big && hint < pointer {
                    let whole = self.load(at, pointer, Signedness::Unsigned)?;
                    Word::of_width(whole.bits & hint.mask(), hint)
                } else {
                    self.load(at, hint, Signedness::Unsigned)?
                }
            }
            Expr::AddressOf(Symbol::Named(name)) if let Some(slot) = name.strip_prefix('@') => {
                self.slot(slot)
            }
            Expr::AddressOf(symbol) => Word::of_width(self.address_of(symbol)?, pointer),
            Expr::Slot(name) => self.slot(name),
            // Parentheses group; `&[esi]` is the address it names.
            Expr::Group(value) | Expr::AddressOfMemory(value) | Expr::Immediate(value) => {
                return self.value(value, hint);
            }
            Expr::Relative(_) => return Err(Stop::Unsupported("a branch target as a value")),
            Expr::Load { width, signed, address } => {
                let at = self.word(address, pointer)?.bits;
                match self.slots.get(&at) {
                    // A slot of the global offset table holds the address of
                    // its symbol, which the high IL shows as `&name`.
                    Some(name) if *width == pointer && !self.memory.contains_key(&at) => {
                        self.symbol("&", name)
                    }
                    _ => self.load(at, *width, *signed)?,
                }
            }
            Expr::LoadPlace { width, signed, place } => {
                let at = self.stack_place(*place)?;
                self.load(at, *width, *signed)?
            }
            Expr::Memory(_) => return Err(Stop::Unsupported("a memory operand of no width")),
            Expr::Raw(_) => return Err(Stop::Unsupported("a value that the tree does not hold")),
            Expr::Float(_) => return Err(Stop::Unsupported("a floating-point value")),
            Expr::Pair { .. } | Expr::Lane { .. } | Expr::LoadList(_) => {
                return Err(Stop::Unsupported("a pair, a lane or a list of registers"));
            }
            Expr::Aligned { .. } => return Err(Stop::Unsupported("an aligned address")),
            Expr::SizedMemory { .. } => return Err(Stop::Unsupported("a string of x86")),
            Expr::Object(_) => return Err(Stop::Unsupported("a text as a value")),
            Expr::Unary(op, value) => unary(*op, self.word(value, hint)?),
            Expr::Binary(op, left_expr, right_expr) => {
                let (left, right) = match op {
                    // The amount of a shift sets no width of what it shifts.
                    BinaryOp::Shift(..) => {
                        (self.word(left_expr, hint)?, self.word(right_expr, hint)?)
                    }
                    _ => self.operands(left_expr, right_expr, hint)?,
                };
                // The IL loads a narrow value into a register before it
                // computes with it. Where no other operand sets the width, as
                // in `4*(load.8 [esi + ebp])`, the load takes the width of
                // the place the result goes to. A compare reads a load at its
                // own width, as `compare(load.8 [eax], 0x80)`.
                let (left, right) = match op {
                    BinaryOp::Compare(_) => self.at_compare_width(left, right),
                    // A shift has the width of what it shifts, whatever the
                    // width of the amount. A constant shifted takes the width
                    // of the place too, which sets how far the code can
                    // shift it, and at least 32 bits, as the code shifts in
                    // a register before it stores a narrow place, as
                    // `store.8 [arg1 + 0x6] = (1 << arg2) | …`.
                    BinaryOp::Shift(..) if left.width.is_none() => {
                        (Word::new(left.bits, Some(hint.max(Width::Bits32))), right)
                    }
                    BinaryOp::Shift(..) => (widened_load(left, left_expr, None, hint), right),
                    _ => (
                        widened_load(left, left_expr, right.width, hint),
                        widened_load(right, right_expr, left.width, hint),
                    ),
                };
                match self.shifted_out(*op, left, right) {
                    Some(word) => word,
                    None => binary(*op, left, right),
                }
            }
            Expr::Extend { value, from, signed, shift } => {
                let value = self.word(value, hint)?;
                let shift = shift.map_or(0, |shift| shift.value);
                let extended = extend(value.bits, *from, *signed);
                Word::of_width(
                    extended.checked_shl(u32::try_from(shift).unwrap_or(u32::MAX)).unwrap_or(0),
                    pointer,
                )
            }
            Expr::Select { code, then, otherwise } => {
                let (field, cond) = match code {
                    SelectCond::Code(code) => (FlagsField::FIRST, FlagCond::of_code(*code)),
                    SelectCond::Flags(cond) => (FlagsField::FIRST, FlagCond::of_cond(*cond)),
                    SelectCond::Bit(bit) => condition_bit(*bit)?,
                };
                let chosen = if self.flags_of(field)?.holds(cond) { then } else { otherwise };
                return self.value(chosen, hint);
            }
            Expr::Choose { test, then, otherwise } => {
                let chosen = match self.word(test, pointer)?.bits {
                    0 => otherwise,
                    _ => then,
                };
                return self.value(chosen, hint);
            }
            Expr::Flags(field, cond) => {
                // The x86 `setCC` writes a byte, to a register or to memory.
                let flags = self.flags_of(*field)?;
                Word::of_width(u64::from(flags.holds(FlagCond::of_cond(*cond))), Width::Bits8)
            }
            Expr::Apply(callee, arguments) => return self.apply(callee, arguments, hint),
            Expr::AtWidth { width, value } => {
                Word::of_width(self.word(value, *width)?.bits, *width)
            }
        };
        Ok(Value::Word(word))
    }

    /// The values of the two operands of an operation. A place on the
    /// stack, as `var_8`, names no width, so it takes the width of the
    /// other operand, as `compare(w27, var_22a8)` reads 32 bits of
    /// `var_22a8`. The other operand reads first then, which a place can
    /// take, as reading a place changes nothing. A load sets no width
    /// here, as the IL widens a narrow load before it computes with it.
    fn operands(&mut self, left: &Expr, right: &Expr, hint: Width) -> Result<(Word, Word), Stop> {
        let is_place = |expr: &Expr| matches!(expr, Expr::Stack(_));
        let place_width = |other: Word, expr: &Expr| match is_load(expr) {
            true => hint,
            false => other.width.unwrap_or(hint),
        };
        match (is_place(left), is_place(right)) {
            (true, false) => {
                let other = self.word(right, hint)?;
                Ok((self.word(left, place_width(other, right))?, other))
            }
            (false, true) => {
                let other = self.word(left, hint)?;
                Ok((other, self.word(right, place_width(other, left))?))
            }
            _ => Ok((self.word(left, hint)?, self.word(right, hint)?)),
        }
    }

    /// The result of the shift `op` of `left` by `right`, where the
    /// architecture shifts each bit out at such an amount, as the A32
    /// `lsl r0, r3` with `r3` of 32 gives 0. `None` where the shift reads
    /// its amount as [`binary`] does.
    fn shifted_out(&self, op: BinaryOp, left: Word, right: Word) -> Option<Word> {
        let BinaryOp::Shift(shift, _) = op else { return None };
        let width = left.width.unwrap_or(Width::Bits64);
        let bits = width.bits();
        let ShiftAmount::Saturates { mask } = self.file.shift_amount(bits) else { return None };
        if right.bits & mask < u64::from(bits) {
            return Some(binary(op, left, Word::new(right.bits & mask, right.width)));
        }
        let bits = match shift {
            Shift::Left | Shift::Right => 0,
            Shift::RightArithmetic if sign_extend(left.bits, width) < 0 => u64::MAX,
            Shift::RightArithmetic => 0,
            Shift::RotateRight => return None,
        };
        Some(Word::of_width(bits, width))
    }

    /// `left` and `right` at the width of the compare of the line, where
    /// the instruction compares fewer bits than its registers hold.
    fn at_compare_width(&self, left: Word, right: Word) -> (Word, Word) {
        let address = self.program.lines[self.line].0;
        match self.program.compare_widths.get(&address) {
            Some(&width) => (Word::of_width(left.bits, width), Word::of_width(right.bits, width)),
            None => (left, right),
        }
    }

    /// An operation that the IL spells as a function, or a call of the
    /// high IL inside an expression, as `if (strlen(x0) == 0) …`.
    fn apply(&mut self, callee: &Expr, arguments: &[Expr], hint: Width) -> Result<Value, Stop> {
        let mut words = Vec::with_capacity(arguments.len());
        match (callee, arguments) {
            // A compare reads its operands at one width, as an operation on
            // two values does.
            (Expr::Name(name), [left, right]) if name == "compare" => {
                let (left, right) = self.operands(left, right, hint)?;
                let (left, right) = self.at_compare_width(left, right);
                words.extend([left, right]);
            }
            _ => {
                // An argument of a call fills its register, whatever the
                // width of the place that the result goes to.
                let hint = match callee {
                    Expr::Name(name) if is_known_function(name) => hint,
                    _ => self.file.pointer,
                };
                for argument in arguments {
                    match self.value(argument, hint)? {
                        Value::Word(word) => words.push(word),
                        Value::Flags(_) => return Err(Stop::Unsupported("flags as an argument")),
                    }
                }
            }
        }
        if let Expr::Name(name) = callee
            && let Some(value) = operation(name, &words, self.file.pointer)
        {
            let address = self.program.lines[self.line].0;
            return match value {
                Ok(Value::Flags(flags)) if self.program.unsigned_compares.contains(&address) => {
                    Ok(Value::Flags(flags.with_unsigned_order()))
                }
                value => value,
            };
        }
        let callee = self.callee(callee)?;
        let result = self.call(callee, words);
        Ok(Value::Word(Word::of_width(result, self.file.pointer)))
    }

    /// The address a call goes to: the value of a register or a role, or
    /// the address of a function by its name, `&name`, which a slot of the
    /// global offset table holds where code calls through a register.
    fn callee(&mut self, callee: &Expr) -> Result<u64, Stop> {
        match callee {
            Expr::Name(name) => match self.read_name(name) {
                Ok(word) => Ok(word.bits),
                Err(Stop::UnknownName(_)) => Ok(self.symbol("&", name).bits),
                Err(stop) => Err(stop),
            },
            // A call that the view names by its distance, as `call $+0x217a4`,
            // goes that far from the line.
            Expr::Relative(distance) => {
                let address = self.program.lines[self.line].0;
                Ok(address.wrapping_add_signed(*distance))
            }
            // The x86 `call [rax + 0x70]` goes to the pointer there.
            Expr::Memory(address) => {
                let at = self.word(address, self.file.pointer)?.bits;
                Ok(self.load(at, self.file.pointer, Signedness::Unsigned)?.bits)
            }
            callee => Ok(self.word(callee, self.file.pointer)?.bits),
        }
    }

    /// Move the stack pointer past what the callee of the call at
    /// `address` pops as it returns.
    fn pop_after(&mut self, address: u64) {
        if let Some(&popped) = self.program.popped.get(&address) {
            let stack = self.file.stack;
            let moved = self.registers[stack].wrapping_add_signed(popped);
            self.registers[stack] = moved & self.file.pointer.mask();
        }
    }

    fn call(&mut self, callee: u64, arguments: Vec<Word>) -> u64 {
        self.call_with(callee, arguments, Vec::new())
    }

    /// A call whose arguments that `stale` marks hold what an earlier call
    /// left.
    fn call_with(&mut self, callee: u64, arguments: Vec<Word>, stale: Vec<bool>) -> u64 {
        let in_registers = match self.file.arguments {
            Arguments::OnStack { .. } => LOCAL_ARGUMENT_SLOTS
                .iter()
                .map(|slot| Word::of_width(self.registers[*slot], self.file.pointer))
                .collect(),
            Arguments::InRegisters { .. } => Vec::new(),
        };
        self.emit(Event::Call { callee, arguments, in_registers, stale });
        self.calls += 1;
        // A call changes the registers that the convention lets it change,
        // but compiled code never reads one of them before it writes it
        // again. The high IL can move a call past the writes of such a
        // register, as it folds the call into a later line, so a change of
        // them would show that move as a difference where the function does
        // the same. A call changes only the result, the flags and memory
        // here. It can change the frame of the function only through a
        // pointer the function gives it, and the two views read that the
        // same, so the stack keeps what the function wrote.
        let result =
            self.inputs.value(self.seed, Tag::Result, self.calls) & self.file.pointer.mask();
        self.registers[self.file.result] = result;
        self.written[self.file.result] = self.calls;
        self.whole[self.file.result] = Whole::Value;
        if let Some(high) = self.file.result_high
            && !self.program.keeps_result_high.contains(&callee)
        {
            self.whole[high] = Whole::Value;
            self.written[high] = self.calls;
            self.registers[high] = self.inputs.value(self.seed, Tag::ResultHigh, self.calls)
                & self.file.pointer.mask();
        }
        self.result = Some(result);
        for (index, flags) in self.flags.iter_mut().enumerate() {
            if !FIELDS_KEPT_OVER_A_CALL.contains(&index) {
                *flags = None;
            }
        }
        let entry_stack = self.entry_stack;
        self.memory.retain(|address, _| on_stack(entry_stack, *address));
        self.forget_arguments();
        result
    }

    /// Forget the places on the stack of the arguments of the call that ran
    /// last: see [`Forgets`].
    fn forget_arguments(&mut self) {
        let addresses: Vec<u64> = match self.forgets {
            Forgets::By(passed) => passed
                .get(&self.program.lines[self.line].0)
                .into_iter()
                .flatten()
                .flat_map(|&at| (0..pointer_bytes(self.file.pointer)).map(move |n| at + n as i64))
                .map(|at| self.entry_stack.wrapping_add_signed(at) & self.file.pointer.mask())
                .collect(),
            Forgets::As(forgotten) => {
                forgotten.get(self.calls as usize - 1).cloned().unwrap_or_default()
            }
        };
        for address in &addresses {
            self.memory.remove(address);
        }
        self.forgotten.push(addresses);
    }

    fn read_name(&self, name: &str) -> Result<Word, Stop> {
        let pointer = self.file.pointer;
        if let Some(named) = self.file.named(name) {
            return Ok(match named {
                Named::Part(Part { slot, width, shift, .. }) => {
                    Word::of_width(self.registers[slot] >> shift, width)
                }
                Named::Zero(width) => Word::of_width(0, width),
                Named::ProgramCounter { ahead } => {
                    // A literal load from `pc` reads from a multiple of 4.
                    let address = self.program.lines[self.line].0;
                    Word::of_width(address.wrapping_add(ahead) & !3, pointer)
                }
            });
        }
        if name == "cr" {
            return Ok(self.condition_register());
        }
        if name == "_gp" {
            return Ok(self.symbol("", name));
        }
        Err(Stop::UnknownName(name.to_string()))
    }

    /// The value of `role`, or its low bits where a `width` cuts it, as
    /// `arg2.32` does.
    fn read_role(&self, role: Role, width: Option<Width>) -> Result<Word, Stop> {
        let whole = match role {
            Role::Result => Word::of_width(self.result.ok_or(Stop::NoCallYet)?, self.file.pointer),
            Role::Argument(number) => self.entry_argument(argument_index(number)?)?,
        };
        Ok(width.map_or(whole, |width| Word::of_width(whole.bits, width)))
    }

    /// Argument `number`, from 0, as it came in, or as the code left it
    /// where the ABI passes it on the stack: there `arg3` names the place.
    fn entry_argument(&self, number: usize) -> Result<Word, Stop> {
        let pointer = self.file.pointer;
        match self.file.arguments {
            Arguments::InRegisters { slots, count } if number < count => {
                Ok(Word::of_width(self.entry[slots[number]], pointer))
            }
            Arguments::InRegisters { .. } => Err(Stop::UnknownName(format!("arg{}", number + 1))),
            Arguments::OnStack { first, width } => {
                let at = self.entry_stack.wrapping_add(first + number as u64 * width);
                let width = stack_width(width)?;
                self.load(at, width, Signedness::Unsigned)
            }
        }
    }

    /// The address of a place on the stack, by its distance from the stack
    /// pointer at the entry: `var_8` is 8 bytes below it, and `arg_10` is
    /// 0x10 bytes above it. An argument has a place where the ABI passes it
    /// on the stack.
    fn stack_place(&self, place: StackPlace) -> Result<u64, Stop> {
        let at = match (place, self.file.arguments) {
            (StackPlace::At(at), _) => self.entry_stack.wrapping_add_signed(at),
            (StackPlace::Argument(number), Arguments::OnStack { first, width }) => {
                self.entry_stack.wrapping_add(first + argument_index(number)? as u64 * width)
            }
            (StackPlace::Argument(_), Arguments::InRegisters { .. }) => {
                return Err(Stop::UnknownName(place.to_string()));
            }
        };
        Ok(at & self.file.pointer.mask())
    }

    fn address_of(&self, symbol: &Symbol) -> Result<u64, Stop> {
        match symbol {
            Symbol::Stack(place) => self.stack_place(*place),
            Symbol::Named(name) => Ok(self.symbol("&", name).bits),
            Symbol::Text(text) => Ok(self.symbol("\"", text).bits),
            Symbol::TextAt { text, offset } => {
                let start = self.symbol("\"", text).bits;
                Ok(start.wrapping_add(*offset) & self.file.pointer.mask())
            }
            Symbol::Number(_) => {
                Err(Stop::Unsupported("an address that the code names by a number"))
            }
        }
    }

    /// The byte at `address`, and how far it is from the lowest byte of a
    /// value of `size` bytes at `start`, in the order of the architecture.
    fn byte_shift(&self, offset: u64, size: u64) -> u64 {
        match self.file.order {
            ByteOrder::Little => 8 * offset,
            ByteOrder::Big => 8 * (size - 1 - offset),
        }
    }

    /// The byte at `address` of a table of cases, where one holds it.
    fn table_byte(&self, address: u64) -> Option<u8> {
        self.program.tables.iter().find_map(|(start, bytes)| {
            bytes.get(usize::try_from(address.checked_sub(*start)?).ok()?).copied()
        })
    }

    fn load(&self, address: u64, width: Width, signed: Signedness) -> Result<Word, Stop> {
        let size = byte_count(width)?;
        let bits = (0..size).fold(0, |bits, offset| {
            let at = address.wrapping_add(offset);
            let byte = match self.memory.get(&at) {
                Some(byte) => *byte,
                None => {
                    self.table_byte(at).unwrap_or_else(|| self.fresh_byte(at, self.epoch_of(at)))
                }
            };
            bits | (u64::from(byte) << self.byte_shift(offset, size))
        });
        Ok(match signed {
            Signedness::Unsigned => Word::of_width(bits, width),
            Signedness::Signed => {
                Word::of_width(sign_extend(bits, width) as u64, self.file.pointer)
            }
        })
    }

    fn store(&mut self, address: u64, width: Width, bits: u64) -> Result<(), Stop> {
        let size = byte_count(width)?;
        for offset in 0..size {
            let byte = (bits >> self.byte_shift(offset, size)) as u8;
            self.memory.insert(address.wrapping_add(offset), byte);
        }
        // A store to the stack is no event: the frame is the function's own,
        // and above it the ABI lets the function keep registers, as PowerPC
        // keeps `lr` and MIPS the argument registers there.
        if !on_stack(self.entry_stack, address) {
            self.emit(Event::Store { address, width, value: bits & width.mask() });
        }
        Ok(())
    }

    /// The memory off the stack reads anew after each call; the stack keeps
    /// what it held.
    fn epoch_of(&self, address: u64) -> u64 {
        if on_stack(self.entry_stack, address) { 0 } else { self.calls }
    }

    /// A byte that memory holds where the function did not write it: a byte
    /// of the word that a hash of its address gives.
    fn fresh_byte(&self, address: u64, epoch: u64) -> u8 {
        let word = fresh(self.seed, Tag::Memory, (address & !7) ^ (epoch << 56));
        (word >> (8 * (address & 7))) as u8
    }
}

/// Whether `address` is on the stack of a function whose stack pointer at
/// the entry was `entry_stack`: in its frame, or in the arguments above it.
fn on_stack(entry_stack: u64, address: u64) -> bool {
    /// How far above the stack pointer at the entry the arguments reach.
    const ARGUMENT_AREA: u64 = 0x1000;
    address.wrapping_sub(entry_stack.wrapping_sub(FRAME_DEPTH)) < FRAME_DEPTH + ARGUMENT_AREA
}

/// `word`, the value of `expr`, at the width `hint` where `expr` is a load
/// of fewer than 32 bits and `other`, the width of the other operand, sets
/// none. The load is unsigned, as a signed load already has the width of a
/// pointer, so the bits above it are zero. A load of 32 bits already has the
/// width of the register the IL computes in, as `ldr w0` of AArch64.
fn widened_load(word: Word, expr: &Expr, other: Option<Width>, hint: Width) -> Word {
    match word.width {
        Some(width)
            if other.is_none()
                && width.bits() < 32
                && width.bits() < hint.bits()
                && is_load(expr) =>
        {
            Word::new(word.bits, Some(hint))
        }
        _ => word,
    }
}

/// The width of the load from `address` that `value` makes, where it makes
/// one.
fn loaded_width(value: &Expr, address: &Expr) -> Option<Width> {
    let found = core::cell::Cell::new(None);
    value.any(&|part| match part {
        Expr::Load { width, address: loaded, .. } if **loaded == *address => {
            found.set(Some(*width));
            true
        }
        _ => false,
    });
    found.get()
}

/// Whether `expr` is a load, in parentheses or not.
fn is_load(expr: &Expr) -> bool {
    match expr {
        Expr::Group(inner) | Expr::AtWidth { value: inner, .. } => is_load(inner),
        Expr::Load { .. } | Expr::LoadPlace { .. } => true,
        _ => false,
    }
}

/// Whether `step` writes the flags in its text, as `flags = compare(x0, 1)`.
fn sets_flags(step: &Step) -> bool {
    match step {
        Step::Statement(statement) => statement_sets_flags(statement),
    }
}

/// Whether `statement` writes the flags in its text, also inside a
/// condition, as `if (ne) flags = compare(r0, 0)`.
fn statement_sets_flags(statement: &TreeStatement) -> bool {
    match statement {
        TreeStatement::Assign { places, .. } => places
            .iter()
            .any(|place| matches!(place, Place::Name(name) if parts::is_condition(name))),
        TreeStatement::Conditional { body, .. } => body.iter().any(statement_sets_flags),
        _ => false,
    }
}

/// How many bytes a pointer of `width` takes.
fn pointer_bytes(width: Width) -> u64 {
    u64::from(width.bits() / 8)
}

/// The width of an argument on the stack, by its bytes.
fn stack_width(bytes: u64) -> Result<Width, Stop> {
    match bytes {
        4 => Ok(Width::Bits32),
        8 => Ok(Width::Bits64),
        _ => Err(Stop::Unsupported("an argument on the stack of no 4 or 8 bytes")),
    }
}

/// The width of each compare of `insns` narrower than `pointer`, by the
/// address of the compare and of each instruction after it that reads the
/// flags before another writes them.
fn compare_widths(insns: &[Insn], pointer: Width) -> AddressMap<Width> {
    let flags = hereticus_il::Reg::Flags;
    let mut widths = AddressMap::default();
    let mut narrow = None;
    for insn in insns {
        let Some(lifted) = hereticus_il::arch::lift_named(insn).map(|named| named.lifted) else {
            narrow = None;
            continue;
        };
        if let Some(width) = narrow
            && lifted.reads.contains(flags)
        {
            widths.insert(insn.address, width);
        }
        if lifted.writes.contains(flags) {
            narrow = match lifted.test {
                Some(hereticus_il::Test::Compare { width, .. }) if width < pointer => Some(width),
                _ => None,
            };
            if let Some(width) = narrow {
                widths.insert(insn.address, width);
            }
        }
    }
    widths
}

/// The addresses of the compares of `insns` whose order has no sign.
fn unsigned_compares(insns: &[Insn]) -> AddressSet {
    use hereticus_il::{Comparison, Test};
    insns
        .iter()
        .filter(|insn| {
            hereticus_il::arch::lift_named(insn).is_some_and(|named| {
                matches!(
                    named.lifted.test,
                    Some(Test::Compare { comparison: Comparison::Unsigned { .. }, .. })
                )
            })
        })
        .map(|insn| insn.address)
        .collect()
}

/// The field and the condition that bit `bit` of the PowerPC condition
/// register holds. The last bit of a field copies the summary overflow of
/// `XER`, which no run models.
fn condition_bit(bit: u8) -> Result<(FlagsField, FlagCond), Stop> {
    let field = FlagsField::new(bit / 4)
        .ok_or(Stop::Unsupported("a bit outside the condition register"))?;
    let cond = match bit % 4 {
        0 => FlagCond::SignedLess,
        1 => FlagCond::SignedGreater,
        2 => FlagCond::Equal,
        _ => return Err(Stop::Unsupported("the summary overflow of the condition register")),
    };
    Ok((field, cond))
}

/// The most arguments that a role names, as `arg9` of 32-bit x86, which
/// passes its arguments on the stack, so more than in registers.
const MOST_NAMED_ARGUMENTS: usize = 64;

/// The name of the register that `place` is. A step made from the text of an
/// instruction that the IL does not lift holds it as a name alone.
fn register_name(place: &Place) -> Option<&str> {
    match place {
        Place::Name(name) => Some(name),
        Place::Register(register) => Some(register.name()),
        Place::Stack(_) | Place::Memory(_) | Place::Part(_) => None,
    }
}

/// The index, from 0, of the argument that `arg1` names as `number` 1.
/// Where the arguments come in registers, [`Machine::entry_argument`] reads
/// only as many as there are.
fn argument_index(number: usize) -> Result<usize, Stop> {
    match number {
        1..=MOST_NAMED_ARGUMENTS => Ok(number - 1),
        _ => Err(Stop::UnknownName(Role::Argument(number).to_string())),
    }
}

/// An operation that the IL spells as a function, by its name. `None`
/// where `name` is no such operation, so that it is a call.
fn operation(name: &str, arguments: &[Word], pointer: Width) -> Option<Result<Value, Stop>> {
    let word = |bits: u64| Ok(Value::Word(Word::of_width(bits, pointer)));
    let field = |lsb: Word, width: Word| -> Result<(u32, u32), Stop> {
        match (u32::try_from(lsb.bits), u32::try_from(width.bits)) {
            (Ok(lsb), Ok(width)) if (1..=64).contains(&width) && lsb + width <= 64 => {
                Ok((lsb, width))
            }
            _ => Err(Stop::Unsupported("a bit field outside 64 bits")),
        }
    };
    let ones = |width: u32| u64::MAX >> (64 - width);
    let outside = || Err(Stop::Unsupported("a field outside its register"));
    Some(match (name, arguments) {
        ("compare", [left, right]) => {
            let width = wider(left.width, right.width).unwrap_or(pointer);
            Ok(Value::Flags(Nzcv::of_compare(*left, *right, width)))
        }
        // The x86 `bt` copies one bit into the carry, which reads as a
        // borrow, so the compare it stands for holds the bit negated.
        ("bt", [value, index]) => {
            let bits = value.width.unwrap_or(pointer).bits();
            let is_set = (value.bits >> (index.bits % u64::from(bits))) & 1 == 1;
            Ok(Value::Flags(Nzcv { carry: !is_set, ..Nzcv::default() }))
        }
        ("nzcv", [bits]) => Ok(Value::Flags(Nzcv::of_bits(bits.bits))),
        // The x86 `movsx` and `movzx` widen from the width of their source.
        ("movsx", [value]) => {
            word(extend(value.bits, value.width.unwrap_or(pointer), Signedness::Signed))
        }
        ("movzx", [value]) => word(value.bits),
        ("movsxd", [value]) => word(extend(value.bits, Width::Bits32, Signedness::Signed)),
        ("sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" | "uxtw", [value]) => {
            let (from, signed) = match name {
                "sxtb" => (Width::Bits8, Signedness::Signed),
                "sxth" => (Width::Bits16, Signedness::Signed),
                "sxtw" => (Width::Bits32, Signedness::Signed),
                "uxtb" => (Width::Bits8, Signedness::Unsigned),
                "uxth" => (Width::Bits16, Signedness::Unsigned),
                _ => (Width::Bits32, Signedness::Unsigned),
            };
            word(extend(value.bits, from, signed))
        }
        // The low byte of each half, widened to the half.
        ("uxtb16", [value]) => word(value.bits & 0x00ff_00ff),
        ("sxtb16", [value]) => {
            let half = |byte: u64| extend(byte & 0xff, Width::Bits8, Signedness::Signed) & 0xffff;
            word(half(value.bits) | (half(value.bits >> 16) << 16))
        }
        // `uxtah r2, r6, r0` of A32 adds the low half of `r0`, widened, to
        // `r6`.
        ("sxtab" | "sxtah" | "uxtab" | "uxtah", [base, value]) => {
            let (from, signed) = match name {
                "sxtab" => (Width::Bits8, Signedness::Signed),
                "sxtah" => (Width::Bits16, Signedness::Signed),
                "uxtab" => (Width::Bits8, Signedness::Unsigned),
                _ => (Width::Bits16, Signedness::Unsigned),
            };
            word(base.bits.wrapping_add(extend(value.bits, from, signed)))
        }
        // The fields of `ubfx x0, x1, #lsb, #width` and its kin.
        ("ubfx", [value, lsb, width]) => {
            field(*lsb, *width).and_then(|(lsb, width)| word((value.bits >> lsb) & ones(width)))
        }
        ("sbfx", [value, lsb, width]) => field(*lsb, *width).and_then(|(lsb, width)| {
            let bits = (value.bits >> lsb) & ones(width);
            word(sign_extend_bits(bits, width) as u64)
        }),
        ("ubfiz", [value, lsb, width]) => {
            field(*lsb, *width).and_then(|(lsb, width)| word((value.bits & ones(width)) << lsb))
        }
        ("sbfiz", [value, lsb, width]) => field(*lsb, *width).and_then(|(lsb, width)| {
            word((sign_extend_bits(value.bits & ones(width), width) as u64) << lsb)
        }),
        ("bfi", [dest, source, lsb, width]) => field(*lsb, *width).map(|(lsb, width)| {
            let mask = ones(width) << lsb;
            let bits = (dest.bits & !mask) | ((source.bits << lsb) & mask);
            Value::Word(Word::new(bits, dest.width))
        }),
        // The MIPS `ext rt, rs, pos, size` and `ins`, and the A32 `bfc`,
        // which clears a field.
        ("ext", [value, lsb, width]) => {
            field(*lsb, *width).and_then(|(lsb, width)| word((value.bits >> lsb) & ones(width)))
        }
        ("ins", [dest, source, lsb, width]) => field(*lsb, *width).map(|(lsb, width)| {
            let mask = ones(width) << lsb;
            let bits = (dest.bits & !mask) | ((source.bits << lsb) & mask);
            Value::Word(Word::new(bits, dest.width))
        }),
        ("bfc", [dest, lsb, width]) => field(*lsb, *width).map(|(lsb, width)| {
            Value::Word(Word::new(dest.bits & !(ones(width) << lsb), dest.width))
        }),
        // The MIPS sign extensions of a byte and a halfword, and the swap
        // of the bytes in each halfword.
        ("seb", [value]) => word(extend(value.bits, Width::Bits8, Signedness::Signed)),
        ("seh", [value]) => word(extend(value.bits, Width::Bits16, Signedness::Signed)),
        ("wsbh", [value]) => {
            let bits = value.bits as u32;
            word(u64::from(((bits & 0x00ff_00ff) << 8) | ((bits >> 8) & 0x00ff_00ff)))
        }
        // MIPS64: a word with its sign over the register, the fields and the
        // swaps of a doubleword, the counts, and the arithmetic of Octeon.
        // Octeon names a field by its last bit, counted from its first.
        ("sext32", [value]) => word(extend(value.bits, Width::Bits32, Signedness::Signed)),
        ("dext", [value, lsb, width]) => {
            field(*lsb, *width).and_then(|(lsb, width)| word((value.bits >> lsb) & ones(width)))
        }
        ("dins", [dest, source, lsb, width]) => field(*lsb, *width).and_then(|(lsb, width)| {
            let mask = ones(width) << lsb;
            word((dest.bits & !mask) | ((source.bits << lsb) & mask))
        }),
        ("cins", [value, lsb, last]) => {
            // A field that runs past the top of the register loses the rest.
            match (lsb.bits, last.bits) {
                (lsb @ 0..=63, last @ 0..=63) => word((value.bits & ones(last as u32 + 1)) << lsb),
                _ => outside(),
            }
        }
        ("exts", [value, lsb, last]) => {
            let last = lsb.bits.saturating_add(last.bits).min(63);
            match lsb.bits {
                lsb @ 0..=63 => {
                    let up = 63 - last;
                    word(((value.bits << up) as i64 >> (up + lsb)) as u64)
                }
                _ => outside(),
            }
        }
        ("dsbh", [value]) => {
            const LOW: u64 = 0x00ff_00ff_00ff_00ff;
            word((value.bits & LOW) << 8 | (value.bits >> 8) & LOW)
        }
        ("dshd", [value]) => {
            let halves = |shift: u32| (value.bits >> shift) & 0xffff;
            word(halves(0) << 48 | halves(16) << 32 | halves(32) << 16 | halves(48))
        }
        ("dclz", [value]) => word(u64::from(value.bits.leading_zeros())),
        ("dclo", [value]) => word(u64::from(value.bits.leading_ones())),
        ("baddu", [left, right]) => word(left.bits.wrapping_add(right.bits) & 0xff),
        ("pop", [value]) => word(u64::from((value.bits as u32).count_ones())),
        ("dpop", [value]) => word(u64::from(value.bits.count_ones())),
        // The swaps of every byte: the x86 `bswap`, and the byte-reversed
        // loads and stores of PowerPC.
        ("bswap", [value]) => match value.width {
            Some(Width::Bits64) => word(value.bits.swap_bytes()),
            _ => word(u64::from((value.bits as u32).swap_bytes())),
        },
        ("bswap16", [value]) => word(u64::from((value.bits as u16).swap_bytes())),
        ("bswap32", [value]) => word(u64::from((value.bits as u32).swap_bytes())),
        ("bswap64", [value]) => word(value.bits.swap_bytes()),
        ("bfxil", [dest, source, lsb, width]) => field(*lsb, *width).map(|(lsb, width)| {
            let bits = (dest.bits & !ones(width)) | ((source.bits >> lsb) & ones(width));
            Value::Word(Word::new(bits, dest.width))
        }),
        // PowerPC: a sign extension, a count of the leading zeros, and the
        // high half of a product.
        ("extsb" | "extsh" | "extsw", [value]) => {
            let from = match name {
                "extsb" => Width::Bits8,
                "extsh" => Width::Bits16,
                _ => Width::Bits32,
            };
            word(extend(value.bits, from, Signedness::Signed))
        }
        ("cntlzw", [value]) => word(u64::from((value.bits as u32).leading_zeros())),
        ("cntlzd", [value]) => word(u64::from(value.bits.leading_zeros())),
        ("mulhwu", [left, right]) => {
            word((u64::from(left.bits as u32) * u64::from(right.bits as u32)) >> 32)
        }
        ("mulhw", [left, right]) => {
            let product = i64::from(left.bits as i32) * i64::from(right.bits as i32);
            word((product >> 32) as u64)
        }
        ("mulhdu", [left, right]) => {
            word(((u128::from(left.bits) * u128::from(right.bits)) >> 64) as u64)
        }
        ("mulhd", [left, right]) => {
            let product = i128::from(left.signed()) * i128::from(right.signed());
            word((product >> 64) as u64)
        }
        // The rotates of PowerPC, each under a mask whose bits count from the
        // top: see [`rotated_under_mask`].
        ("rlwinm", [value, shift, begin, end]) => rotated_word(*value, *shift, *begin, *end)
            .map_or_else(outside, |(rotated, mask)| word(rotated & mask)),
        ("rotlwi", [value, shift]) => {
            rotated_word(*value, *shift, Word::new(0, None), Word::new(31, None))
                .map_or_else(outside, |(rotated, mask)| word(rotated & mask))
        }
        ("extlwi", [value, count, start]) => {
            let end = Word::new(count.bits.wrapping_sub(1), None);
            rotated_word(*value, *start, Word::new(0, None), end)
                .map_or_else(outside, |(rotated, mask)| word(rotated & mask))
        }
        ("rlwimi", [dest, value, shift, begin, end]) => rotated_word(*value, *shift, *begin, *end)
            .map_or_else(outside, |(rotated, mask)| word((rotated & mask) | (dest.bits & !mask))),
        ("rldicl", [value, shift, begin]) => rotated_double(*value, shift.bits, begin.bits, 63)
            .map_or_else(outside, |(rotated, mask)| word(rotated & mask)),
        ("rldcl", [value, shift, begin]) => rotated_double(*value, shift.bits & 63, begin.bits, 63)
            .map_or_else(outside, |(rotated, mask)| word(rotated & mask)),
        ("rldicr", [value, shift, end]) => rotated_double(*value, shift.bits, 0, end.bits)
            .map_or_else(outside, |(rotated, mask)| word(rotated & mask)),
        ("rldic", [value, shift, begin]) => {
            let end = 63_u64.wrapping_sub(shift.bits);
            rotated_double(*value, shift.bits, begin.bits, end)
                .map_or_else(outside, |(rotated, mask)| word(rotated & mask))
        }
        ("rldimi", [dest, value, shift, begin]) => {
            let end = 63_u64.wrapping_sub(shift.bits);
            rotated_double(*value, shift.bits, begin.bits, end)
                .map_or_else(outside, |(rotated, mask)| {
                    word((rotated & mask) | (dest.bits & !mask))
                })
        }
        ("umulh", [left, right]) => {
            word(((u128::from(left.bits) * u128::from(right.bits)) >> 64) as u64)
        }
        ("smulh", [left, right]) => {
            let product = i128::from(left.signed()) * i128::from(right.signed());
            word((product >> 64) as u64)
        }
        // RISC-V: the smaller or the larger of two values, a rotate to the
        // left, the operations on one bit, and a value that a condition
        // clears.
        ("min" | "max", [left, right]) => {
            let (left, right) = (left.signed(), right.signed());
            word(if name == "min" { left.min(right) } else { left.max(right) } as u64)
        }
        ("minu", [left, right]) => word(left.bits.min(right.bits)),
        ("maxu", [left, right]) => word(left.bits.max(right.bits)),
        ("rol", [value, amount]) => match pointer {
            Width::Bits32 => word((value.bits as u32).rotate_left(amount.bits as u32 % 32).into()),
            _ => word(value.bits.rotate_left(amount.bits as u32 % 64)),
        },
        ("rolw", [value, amount]) => {
            let rotated = (value.bits as u32).rotate_left(amount.bits as u32 % 32);
            word(extend(rotated.into(), Width::Bits32, Signedness::Signed))
        }
        ("bset" | "bseti", [value, index]) => word(value.bits | bit_at(*index, pointer)),
        ("bclr" | "bclri", [value, index]) => word(value.bits & !bit_at(*index, pointer)),
        ("binv" | "binvi", [value, index]) => word(value.bits ^ bit_at(*index, pointer)),
        ("bext" | "bexti", [value, index]) => {
            word(u64::from(value.bits & bit_at(*index, pointer) != 0))
        }
        ("czero_eqz", [value, test]) => word(if test.bits == 0 { 0 } else { value.bits }),
        ("czero_nez", [value, test]) => word(if test.bits != 0 { 0 } else { value.bits }),
        ("mulhu", [left, right]) => {
            let product = u128::from(left.bits) * u128::from(right.bits);
            word((product >> pointer.bits()) as u64)
        }
        ("mulh", [left, right]) => {
            let product = i128::from(left.signed()) * i128::from(right.signed());
            word((product >> pointer.bits()) as u64)
        }
        ("mulhsu", [left, right]) => {
            let product = i128::from(left.signed()) * i128::from(right.bits);
            word((product >> pointer.bits()) as u64)
        }
        _ if is_known_function(name) => Err(Stop::Unsupported("an operation not modeled")),
        _ => return None,
    })
}

/// The one bit that an operation of RISC-V on a register of `width` names
/// by `index`, which it reads modulo the width.
fn bit_at(index: Word, width: Width) -> u64 {
    1 << (index.bits % u64::from(width.bits()))
}

/// Whether `name` is an operation that the IL spells as a function but
/// this module does not model, so that it is no call.
fn is_known_function(name: &str) -> bool {
    const NAMES: [&str; 61] = [
        "compare", "nzcv", "rev", "rev16", "rev32", "rbit", "clz", "cls", "extr", "scvtf", "ucvtf",
        "fcvtzs", "fcvtzu", "fcvt", "frintm", "frintp", "frintn", "frintz", "fneg", "fabs",
        "fsqrt", "fmadd", "fmsub", "fnmsub", "fnmadd", "fcfid", "fcfidu", "fctiwz", "fctidz",
        "fctiduz", "frim", "frip", "frsp", "rlwimi", "rldimi", "rlmi", "mfhc1", "mthc1", "fmin",
        "fmax", "ctz", "cpop", "clzw", "ctzw", "cpopw", "orc_b", "rev8", "mult", "multu", "madd",
        "msub", "parity", "div", "idiv", "lwl", "lwr", "swl", "swr", "mtvsrwa", "mtvsrwz",
        "mfvsrwz",
    ];
    NAMES.contains(&name) || name.starts_with("fcvt_")
}

/// The bits from `begin` to `end` of a 64-bit register, counted from the
/// top as PowerPC counts them, the bits outside where `begin` comes after
/// `end`.
fn mask_from_top(begin: u64, end: u64) -> u64 {
    let (from, to) = (u64::MAX >> begin, u64::MAX << (63 - end));
    match begin <= end {
        true => from & to,
        false => from | to,
    }
}

/// The low word of `value` rotated left by `shift` and held in both halves,
/// and the mask of the bits `begin` to `end` of that word, as `rlwinm`
/// takes them. `None` where a field is outside the word.
fn rotated_word(value: Word, shift: Word, begin: Word, end: Word) -> Option<(u64, u64)> {
    if shift.bits > 31 || begin.bits > 31 || end.bits > 31 {
        return None;
    }
    let rotated = u64::from((value.bits as u32).rotate_left(shift.bits as u32));
    Some((rotated << 32 | rotated, mask_from_top(begin.bits + 32, end.bits + 32)))
}

/// `value` rotated left by `shift`, and the mask of the bits `begin` to
/// `end`, as `rldicl` and its kin take them. `None` where a field is
/// outside the register.
fn rotated_double(value: Word, shift: u64, begin: u64, end: u64) -> Option<(u64, u64)> {
    if shift > 63 || begin > 63 || end > 63 {
        return None;
    }
    Some((value.bits.rotate_left(shift as u32), mask_from_top(begin, end)))
}

fn unary(op: UnaryOp, value: Word) -> Word {
    match op {
        UnaryOp::Negate => Word::new(value.bits.wrapping_neg(), value.width),
        UnaryOp::Not => Word::new(!value.bits, value.width),
        UnaryOp::LogicalNot => Word::new(u64::from(value.bits == 0), None),
    }
}

fn binary(op: BinaryOp, left: Word, right: Word) -> Word {
    // A shift has the width of what it shifts: `1 << cl` shifts a constant
    // by an amount of 8 bits, and gives no 8-bit result.
    let width = match op {
        BinaryOp::Shift(..) => left.width,
        _ => wider(left.width, right.width),
    };
    let bits = width.unwrap_or(Width::Bits64).bits();
    let (a, b) = (left.bits & mask(width), right.bits & mask(width));
    let amount = (right.bits % u64::from(bits)) as u32;
    let result = match op {
        BinaryOp::Add => a.wrapping_add(b),
        BinaryOp::Subtract => a.wrapping_sub(b),
        BinaryOp::Multiply | BinaryOp::Scale => a.wrapping_mul(b),
        // AArch64 gives zero for a divide by zero.
        BinaryOp::Divide | BinaryOp::UnsignedDivide => a.checked_div(b).unwrap_or(0),
        BinaryOp::UnsignedMultiply => a.wrapping_mul(b),
        BinaryOp::UnsignedRemainder => a.checked_rem(b).unwrap_or(0),
        BinaryOp::Remainder => {
            let width = width.unwrap_or(Width::Bits64);
            let (sa, sb) = (sign_extend(a, width), sign_extend(b, width));
            sa.checked_rem(sb).unwrap_or(0) as u64
        }
        BinaryOp::And => a & b,
        BinaryOp::Or => a | b,
        BinaryOp::Xor => a ^ b,
        BinaryOp::Shift(Shift::Left, _) => a << amount,
        BinaryOp::Shift(Shift::Right, _) => a >> amount,
        BinaryOp::Shift(Shift::RightArithmetic, _) => {
            (sign_extend(a, width.unwrap_or(Width::Bits64)) >> amount) as u64
        }
        BinaryOp::Shift(Shift::RotateRight, _) if amount == 0 => a,
        BinaryOp::Shift(Shift::RotateRight, _) => (a >> amount) | (a << (bits - amount)),
        BinaryOp::Compare(relation) => {
            let width = width.unwrap_or(Width::Bits64);
            let (sa, sb) = (sign_extend(a, width), sign_extend(b, width));
            let holds = match relation {
                Relation::Equal => a == b,
                Relation::NotEqual => a != b,
                Relation::Less => sa < sb,
                Relation::LessOrEqual => sa <= sb,
                Relation::Greater => sa > sb,
                Relation::GreaterOrEqual => sa >= sb,
                Relation::UnsignedLess => a < b,
                Relation::UnsignedLessOrEqual => a <= b,
                Relation::UnsignedGreater => a > b,
                Relation::UnsignedGreaterOrEqual => a >= b,
            };
            return Word::new(u64::from(holds), None);
        }
    };
    Word::new(result, width)
}

/// The wider of two widths. A value with no width takes the width of the
/// other.
fn wider(left: Option<Width>, right: Option<Width>) -> Option<Width> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (one, None) | (None, one) => one,
    }
}

/// The mask of a width, or of all 64 bits where there is none.
fn mask(width: Option<Width>) -> u64 {
    width.map_or(u64::MAX, Width::mask)
}

/// `bits`, widened from `from` to 64 bits.
fn extend(bits: u64, from: Width, signed: Signedness) -> u64 {
    match signed {
        Signedness::Unsigned => bits & from.mask(),
        Signedness::Signed => sign_extend(bits, from) as u64,
    }
}

/// `bits`, read as a signed number of `width`.
fn sign_extend(bits: u64, width: Width) -> i64 {
    sign_extend_bits(bits, width.bits().min(64))
}

/// `bits`, read as a signed number of `width` bits.
fn sign_extend_bits(bits: u64, width: u32) -> i64 {
    let unused = 64 - width;
    ((bits << unused) as i64) >> unused
}

/// How many bytes a value of `width` takes in memory.
fn byte_count(width: Width) -> Result<u64, Stop> {
    match width {
        Width::Bits128 => Err(Stop::Unsupported("a value of 128 bits")),
        width => Ok(u64::from(width.bits() / 8)),
    }
}

/// What a value of [`fresh`] stands for, so that each kind takes values of
/// its own.
#[derive(Clone, Copy)]
enum Tag {
    Register = 1,
    Result,
    Memory,
    ResultHigh,
}

/// A value that the inputs of `seed` give for `key`. A quarter of the
/// values are zero and half are small, positive or negative, as the
/// values code tests mostly are: a branch on `x0 == 0` then goes both ways
/// over a few seeds.
fn fresh(seed: u64, tag: Tag, key: u64) -> u64 {
    let hash = mix(seed ^ mix((tag as u64) << 56 ^ mix(key)));
    let small = (hash >> 8) & 0xf;
    match hash & 3 {
        0 => 0,
        1 => small,
        2 => small.wrapping_neg(),
        _ => hash,
    }
}

/// The SplitMix64 finalizer, which spreads each bit of `value` over all
/// bits of the result.
fn mix(value: u64) -> u64 {
    let mut z = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// A stand-in for the address of a symbol: a hash of its name. `kind`
/// keeps a text apart from a function of the same name.
fn symbol_hash(kind: &str, name: &str) -> u64 {
    // FNV-1a.
    let hash = kind.bytes().chain(name.bytes()).fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    mix(hash)
}

#[cfg(test)]
mod tests;
