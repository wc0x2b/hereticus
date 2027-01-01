//! The high IL: the IL view, with each call shown with what it passes and
//! what it gives back, each register named for what it holds, and the
//! upkeep of the frame left out.
//!
//! The IL shows one statement for each instruction, which is what the
//! matching compares. A reader wants less. On MIPS, `a1 = s0`, `call
//! strcmp` and the `a0 = &"admin"` in its delay slot are one call,
//! `strcmp("admin", s0)`. This layer reads the IL statements and the lifted
//! instructions under them, and changes nothing below it.
//!
//! The roles come from the usual ABI of the architecture, as
//! [`Arch::calling_convention`] gives it. A register shows as `arg1` where
//! it holds the first argument of the function, as it came in, on every
//! path. It shows as `ret` where it holds what the last call gave back on
//! every path. A place on the stack shows as `var_1c` where it is 0x1c
//! bytes below the stack pointer of the entry, and as `arg_10` where it is
//! 0x10 bytes above it, in the frame of the caller.
//!
//! A call shows the arguments that the code before it sets, in its block
//! and in the one block before that leads only to it, up to the last one
//! set. The code does not say how many arguments the callee reads, so an
//! argument counts only where nothing but a test reads it before the call.
//! A setting of an argument folds into the call where nothing between them
//! reads the register or changes what the setting reads, and no other path
//! from a branch between them reads it.
//!
//! The statements that only keep the frame do not show: a save of a
//! register that the function must give back as it came, its restore, a
//! move of the stack pointer, and the making of the frame pointer.

use std::collections::{HashMap, HashSet};

use hereticus_arch::{Arch, CallingConvention, LocalRegisters, NamedReg};
use hereticus_il::arch::{ByteOrder, Insn, InsnKind};
use hereticus_il::flow::{
    held_on_every_path_joined, successors, successors_with, unreachable_heads,
};
use hereticus_il::{AccessKind, Extension, Lifted, Named, Op, Operand, Reg, RegSet, Update, Width};
use hereticus_image::ArgumentBound;
use hereticus_recovery::arch::JumpTable;
use rayon::prelude::*;

use crate::arch::FrameStep;
use crate::arity::{self, Arity};
use crate::tree::{
    BinaryOp, CallResult, ConditionCode, Constant, Expr, FlagsField, Line, Place as TreePlace,
    Register, Relation, Role, Shift, ShiftSpelling, StackPlace, Statement, StoreTarget, Symbol,
    UnaryOp,
};

use crate::{Context, Fold, Statement as ViewStatement, build, folds, instruction_trees};

/// What a register holds, where the high IL knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// Argument `n` of the function, counted from 1, as it came in.
    Argument(usize),
    /// What the last call gave back.
    Result,
    /// The stack pointer of the entry, plus this many bytes.
    Stack(i64),
    /// What this register held at the entry, which is no argument.
    Entry(Reg),
    /// The address of a function, by its index in [`Body::callees`].
    Callee(usize),
    /// The low bits of what the last call gave back, which a copy of fewer
    /// bits than a register took, as `mov w1, w0` of AArch64: the bits
    /// above are zero.
    ResultLow(u32),
    /// The low bits of argument `n`, which a copy of fewer bits than a
    /// register took, as `mov eax, esi` of x86-64: the bits above are zero.
    ArgumentLow(usize, u32),
}

impl Held {
    /// Whether a call or a store through an unknown address leaves the
    /// value in a place on the stack: a pointer to the place can escape,
    /// but code writes a saved register or the address of a function there
    /// only itself.
    fn outlives_unknown_stores(self) -> bool {
        match self {
            Self::Entry(_) | Self::Callee(_) => true,
            Self::Argument(_)
            | Self::Result
            | Self::Stack(_)
            | Self::ResultLow(_)
            | Self::ArgumentLow(..) => false,
        }
    }

    /// The number of the argument that this is, whole or its low bits.
    fn argument(&self) -> Option<usize> {
        match self {
            Self::Argument(n) | Self::ArgumentLow(n, _) => Some(*n),
            Self::Result
            | Self::Stack(_)
            | Self::Entry(_)
            | Self::Callee(_)
            | Self::ResultLow(_) => None,
        }
    }

    /// What a register holds that takes the low `bits` of this, with zeros
    /// above them: nothing known of a place on the stack, or of what a
    /// register held at the entry.
    fn low_bits(self, bits: u32) -> Option<Self> {
        match self {
            Self::Result => Some(Self::ResultLow(bits)),
            Self::ResultLow(low) => Some(Self::ResultLow(low.min(bits))),
            Self::Argument(n) => Some(Self::ArgumentLow(n, bits)),
            Self::ArgumentLow(n, low) => Some(Self::ArgumentLow(n, low.min(bits))),
            Self::Stack(_) | Self::Entry(_) | Self::Callee(_) => None,
        }
    }

    /// What a register holds where two paths meet, one with `self` and one
    /// with `other`: the value, where both hold it, or its low bits, where
    /// one path holds only those, as after `mov ebp, esi; mov esi, ebp`.
    fn join(&self, other: &Self) -> Option<Self> {
        match (*self, *other) {
            (one, two) if one == two => Some(one),
            (Self::Argument(n), Self::ArgumentLow(m, bits))
            | (Self::ArgumentLow(m, bits), Self::Argument(n))
                if n == m =>
            {
                Some(Self::ArgumentLow(n, bits))
            }
            (Self::ArgumentLow(n, one), Self::ArgumentLow(m, two)) if n == m => {
                Some(Self::ArgumentLow(n, one.min(two)))
            }
            (Self::Result, Self::ResultLow(bits)) | (Self::ResultLow(bits), Self::Result) => {
                Some(Self::ResultLow(bits))
            }
            (Self::ResultLow(one), Self::ResultLow(two)) => Some(Self::ResultLow(one.min(two))),
            _ => None,
        }
    }
}

/// Whether code can reach the caller's area through an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallerArea {
    /// The function takes the address of a place there, or the high IL
    /// does not know that it does not.
    Reachable,
    /// Only the code of the function writes there.
    Private,
}

/// A register, or a place on the stack by its distance from the stack
/// pointer at the entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Place {
    Reg(Reg),
    Slot(i64),
}

/// What each register and place on the stack that the high IL knows holds
/// before one instruction.
type Holding = HashMap<Place, Held>;

/// The registers of a [`Holding`].
trait Registers {
    fn reg(&self, reg: Reg) -> Option<&Held>;
    fn set(&mut self, reg: Reg, held: Held);
    fn unset(&mut self, reg: Reg);
}

impl Registers for Holding {
    fn reg(&self, reg: Reg) -> Option<&Held> {
        self.get(&Place::Reg(reg))
    }

    fn set(&mut self, reg: Reg, held: Held) {
        self.insert(Place::Reg(reg), held);
    }

    fn unset(&mut self, reg: Reg) {
        self.remove(&Place::Reg(reg));
    }
}

/// The most instructions a call looks back over for its arguments.
const MOST_LOOKED_BACK: usize = 64;

/// The most arguments on the stack that a call shows.
const MOST_STACK_ARGUMENTS: usize = 12;

/// How many arguments a callee reads, and the registers the first of them
/// come in, on an ABI that passes them on the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Takes {
    arity: Arity,
    in_registers: LocalRegisters,
}

impl Takes {
    /// The parts that the facts of a binary keep.
    fn into_parts(self) -> (usize, ArgumentBound, LocalRegisters) {
        let (count, bound) = match self.arity {
            Arity::Exact(count) => (count, ArgumentBound::Exact),
            Arity::AtLeast(count) => (count, ArgumentBound::AtLeast),
        };
        (count, bound, self.in_registers)
    }

    fn of_parts((count, bound, in_registers): (usize, ArgumentBound, LocalRegisters)) -> Self {
        let arity = match bound {
            ArgumentBound::Exact => Arity::Exact(count),
            ArgumentBound::AtLeast => Arity::AtLeast(count),
        };
        Self { arity, in_registers }
    }
}

impl From<Arity> for Takes {
    fn from(arity: Arity) -> Self {
        Self { arity, in_registers: LocalRegisters::None }
    }
}

/// The most instructions of a callee that the high IL reads for its count
/// of arguments: a larger one costs more than the count is worth.
const MOST_READ_OF_A_CALLEE: usize = 4096;

/// Whether a function gives back a value in the result register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Returns {
    /// It can: each return reads the result register.
    Value,
    /// No call of it reads one, so a return reads nothing.
    Nothing,
}

/// What the liveness of a body takes an unknown read to be: an
/// instruction that does not lift, a call that shows no arguments, or a
/// jump out of the function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unknown {
    /// Each argument: the body shows, and must not hide a setting that
    /// code may read.
    ReadsArguments,
    /// Nothing: the body is a callee, whose count of arguments a guess
    /// must not grow.
    ReadsNothing,
}

/// The general registers that hold their own value at the entry: more than
/// any architecture here has.
const GENERAL_REGISTERS: u8 = 35;

/// The high IL statements of `insns`, which were decoded from `code`, as
/// [`crate::il_statements_in`] gives the IL statements. An architecture
/// with no [`Arch::calling_convention`] shows the IL statements.
pub fn hil_statements_in(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> Vec<ViewStatement> {
    hil_trees_in(arch, code, insns, context)
        .into_iter()
        .map(|(address, line)| ViewStatement { address, text: line.to_string() })
        .collect()
}

/// [`hil_statements_in`] as trees: the statement of each line, by the
/// address of the instruction it shows.
pub fn hil_trees_in(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> Vec<(u64, Line)> {
    hil_view_in(arch, code, insns, context).statements
}

/// A register that the function saves on the stack, where the high IL
/// shows no line for the save.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Save {
    /// The place, as the distance from the stack pointer at the entry.
    pub(crate) at: i64,
    /// The register, as the code names it.
    pub(crate) register: Register,
}

/// The high IL of a function, with what it hides that the check needs.
pub(crate) struct HilView {
    /// The statement of each line, by the address of its instruction.
    pub(crate) statements: Vec<(u64, Line)>,
    /// The registers that the function saves.
    pub(crate) saves: Vec<Save>,
    /// The places on the stack of the arguments that fold into each call,
    /// by the address of the call.
    pub(crate) passed: HashMap<u64, Vec<i64>>,
}

/// [`hil_trees_in`], with what the lines hide.
pub(crate) fn hil_view_in(
    arch: &dyn Arch,
    code: &[u8],
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> HilView {
    let abi = context.map_or(hereticus_arch::Abi::Unix, |context| context.abi);
    let Some(convention) = arch.calling_convention(abi).filter(|_| !insns.is_empty()) else {
        return HilView {
            statements: crate::il_trees_in(arch, code, insns, context),
            saves: Vec::new(),
            passed: HashMap::new(),
        };
    };
    let folds = folds(arch, insns);
    let lifts = crate::lifts_in(arch, code, insns, context);
    let il_trees = crate::trees_of_lifts(arch, code, insns, context, &lifts);
    let mut known = known_flow(arch, insns, context);
    known.ending_calls.extend(calls_named_to_end(insns, &il_trees));
    let mut body = Body::new(arch, convention, insns, &il_trees, lifts, &known);
    let returns_nothing = context
        .and_then(|context| context.calls)
        .is_some_and(|calls| calls.unread_results.contains(&insns[0].address));
    if returns_nothing {
        body.returns = Returns::Nothing;
    }
    // Each line with its registers named for their roles.
    let trees: Vec<Line> =
        il_trees.iter().enumerate().map(|(index, tree)| body.rename(index, tree)).collect();
    let mut hidden = body.upkeep.clone();
    for index in body.page_feeders(&trees) {
        hidden[index] = true;
    }
    let mut sites: Vec<CallSite> = (0..insns.len())
        .filter_map(|index| body.call_site(index, &il_trees, &trees, &folds))
        .collect();
    // A callee read for the first time reads its own code and the code of
    // its callees, so the callees of a large function read on many
    // threads: the 8826 lines of the largest function of php-fpm waited
    // for them one at a time.
    let callees: HashSet<String> = sites.iter().map(|site| site.callee.clone()).collect();
    let arities: HashMap<String, (Option<Takes>, Option<usize>)> = callees
        .into_par_iter()
        .map(|callee| {
            let read = (arity_of(arch, convention, context, &callee), fewest_set(context, &callee));
            (callee, read)
        })
        .collect();
    for site in &mut sites {
        let (arity, fewest) = arities[&site.callee];
        let most = match convention.stack_arguments {
            Some(_) => MOST_STACK_ARGUMENTS,
            None => convention.arguments.len(),
        };
        if let Some(Takes { arity, in_registers }) = arity {
            site.count = arity.shown(site.count, most);
            // A callee that reads at least some arguments can read more.
            site.counted = match arity {
                Arity::Exact(_) => Counted::ByCallee,
                Arity::AtLeast(_) => Counted::ByCaller,
            };
            site.in_registers = in_registers;
        }
        // Where the callee does not say how many it reads, the other calls
        // of it say how many it reads at least. Each argument register is
        // one a call can change, so a call that sets one passes it.
        let exact = matches!(arity, Some(Takes { arity: Arity::Exact(_), .. }));
        if let Some(fewest) = fewest.filter(|_| !exact && convention.stack_arguments.is_none()) {
            site.count = site.count.max(fewest).min(most);
        }
    }
    let live = body.live_in(&sites);
    let passed_again = body.passed_unset(&sites);
    let calls: Vec<Call> = sites
        .into_iter()
        .map(|site| Block::new(&body, &trees, &folds, &passed_again, site).into_call(&live))
        .collect();
    for call in &calls {
        for &index in &call.hidden {
            hidden[index] = true;
        }
        // A page that a call names by its register shows, though the other
        // code that reads it names the whole address.
        for &index in call.shown.iter().filter(|&&index| !body.upkeep[index]) {
            hidden[index] = false;
        }
    }
    let by_index: HashMap<usize, &Call> = calls.iter().map(|call| (call.index, call)).collect();
    let lost_places = body.places_lost(&trees);
    let mut texts: Vec<Option<Line>> = trees
        .into_iter()
        .enumerate()
        .map(|(index, tree)| match (&folds[index], by_index.get(&index)) {
            (Fold::Hidden, _) => None,
            _ if hidden[index] || line_does_nothing(&tree) => None,
            (Fold::GlobalPointer(register), _) => {
                Some(build::one(crate::global_pointer_line(register)))
            }
            (Fold::Own, Some(call)) => Some(call.line()),
            (Fold::Own, None) => Some(tree),
        })
        .collect();
    // An instruction the IL does not name shows as the decoder prints it,
    // with no value to fold into.
    Values { body: &body, live: &live, calls: &by_index, folds: &folds, raw: &body.as_printed }
        .fold(&mut texts);
    for lost in lost_places {
        lost.show_in(&mut texts);
    }
    let mut statement = |index: usize| -> Option<(u64, Line)> {
        Some((insns[index].address, texts[index].take()?))
    };
    let mut statements = Vec::with_capacity(insns.len());
    let mut index = 0;
    while index < insns.len() {
        // A delay slot runs before its call, branch or return goes, so it
        // shows before it, where it writes nothing the branch reads.
        let last =
            by_index.get(&index).map_or_else(|| body.slot_first(index), |call| Some(call.last));
        match last {
            Some(last) => {
                statements.extend((index + 1..=last).chain([index]).filter_map(&mut statement));
                index = last + 1;
            }
            None => {
                statements.extend(statement(index));
                index += 1;
            }
        }
    }
    let mut hidden_saves = body.hidden_saves();
    hidden_saves.extend(&body.save_slots);
    let mut saves: Vec<Save> = hidden_saves
        .iter()
        .filter_map(|(&at, &reg)| Some(Save { at, register: body.names_of(reg).first()?.clone() }))
        .collect();
    saves.sort_by_key(|save| save.at);
    let passed =
        calls.iter().map(|call| (insns[call.index].address, call.passed.clone())).collect();
    HilView { statements, saves, passed }
}

/// A stack or frame pointer whose place the high IL knows on one path and
/// not where that path meets another. The code after the meeting names the
/// register, and the lines that moved it are hidden, so a line of the known
/// path says where it points.
struct LostPlace {
    /// The instruction whose line says it.
    index: usize,
    /// Whether the line says it before what the instruction does, as before
    /// a branch goes.
    order: Order,
    /// The register, as the later code names it.
    register: Register,
    /// The place it points to.
    place: Expr,
}

/// Which of two things runs first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    Before,
    After,
}

impl LostPlace {
    fn show_in(self, lines: &mut [Option<Line>]) {
        let Self { index, order, register, place } = self;
        let points =
            Statement::Assign { places: vec![TreePlace::Register(register)], value: place };
        let line = lines[index].get_or_insert_with(|| Line::Statements(Vec::new()));
        // An instruction that shows as the decoder prints it holds no
        // statement to add to.
        let Line::Statements(statements) = line else { return };
        match order {
            Order::Before => statements.insert(0, points),
            Order::After => statements.push(points),
        }
    }
}

/// A call that the IL names as `call <callee>`, and the instructions before
/// it that can set its arguments.
#[derive(Debug)]
struct CallSite {
    /// The index of the call.
    index: usize,
    /// The index of the last instruction of the call: its last delay slot,
    /// or the call itself.
    last: usize,
    /// The name of the callee.
    callee: String,
    /// The callee as the call shows it.
    callee_tree: Expr,
    /// The condition the call runs on, as the `ne` of the A32 `blne`.
    condition: Option<ConditionCode>,
    /// The instructions before the call, by index, in the order they run:
    /// the block of the call, the one block before that leads only to it,
    /// and the delay slots of the call.
    order: Vec<usize>,
    /// How many arguments the call shows.
    count: usize,
    /// Where the count comes from.
    counted: Counted,
    /// The registers the first arguments come in.
    in_registers: LocalRegisters,
    /// The fewest arguments that the code of the callee reads, where it can
    /// read more.
    fewest_read: Option<usize>,
}

/// Where the count of arguments of a call comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Counted {
    /// The prototype or the code of the callee.
    ByCallee,
    /// The code before the call, which can set a register for another use
    /// or leave one set from before.
    ByCaller,
}

/// Whether a value that folds can move past the statements that show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadOrder {
    /// The value holds a call, which keeps its place.
    Kept,
    /// The value can move.
    Free,
}

/// A MIPS16e `save` or `restore`, read for the high IL.
struct Frame {
    /// Whether it makes the frame, as a `save`, or drops it.
    step: FrameStep,
    /// The place on the stack of each register it keeps.
    places: Vec<(i64, Reg)>,
    /// The place on the stack of each argument that a `save` stores into
    /// the frame of the caller.
    arguments: Vec<(i64, Reg)>,
    /// What the stack pointer holds after it.
    stack: i64,
}

/// The values that one statement sets and one later statement reads, to
/// fold into the one that reads them.
struct Values<'v, 'a> {
    body: &'v Body<'a>,
    live: &'v [RegSet],
    calls: &'v HashMap<usize, &'v Call>,
    folds: &'v [Fold],
    /// Whether each instruction shows as the decoder prints it.
    raw: &'v [bool],
}

/// The longest statement that folding makes: a longer one is harder to
/// read than the two it joins.
const LONGEST_FOLDED: usize = 120;

impl Values<'_, '_> {
    /// Fold each value of `texts`, the text each instruction shows, into
    /// the statement that reads it: hide a compare that only its branch
    /// reads, a copy of an argument, and each value that one statement of
    /// the same straight run reads and nothing reads after.
    fn fold(&self, texts: &mut [Option<Line>]) {
        let compares = self.hide_compares(texts);
        self.hide_argument_copies(texts);
        // Whether the line of each instruction holds a call that folded into
        // it, which keeps its place as a call does.
        let mut holds_call = vec![false; texts.len()];
        for index in 0..texts.len() {
            if let Some((user, text, source)) = self.folded(index, texts, &compares, &holds_call) {
                texts[index] = None;
                texts[user] = Some(text);
                holds_call[user] |= source == Source::Call || holds_call[index];
            }
        }
    }

    fn lifted(&self, index: usize) -> Option<&Lifted> {
        Some(&self.body.lifts[index].as_ref()?.lifted)
    }

    /// The instructions after `index` on its one straight path.
    fn straight_after(&self, index: usize) -> impl Iterator<Item = usize> + '_ {
        let body = self.body;
        (index + 1..body.insns.len())
            .take_while(move |&at| body.next[at - 1] == [at] && body.entries[at] == 1)
    }

    /// The instructions after `index` on the path a value of `reg` can fold
    /// along: the straight path, and past a branch where the other path
    /// does not read `reg`, as a MIPS delay slot sets a value that only the
    /// code the branch falls into reads. A call keeps its place, so its
    /// result takes the straight path alone.
    fn path_after(&self, index: usize, reg: Reg, order: ReadOrder) -> Vec<usize> {
        let body = self.body;
        let mut path = Vec::new();
        let mut at = index;
        while at + 1 < body.insns.len() && body.entries[at + 1] == 1 {
            let next = &body.next[at];
            let falls_through = next.contains(&(at + 1));
            let others_read = next
                .iter()
                .filter(|&&successor| successor != at + 1)
                .any(|&successor| self.live[successor].contains(reg));
            let crosses = next.len() > 1;
            if !falls_through || others_read || (crosses && order == ReadOrder::Kept) {
                break;
            }
            at += 1;
            path.push(at);
        }
        path
    }

    /// Hide each compare whose flags only the branch after it reads: the
    /// branch names what the compare compared, as `if (r1 == 2) goto …`.
    fn hide_compares(&self, texts: &mut [Option<Line>]) -> HashSet<usize> {
        let mut hidden = HashSet::new();
        // The field that each instruction reads or writes. One that
        // touches no flags has the first.
        let fields: Vec<FlagsField> = (0..texts.len())
            .map(|at| match self.lifted(at) {
                Some(lifted) if touches_flags(lifted) => {
                    let insn = &self.body.insns[at];
                    crate::arch::rules_of(insn).flags_field(insn)
                }
                _ => FlagsField::FIRST,
            })
            .collect();
        for index in 0..texts.len() {
            let Some(lifted) = self.lifted(index) else { continue };
            let is_compare = lifted.writes == RegSet::from_iter([Reg::Flags])
                && lifted.memory.is_none()
                && texts[index].as_ref().is_some_and(sets_flags)
                && !self.body.is_conditional(index);
            if !is_compare {
                continue;
            }
            // PowerPC holds eight fields of flags, so a compare or a branch
            // on another field, as the `cr0` of `if (r25 < 0)` after
            // `cr2 = compare(r26, 0x1c4f)` in `gz_open` of zlib, neither
            // reads nor changes what this compare sets.
            let field = fields[index];
            let other_field = |at: usize| {
                let names_one_field = self.body.insns[at].kind.is_branch()
                    || self.lifted(at).is_some_and(|lifted| lifted.op == Op::Select)
                    || texts[at].as_ref().is_some_and(sets_flags);
                names_one_field && fields[at] != field
            };
            // Nothing reads a field that no line of the function reads.
            let read_somewhere = (0..texts.len()).any(|at| {
                at != index
                    && self
                        .lifted(at)
                        .is_none_or(|lifted| lifted.reads.contains(Reg::Flags) && !other_field(at))
            });
            if !read_somewhere {
                texts[index] = None;
                hidden.insert(index);
                continue;
            }
            let reader = self.straight_after(index).find(|&at| {
                self.lifted(at).is_none_or(|lifted| touches_flags(lifted) && !other_field(at))
            });
            let Some(branch) = reader else { continue };
            let names_the_test = texts[branch].as_ref().is_some_and(line_names_its_test);
            let reads_flags =
                self.lifted(branch).is_some_and(|lifted| lifted.reads.contains(Reg::Flags));
            if self.body.insns[branch].kind.is_branch()
                && names_the_test
                && reads_flags
                && !self.body.live_after(self.live, branch).contains(Reg::Flags)
                && !self.field_read_after(branch, field, &fields, texts, other_field)
            {
                texts[index] = None;
                hidden.insert(index);
            }
        }
        hidden
    }

    /// Whether a line that some path from `branch` reaches needs the flags
    /// of `field` that hold at `branch`. The live registers hold all the
    /// fields as one, so there a write of `cr0` ends the life of `cr2` too.
    /// A branch that names what its compare compared needs no flags.
    fn field_read_after<OtherField: Fn(usize) -> bool>(
        &self,
        branch: usize,
        field: FlagsField,
        fields: &[FlagsField],
        texts: &[Option<Line>],
        other_field: OtherField,
    ) -> bool {
        // With one field, the live registers say it all.
        if fields.iter().all(|&at| at == FlagsField::FIRST) {
            return false;
        }
        let mut reached = HashSet::new();
        let mut work = self.body.next[branch].clone();
        while let Some(at) = work.pop() {
            if !reached.insert(at) {
                continue;
            }
            if let Some(lifted) = self.lifted(at) {
                let names_its_test = texts[at].as_ref().is_some_and(line_names_its_test);
                if lifted.reads.contains(Reg::Flags) && !other_field(at) && !names_its_test {
                    return true;
                }
                if lifted.writes.contains(Reg::Flags) && fields[at] == field {
                    continue;
                }
            }
            work.extend(&self.body.next[at]);
        }
        false
    }

    /// Hide each copy of an argument, as `x19 = arg1`, or load of one from
    /// the place on the stack that holds it, where each statement that
    /// reads the register shows it as the argument.
    fn hide_argument_copies(&self, texts: &mut [Option<Line>]) {
        for (index, text) in texts.iter_mut().enumerate() {
            let Some((dest, held)) = self.argument_copied(index) else { continue };
            let is_copy = text.as_ref().is_some_and(writes_a_place);
            if is_copy && self.reads_show_argument(index, dest, held) {
                *text = None;
            }
        }
    }

    /// Whether each statement that reads `dest` as instruction `index` sets
    /// it shows it as the argument it `held`, whole or its low bits, as the
    /// read takes them: on the straight path after
    /// it, up to a write of `dest` or a point where nothing reads it any
    /// more, or else in the whole function.
    fn reads_show_argument(&self, index: usize, dest: Reg, held: Held) -> bool {
        let body = self.body;
        // The caller reads the result after the last delay slot of a
        // return, as `or v0, a0, zero` after `jr ra`.
        if body.return_slot[index] && body.reads_unnamed(index).contains(dest) {
            return false;
        }
        let shows = |at: usize| {
            if body.reads_unnamed(at).contains(dest) || body.sets_high_part(at, dest) {
                return false;
            }
            !self.uses(at).contains(dest)
                || body.holding[at].reg(dest).and_then(Held::argument) == held.argument()
        };
        let mut last = index;
        for at in self.straight_after(index) {
            if !shows(at) {
                return false;
            }
            // A call changes the registers it does not keep, though it
            // does not name them.
            let call_writes = body.effects(at, &HashMap::new()).1.contains(dest);
            // A MIPS16e `restore` writes the registers it restores and the
            // stack pointer, though it has no plain lift.
            let writes = match body.frame(at, &body.holding[at]) {
                Some(frame) => {
                    dest == body.convention.stack
                        || (frame.step == FrameStep::Drops
                            && frame.places.iter().any(|(_, reg)| *reg == dest))
                }
                None => self.lifted(at).is_none_or(|lifted| lifted.writes.contains(dest)),
            };
            // Code that reads the register after such a call reads what the
            // copy put there: the compiler knows that the callee keeps it,
            // as GCC knows a function of the same file. Those reads show the
            // register, so the copy stays. The call writes its result.
            let keeps = call_writes && !writes && dest != body.convention.result.reg;
            if keeps && body.live_after(self.live, at).contains(dest) {
                return false;
            }
            if (writes || call_writes) && !body.is_conditional(at) {
                return true;
            }
            last = at;
        }
        // The liveness takes a call to change each register that the
        // convention lets it change, so a read after such a call that
        // reads what the copy put there does not make the copy live.
        let kept_over_a_call = (index + 1..body.insns.len()).any(|at| {
            body.insns[at].kind.is_call()
                && dest != body.convention.result.reg
                && body.effects(at, &HashMap::new()).1.contains(dest)
                && body.live_after(self.live, at).contains(dest)
        });
        (!body.live_after(self.live, last).contains(dest) && !kept_over_a_call)
            || (0..body.insns.len()).all(|at| at == index || shows(at))
    }

    /// The register that instruction `index` copies an argument into, as a
    /// copy of a register or a load from the stack, and what it then holds:
    /// the argument, or its low bits.
    fn argument_copied(&self, index: usize) -> Option<(Reg, Held)> {
        let body = self.body;
        let lifted = body.canonical(index)?;
        let holding = &body.holding[index];
        let held = match copy_of(lifted) {
            Some((dest, source)) => (dest, body.copied(index, source, *holding.reg(source)?)?),
            None => {
                let [(at, dest)] = body.stack_places(index, lifted, holding)?[..] else {
                    return None;
                };
                let loads = lifted.memory.is_some_and(|access| access.kind == AccessKind::Load);
                if !loads || lifted.writes != RegSet::from_iter([dest]) {
                    return None;
                }
                (dest, *holding.get(&Place::Slot(at))?)
            }
        };
        match held {
            (dest, held @ (Held::Argument(_) | Held::ArgumentLow(..))) => Some((dest, held)),
            _ => None,
        }
    }

    /// The registers that instruction `index` reads, with the arguments
    /// of the call it makes.
    fn uses(&self, index: usize) -> RegSet {
        let own = self.lifted(index).map_or(RegSet::ALL, |lifted| lifted.reads);
        let own_writes = self.lifted(index).map_or(RegSet::EMPTY, |lifted| lifted.writes);
        match self.calls.get(&index) {
            Some(call) => own.union(call.reads),
            None => {
                let kept = own_writes.iter().filter(|&reg| self.body.sets_high_part(index, reg));
                own.union(kept.collect())
            }
        }
    }

    /// Whether a line on the path that falls through after `user` reads the
    /// register `name`, which `reg` is, by any of its names, before an
    /// instruction writes `reg`.
    /// The path goes past a branch: PowerPC code can compare on two fields
    /// and branch on each in turn, as `StrPair::ParseName` of tinyxml2 does,
    /// with `if (r9 u<= 0xa) goto …` and then `if (r31 u<= 1) goto …`.
    fn named_after(
        &self,
        user: usize,
        reg: Reg,
        written: &Written,
        texts: &[Option<Line>],
    ) -> bool {
        let body = self.body;
        // A 64-bit value can show as `x9` where the branch tests `w9`.
        let names: Vec<Written> = body
            .names_of(reg)
            .iter()
            .cloned()
            .map(Written::Register)
            .filter(|other| other != written)
            .chain([written.clone()])
            .collect();
        let falls_through = (user + 1..body.insns.len())
            .take_while(|&at| body.next[at - 1].contains(&at) && body.entries[at] == 1);
        for at in falls_through {
            if let Some(line) = &texts[at]
                && names.iter().any(|name| line_reads(line, name))
            {
                return true;
            }
            // A call gives a new result, and can change what it does not keep.
            let calls = self.body.insns[at].kind.is_call();
            if calls || self.lifted(at).is_none_or(|lifted| lifted.writes.contains(reg)) {
                return false;
            }
        }
        false
    }

    /// The value that instruction `index` sets, where it sets one register
    /// and does nothing else: the register, what the line calls it, the
    /// value, and whether the value comes from a call.
    fn value_of(&self, index: usize, line: &Line) -> Option<(Reg, Written, Expr, Source)> {
        let body = self.body;
        if let Some(call) = self.calls.get(&index) {
            let value = match line {
                Line::Statements(statements) => match statements.as_slice() {
                    [Statement::Call { callee, arguments, result: CallResult::Named }]
                        if !callee.any(&reads_program_counter) =>
                    {
                        // A callee by its distance from the call, as `$+0xcce4`,
                        // names another address in the line the call folds
                        // into, so it moves as the address it names.
                        let callee = match callee {
                            Expr::Relative(distance) => Expr::Absolute(Constant::hex(
                                body.insns[index].address.wrapping_add_signed(*distance),
                            )),
                            callee @ (Expr::Const(_)
                            | Expr::Name(_)
                            | Expr::Register(_)
                            | Expr::Role(..)
                            | Expr::Stack(_)
                            | Expr::AddressOf(_)
                            | Expr::Absolute(_)
                            | Expr::Slot(_)
                            | Expr::Load { .. }
                            | Expr::LoadPlace { .. }
                            | Expr::Memory(_)
                            | Expr::AddressOfMemory(_)
                            | Expr::Unary(..)
                            | Expr::Binary(..)
                            | Expr::Extend { .. }
                            | Expr::Select { .. }
                            | Expr::Choose { .. }
                            | Expr::Flags(..)
                            | Expr::Apply(..)
                            | Expr::Group(_)
                            | Expr::AtWidth { .. }
                            | Expr::Immediate(_)
                            | Expr::Float(_)
                            | Expr::Pair { .. }
                            | Expr::Lane { .. }
                            | Expr::Aligned { .. }
                            | Expr::Object(_)
                            | Expr::LoadList(_)
                            | Expr::SizedMemory { .. }
                            | Expr::Raw(_)) => callee.clone(),
                        };
                        Expr::Apply(Box::new(callee), arguments.clone())
                    }
                    _ => return None,
                },
                Line::Raw(_) => return None,
            };
            return call
                .gives
                .then(|| (body.convention.result.reg, Written::Result, value, Source::Call));
        }
        let lifted = self.lifted(index)?;
        // A value that reads the program counter, as the A32 load of a
        // literal `load.32 [pc + 0x10]`, reads another address in any other
        // statement, so it folds nowhere.
        let Line::Statements(statements) = line else { return None };
        let (register, value) = match statements.as_slice() {
            [Statement::Assign { places, value }] => match places.as_slice() {
                [TreePlace::Register(register)] if !value.any(&reads_program_counter) => {
                    (register.clone(), value.clone())
                }
                _ => return None,
            },
            _ => return None,
        };
        // A write of `ch` sets a part of `rcx`, and code that reads `cx`
        // reads the rest too.
        if register.is_high_byte() {
            return None;
        }
        let reg = body.known(&register)?;
        let pure = lifted.writes == RegSet::from_iter([reg])
            && lifted.memory.is_none_or(|access| access.kind == AccessKind::Load)
            && self.folds[index] == Fold::Own
            && !body.is_conditional(index)
            && !body.insns[index].kind.is_call()
            && !holds_semicolon(&value);
        // A value that an earlier fold put a load in reads memory too, as
        // `(load.32 [r4 + 0x8]) + 0x10`.
        let source = match lifted.memory.is_some() || reads_memory(&value) {
            true => Source::Memory,
            false => Source::Registers,
        };
        pure.then_some((reg, Written::Register(register), value, source))
    }

    /// The statement that the value of instruction `index` folds into, and
    /// its text with the value in place of the register.
    fn folded(
        &self,
        index: usize,
        texts: &[Option<Line>],
        compares: &HashSet<usize>,
        holds_call: &[bool],
    ) -> Option<(usize, Line, Source)> {
        let body = self.body;
        let (reg, written, value, source) = self.value_of(index, texts[index].as_ref()?)?;
        // A call keeps its place among the statements that show, also where
        // it folded into the value of a later statement, as the call of
        // `ret = f()` does into `x1 = load.64 [ret]`.
        let order = match source == Source::Call || holds_call[index] {
            true => ReadOrder::Kept,
            false => ReadOrder::Free,
        };
        let start = self.calls.get(&index).map_or(index, |call| call.last);
        // The value names what earlier folds put in it, so the registers it
        // reads are those it names.
        let named = body.registers_read(&value);
        // The registers the value reads that a later write would change: those
        // of its own instruction, and those that folds into it read, as `eax`
        // of `load.32 [(load.32 [eax]) + 0x18]`.
        let holding = &body.holding[index];
        let inputs: RegSet = match source {
            Source::Call => RegSet::EMPTY,
            Source::Memory | Source::Registers => self
                .lifted(index)?
                .reads
                .iter()
                .filter(|reg| {
                    !matches!(
                        holding.reg(*reg),
                        Some(Held::Argument(_) | Held::ArgumentLow(..) | Held::Stack(_))
                    )
                })
                .chain(named.iter())
                .collect(),
        };
        // The delay slot of a call runs before the call, so a value set there
        // moves past the call to any later line: a value that reads memory
        // or a register the call can change, as `s3 & v1` after a MIPS
        // `jalr`, folds nowhere.
        if body.in_call_slot[index]
            && source != Source::Call
            && (source == Source::Memory
                || inputs.iter().any(|input| !body.convention.preserves(input)))
        {
            return None;
        }
        let mut user = None;
        // A compare that shows no line passes the value on to its branch.
        let mut compared = false;
        for at in self.path_after(start, reg, order) {
            // A return on a condition gives back the result, and its line
            // does not name it, so the setting of the result stays.
            if body.returns_on_condition(at) && body.reads_unnamed(at).contains(reg) {
                return None;
            }
            let uses = self.uses(at);
            if compares.contains(&at) {
                compared |= uses.contains(reg);
            } else if uses.contains(reg) || (compared && uses.contains(Reg::Flags)) {
                user = Some(at);
                break;
            }
            let lifted = self.lifted(at)?;
            // A save of a register to the new frame stores nowhere that a
            // load can read.
            let stores = !body.upkeep[at]
                && lifted.memory.is_some_and(|access| access.kind != AccessKind::Load);
            let changes =
                lifted.writes.iter().any(|written| written == reg || inputs.contains(written));
            let moves_past = match (order, source) {
                (ReadOrder::Kept, _) => texts[at].is_some() || stores,
                (ReadOrder::Free, Source::Memory) => stores,
                (ReadOrder::Free, Source::Call | Source::Registers) => false,
            };
            // A call can change the registers and memory the value reads,
            // whether the high IL shows it as a call or not.
            let calls = body.insns[at].kind.is_call();
            if changes || moves_past || calls {
                return None;
            }
        }
        let user = user?;
        if self.raw[user] || self.raw[index] {
            return None;
        }
        let text = texts[user].as_ref()?;
        // A copy of the result keeps the name `ret` where code reads it, so
        // the line that names it stays.
        if source == Source::Call
            && let Some((copy, _)) = body.canonical(user).and_then(copy_of)
            && (0..body.insns.len()).any(|at| {
                at != user
                    && self.uses(at).contains(copy)
                    && body.holding[at].reg(copy) == Some(&Held::Result)
            })
        {
            return None;
        }
        let rewrites = self.lifted(user).is_some_and(|lifted| lifted.writes.contains(reg))
            && !body.is_conditional(user);
        if body.live_after(self.live, user).contains(reg) && !rewrites {
            return None;
        }
        // The last delay slot of a return reads the result after it runs,
        // as the caller does, so the result stays in its register.
        if body.return_slot[user] && body.reads_unnamed(user).contains(reg) && !rewrites {
            return None;
        }
        // A branch on the flags names what the compare before it compared,
        // as `if (x0 u>= rcx) goto …`, though it reads only the flags: a
        // line after the user that names the register still reads it.
        if !rewrites && self.named_after(user, reg, &written, texts) {
            return None;
        }
        // The high IL shows a delay slot before its branch. A value that reads
        // what the slot writes thus cannot fold into the branch, as with `sw
        // zero, 0(s3)` in `io_fclose` of Lua for MIPS.
        //
        // A call in the branch also changes the high half of its result, which
        // the slot can set. It can also change the memory that the slot loads
        // from. MIPS32 code still folds such a call: see "Read the rest of
        // MIPS64" in `TODO.md`.
        let reads_memory = source != Source::Registers || reads_memory(&value);
        let live_later = body.slot_first(user).map(|last| body.live_after(self.live, last));
        let calls = |lifted: &Lifted, written: Reg| {
            let loads = body.arch.register_width() == 8
                && lifted.memory.is_some_and(|access| access.kind == AccessKind::Load);
            order == ReadOrder::Kept
                && (written == body.convention.result_high
                    || loads
                        && !body.convention.preserves(written)
                        && live_later.is_some_and(|live| live.contains(written)))
        };
        if let Some(last) = body.slot_first(user)
            && (user + 1..=last).any(|slot| {
                self.lifted(slot).is_none_or(|lifted| {
                    let stores =
                        lifted.memory.is_some_and(|access| access.kind != AccessKind::Load);
                    (reads_memory && stores)
                        || lifted.writes.iter().any(|written| {
                            written == reg
                                || inputs.contains(written)
                                || named.contains(written)
                                || calls(lifted, written)
                        })
                })
            })
        {
            return None;
        }
        let full = body.arch.register_width() as u32 * 8;
        let bits = match &written {
            Written::Register(register) => Some(body.register_bits(register)),
            Written::Result => Some(full),
        };
        let narrow = bits.filter(|&bits| bits < full || loads_narrower(&value, bits));
        let folded = fold_into(text, &written, narrow.and_then(width_of_bits), &value)?;
        let folded = kept_store_width(text, folded, |read| body.bits_of(read));
        (folded.to_string().len() <= LONGEST_FOLDED).then_some((user, folded, source))
    }
}

/// Whether `insn` is a MIPS branch likely, whose delay slot runs only where
/// it branches.
pub(crate) fn is_branch_likely(insn: &Insn) -> bool {
    const LIKELY: [&str; 12] = [
        "beql", "bnel", "blezl", "bgtzl", "bltzl", "bgezl", "bltzall", "bgezall", "bc1fl", "bc1tl",
        "beqzl", "bnezl",
    ];
    LIKELY.contains(&hereticus_il::arch::printed_name(insn).as_str())
}

/// Whether `line` names the register `name` as a word of its own, as
/// `v0 = v0 + 4` does, where `v0 = &"usage"` and `0xa2` do not name `a2`.
fn names_register(line: &str, name: &str) -> bool {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(name).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + name.len()..].chars().next();
        !before.is_some_and(is_word) && !after.is_some_and(is_word)
    })
}

/// Whether `line` leaves each register as it was, as `esi = &[esi]`,
/// which x86 code pads with.
fn line_does_nothing(line: &Line) -> bool {
    match line {
        Line::Statements(statements) => matches!(
            statements.as_slice(),
            [Statement::Assign { places, value: Expr::AddressOfMemory(address) }]
                if matches!((places.as_slice(), &**address), ([TreePlace::Register(dest)], Expr::Register(read)) if dest == read)
        ),
        Line::Raw(_) => false,
    }
}

/// Whether the branch `line` names what it tests, as `if (r1 == 2) goto`,
/// where `if (ne) return` of A32 names a condition of the flags alone.
fn line_names_its_test(line: &Line) -> bool {
    match line {
        Line::Statements(statements) => match statements.first() {
            Some(Statement::Branch { cond, .. } | Statement::ReturnIf(cond)) => {
                let condition = cond.to_string();
                condition.contains(' ')
                    && !condition.contains("flags")
                    && !cond.any(&|part| match part {
                        Expr::Flags(..) => true,
                        Expr::Const(_)
                        | Expr::Name(_)
                        | Expr::Register(_)
                        | Expr::Role(..)
                        | Expr::Stack(_)
                        | Expr::AddressOf(_)
                        | Expr::Absolute(_)
                        | Expr::Slot(_)
                        | Expr::Relative(_)
                        | Expr::Load { .. }
                        | Expr::LoadPlace { .. }
                        | Expr::Memory(_)
                        | Expr::AddressOfMemory(_)
                        | Expr::Unary(..)
                        | Expr::Binary(..)
                        | Expr::Extend { .. }
                        | Expr::Select { .. }
                        | Expr::Choose { .. }
                        | Expr::Apply(..)
                        | Expr::Group(_)
                        | Expr::AtWidth { .. }
                        | Expr::Immediate(_)
                        | Expr::Float(_)
                        | Expr::Pair { .. }
                        | Expr::Lane { .. }
                        | Expr::Aligned { .. }
                        | Expr::Object(_)
                        | Expr::LoadList(_)
                        | Expr::SizedMemory { .. }
                        | Expr::Raw(_) => false,
                    })
            }
            _ => false,
        },
        Line::Raw(_) => false,
    }
}

/// What the statement that sets a value calls the register it writes, which
/// a later statement reads the value by.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Written {
    /// The register, as the statement names it.
    Register(Register),
    /// The result of a call, as `ret` of `ret = f()`.
    Result,
}

impl Written {
    /// Whether `value` alone reads this, also at a width, as `ret.32` reads
    /// `ret`: a value folds into a read at a width as into one of the whole
    /// register.
    fn is_read_by(&self, value: &Expr) -> bool {
        match (self, value) {
            (Self::Register(register), Expr::Register(read)) => register == read,
            (Self::Result, Expr::Role(Role::Result, _)) => true,
            _ => false,
        }
    }

    /// The word that names this in a part of a line held as text.
    fn word(&self) -> &str {
        match self {
            Self::Register(register) => register.name(),
            Self::Result => "ret",
        }
    }
}

/// Whether `line` reads what `written` names, as a value or in an address,
/// where a place it writes does not count.
fn line_reads(line: &Line, written: &Written) -> bool {
    match line {
        Line::Statements(statements) => statements.iter().any(|statement| {
            statement_reads(statement, &|part| written.is_read_by(part))
                // A part held as text can read any register it names.
                || (statement.raw_parts() > 0 && statement_names(statement, written))
        }),
        // An instruction that the IL does not lift can read any register
        // it names.
        Line::Raw(text) => names_register(text, written.word()),
    }
}

/// Whether `test` holds of a part of a value that `statement` reads, or of
/// an address that it reads or writes at.
fn statement_reads<Test: Fn(&Expr) -> bool>(statement: &Statement, test: &Test) -> bool {
    match statement {
        Statement::Assign { places, value } => {
            let address_reads = |place: &TreePlace| match place {
                TreePlace::Memory(address) => address.any(test),
                _ => false,
            };
            places.iter().any(address_reads) || value.any(test)
        }
        Statement::Store { target, values, .. } => {
            matches!(target, StoreTarget::Memory(address) if address.any(test))
                || values.iter().any(|value| value.any(test))
        }
        Statement::Call { callee, arguments, .. } => {
            callee.any(test) || arguments.iter().any(|argument| argument.any(test))
        }
        Statement::CallRegisters(value) | Statement::Goto(value) | Statement::ReturnIf(value) => {
            value.any(test)
        }
        Statement::Branch { cond, target } => cond.any(test) || target.any(test),
        Statement::Return => false,
        Statement::Conditional { body, .. } => {
            body.iter().any(|inner| statement_reads(inner, test))
        }
    }
}

/// The register that `line` puts the page in, as `x1` of `x1 = &page`.
fn page_of(line: &Line) -> Option<&Register> {
    match line {
        Line::Statements(statements) => match statements.as_slice() {
            [Statement::Assign { places, value: Expr::AddressOf(Symbol::Named(page)) }]
                if page == "page" =>
            {
                match places.as_slice() {
                    [TreePlace::Register(register)] => Some(register),
                    _ => None,
                }
            }
            _ => None,
        },
        Line::Raw(_) => None,
    }
}

/// Whether `line` names `register` other than as a register it writes, as
/// `a2 = &"text"` does not and `a2 = a2 + 4` does. A store names the
/// registers of its address.
fn reads_whole_address(line: &Line, register: &Register) -> bool {
    let written = Written::Register(register.clone());
    match line {
        Line::Statements(statements) => statements.iter().enumerate().any(|(at, statement)| {
            match statement {
                // The registers that the first statement writes are no read.
                Statement::Assign { places, value }
                    if at == 0
                        && !places.iter().any(|place| {
                            matches!(place, TreePlace::Memory(_) | TreePlace::Part(_))
                        }) =>
                {
                    expr_names(value, &written)
                }
                Statement::Assign { .. }
                | Statement::Store { .. }
                | Statement::Call { .. }
                | Statement::CallRegisters(_)
                | Statement::Goto(_)
                | Statement::Branch { .. }
                | Statement::Return
                | Statement::ReturnIf(_)
                | Statement::Conditional { .. } => statement_names(statement, &written),
            }
        }),
        Line::Raw(text) => {
            let value = match text.split_once(" = ") {
                Some((dest, value)) if !dest.contains('[') => value,
                _ => text.as_str(),
            };
            names_register(value, register.name())
        }
    }
}

/// Whether `statement` names what `written` names anywhere, also in a part
/// that the tree holds as text.
fn statement_names(statement: &Statement, written: &Written) -> bool {
    let names = |part: &Expr| names_directly(part, written);
    let place_names = |place: &TreePlace| match place {
        TreePlace::Name(name) => names_register(name, written.word()),
        TreePlace::Register(register) => {
            matches!(written, Written::Register(own) if own == register)
        }
        TreePlace::Part(part) => part.any(&names),
        TreePlace::Memory(_) | TreePlace::Stack(_) => false,
    };
    let writes = match statement {
        Statement::Assign { places, .. } => places.iter().any(place_names),
        Statement::Conditional { body, .. } => {
            body.iter().any(|inner| statement_names(inner, written))
        }
        Statement::Store { .. }
        | Statement::Call { .. }
        | Statement::CallRegisters(_)
        | Statement::Goto(_)
        | Statement::Branch { .. }
        | Statement::Return
        | Statement::ReturnIf(_) => false,
    };
    writes || statement_reads(statement, &names)
}

/// Whether `expr` names what `written` names anywhere outside a string.
fn expr_names(expr: &Expr, written: &Written) -> bool {
    expr.any(&|part| names_directly(part, written))
}

/// Whether `part`, with no look at the values inside it, names what
/// `written` names. A list of registers, as `{d16, d17}`, is a name.
fn names_directly(part: &Expr, written: &Written) -> bool {
    match part {
        Expr::Name(text) | Expr::Raw(text) => names_register(text, written.word()),
        part @ (Expr::Const(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }) => written.is_read_by(part),
    }
}

/// Where a folded value comes from, which says what it can move past.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// A call: it keeps its place among the statements that show.
    Call,
    /// A load: no store can come between.
    Memory,
    /// Registers alone.
    Registers,
}

/// `value` as an operand of a larger value: in parentheses where it
/// prints with a space outside any.
fn operand_expr(value: Expr) -> Expr {
    match prints_spaced(&value) {
        true => Expr::Group(Box::new(value)),
        false => value,
    }
}

/// Whether `value` prints with a space outside parentheses, brackets and
/// quotes, as `x1 + 2` and `load.32 [x1]` do, so that it needs
/// parentheses as an operand of a larger value.
fn prints_spaced(value: &Expr) -> bool {
    match value {
        Expr::Binary(BinaryOp::Scale, left, right) | Expr::Pair { high: left, low: right } => {
            prints_spaced(left) || prints_spaced(right)
        }
        Expr::Binary(..)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. } => true,
        Expr::Unary(_, inner)
        | Expr::Immediate(inner)
        | Expr::AtWidth { value: inner, .. }
        | Expr::Apply(inner, _)
        | Expr::Lane { vector: inner, .. }
        | Expr::Aligned { address: inner, .. } => prints_spaced(inner),
        Expr::Name(name) | Expr::Slot(name) | Expr::AddressOf(Symbol::Named(name)) => {
            text_spaced(name)
        }
        Expr::Raw(text) => text_spaced(text),
        Expr::Const(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::Absolute(_)
        | Expr::Relative(_)
        | Expr::Flags(..)
        | Expr::Float(_)
        | Expr::Object(_)
        | Expr::AddressOf(
            Symbol::Stack(_) | Symbol::Text(_) | Symbol::TextAt { .. } | Symbol::Number(_),
        )
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Group(_) => false,
    }
}

/// Whether `text` holds a space outside parentheses, brackets and quotes,
/// as the C++ name `operator new(unsigned long)` does.
fn text_spaced(text: &str) -> bool {
    let mut depth = 0_i32;
    let mut quoted = false;
    let mut escaped = false;
    for c in text.chars() {
        match c {
            '"' if !escaped => quoted = !quoted,
            '(' | '[' if !quoted => depth += 1,
            ')' | ']' if !quoted => depth -= 1,
            ' ' if !quoted && depth == 0 => return true,
            _ => {}
        }
        escaped = quoted && c == '\\' && !escaped;
    }
    false
}

/// `expr` with its one read of `register` replaced by `value`. `None` where
/// `expr` does not read it once.
fn replace_tree_read_once(expr: &Expr, register: &Register, value: &Expr) -> Option<Expr> {
    let mut reads = 0;
    let replaced = map_value(expr.clone(), &mut |read| match read {
        Expr::Register(read) if read == register => {
            reads += 1;
            Some(value.clone())
        }
        Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => None,
    });
    (reads == 1).then_some(replaced)
}

/// `line` with its one read of what `written` names replaced by `value`,
/// with a test of a relation against zero as the relation, and with each
/// operation on two constants worked out. `None` where `line` does not
/// read it once, or holds a part as text. Where `written` is a register
/// narrower than a pointer, as `eax`, `narrow` is its width, which the
/// value keeps on the tree, as a write of the register cuts the value to
/// it.
fn fold_into(line: &Line, written: &Written, narrow: Option<Width>, value: &Expr) -> Option<Line> {
    let Line::Statements(statements) = line else { return None };
    // A value that is the whole right side needs no parentheses, also
    // inside a condition, as `if (ne) r2 = load.32 [x]`.
    let last = match statements.last() {
        Some(Statement::Conditional { body, .. }) => body.last(),
        last => last,
    };
    let is_whole =
        |read: &Expr| !matches!(read, Expr::Role(_, Some(_))) && written.is_read_by(read);
    let whole = match last {
        Some(Statement::Assign { value: read, .. }) => is_whole(read),
        Some(Statement::Store { values, .. }) => {
            matches!(values.as_slice(), [read] if is_whole(read))
        }
        _ => false,
    };
    let operand = match whole {
        true => value.clone(),
        false => operand_expr(value.clone()),
    };
    fold_tree(statements.clone(), written, narrow, &operand, value)
}

/// `folded` as a store of the width of the register that `line` stores,
/// where `line` stores one register alone at a place on the stack, as
/// `var_14 = esi`, and the value that folded in is a narrower load. The
/// register holds the value widened, so `esi = load.8 [ebp + 0x7]` folds
/// into `store.32 var_14 = load.8 [ebp + 0x7]`, where `var_14 = load.8
/// [ebp + 0x7]` would store one byte. `bits_of` gives the width of a
/// register. A constant names no width in its text, as `var_24 = -0x1180`
/// of `w0`, but the tree keeps it, which the check reads.
fn kept_store_width<BitsOf: Fn(&Expr) -> Option<u32>>(
    line: &Line,
    folded: Line,
    bits_of: BitsOf,
) -> Line {
    let Line::Statements(before) = line else { return folded };
    let [Statement::Assign { places, value: read }] = before.as_slice() else {
        return folded;
    };
    let [TreePlace::Stack(place)] = places.as_slice() else { return folded };
    let Line::Statements(after) = &folded else { return folded };
    let [Statement::Assign { value, .. }] = after.as_slice() else { return folded };
    // The cut to the width of the register keeps all of a narrower load.
    let value = match value {
        Expr::AtWidth { value, .. } => value.as_ref(),
        value @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => value,
    };
    let Some(width) = bits_of(read).and_then(width_of_bits) else { return folded };
    let loaded = match value {
        Expr::Load { width, .. } | Expr::LoadPlace { width, .. } => *width,
        value if constant_value(value).is_some() => {
            let value = Expr::AtWidth { width, value: Box::new(value.clone()) };
            return Line::Statements(vec![Statement::Assign { places: places.clone(), value }]);
        }
        Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => return folded,
    };
    if loaded.bits() >= width.bits() {
        return folded;
    }
    Line::Statements(vec![Statement::Store {
        width,
        target: StoreTarget::Place(*place),
        values: vec![value.clone()],
    }])
}

/// Whether `value` loads from memory.
fn reads_memory(value: &Expr) -> bool {
    value.any(&|part| match part {
        Expr::Load { .. } | Expr::LoadPlace { .. } => true,
        Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => false,
    })
}

/// Whether `part` is the program counter of A32 or of x86-64, as in
/// `load.64 [rip + 0xb8a47]`.
fn reads_program_counter(part: &Expr) -> bool {
    match part {
        Expr::Register(register) => register.reg() == Some(Reg::ProgramCounter),
        Expr::Name(name) => name == "rip",
        Expr::Const(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => false,
    }
}

/// Whether `value` is bits 8 to 15 of a register, as `ch`.
fn is_high_byte(value: &Expr) -> bool {
    matches!(value, Expr::Register(register) if register.is_high_byte())
}

/// Whether `value` holds a text with a `;` in it.
fn holds_semicolon(value: &Expr) -> bool {
    value.any(&|part| {
        matches!(part, Expr::AddressOf(Symbol::Text(text)) if text.contains(';'))
            || matches!(part, Expr::Raw(text) if text.contains(';'))
    })
}

/// Whether `lifted` reads or writes a field of the flags.
fn touches_flags(lifted: &Lifted) -> bool {
    lifted.reads.contains(Reg::Flags) || lifted.writes.contains(Reg::Flags)
}

/// Whether `line` sets a field of the flags first, as `flags = compare(x0,
/// 1)` or `cr7 = compare(r3, 0)`.
fn sets_flags(line: &Line) -> bool {
    match line {
        Line::Statements(statements) => matches!(
            statements.first(),
            Some(Statement::Assign { places, .. })
                if matches!(places.as_slice(), [TreePlace::Name(name)] if FlagsField::named(name).is_some())
        ),
        Line::Raw(_) => false,
    }
}

/// `value`, folded into `read`, at the width that `read` names, as the 32
/// of `ret.32`. A read with no width takes `value` as it is.
fn at_read_width(read: &Expr, value: Expr) -> Expr {
    match *read {
        Expr::Role(_, Some(width)) => Expr::AtWidth { width, value: Box::new(value) },
        Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => value,
    }
}

/// The width of `bits` bits, where a register can hold it.
fn width_of_bits(bits: u32) -> Option<Width> {
    match bits {
        8 => Some(Width::Bits8),
        16 => Some(Width::Bits16),
        32 => Some(Width::Bits32),
        64 => Some(Width::Bits64),
        _ => None,
    }
}

/// Whether `value` loads fewer than `bits` bits. A register of `bits` bits
/// holds such a load widened, and code computes with all of it, as with
/// `r9` of PowerPC after `lwz r9, 0x50(r30)`.
fn loads_narrower(value: &Expr, bits: u32) -> bool {
    match value {
        Expr::Load { width, .. } | Expr::LoadPlace { width, .. } => width.bits() < bits,
        Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => false,
    }
}

/// [`fold_into`] of `operand`, which is `value` in parentheses where it
/// needs them. Nothing folds where the line, the operand or the value
/// holds a part as text.
fn fold_tree(
    statements: Vec<Statement>,
    written: &Written,
    narrow: Option<Width>,
    operand: &Expr,
    value: &Expr,
) -> Option<Line> {
    let whole = statements.iter().map(Statement::raw_parts).sum::<usize>() == 0;
    if !whole || operand.raw_parts() > 0 || value.raw_parts() > 0 {
        return None;
    }
    let mut reads = 0;
    let mut value_of = |read: &Expr| {
        if !written.is_read_by(read) {
            return None;
        }
        reads += 1;
        // A constant takes the width of what it computes with, so it needs
        // none of its own.
        let operand = match narrow {
            Some(width) if constant_value(operand).is_none() => {
                Expr::AtWidth { width, value: Box::new(operand.clone()) }
            }
            _ => operand.clone(),
        };
        Some(at_read_width(read, operand))
    };
    let replaced = map_entry_reads(statements, &mut value_of);
    if reads != 1 {
        return None;
    }
    let replaced = plain_tested(replaced, operand, value);
    Some(Line::Statements(simplified_statements(replaced)))
}

/// [`map_reads`] of each of the `statements` of a line, for the reads of what
/// a register held before the line: the second `r1` of `r1 = r1 + r2; r2 =
/// load.16 [r1]` reads the sum, so it stays.
fn map_entry_reads(
    statements: Vec<Statement>,
    read: &mut dyn FnMut(&Expr) -> Option<Expr>,
) -> Vec<Statement> {
    let mut overwritten: Vec<Reg> = Vec::new();
    let mut mapped = Vec::with_capacity(statements.len());
    for statement in statements {
        let writes: Vec<Reg> = match &statement {
            Statement::Assign { places, .. } => {
                places.iter().filter_map(|place| place.register()?.reg()).collect()
            }
            Statement::Store { .. }
            | Statement::Call { .. }
            | Statement::CallRegisters(_)
            | Statement::Goto(_)
            | Statement::Branch { .. }
            | Statement::Return
            | Statement::ReturnIf(_)
            | Statement::Conditional { .. } => Vec::new(),
        };
        let reads_new = |value: &Expr| {
            matches!(value, Expr::Register(register)
                if register.reg().is_some_and(|reg| overwritten.contains(&reg)))
        };
        mapped.push(map_reads(statement, &mut |value: &Expr| {
            if reads_new(value) { None } else { read(value) }
        }));
        overwritten.extend(writes);
    }
    mapped
}

/// `statement` with each read of a register or a role that `read` gives a
/// value for replaced by that value. A place that it writes keeps its name,
/// and a place in memory reads the registers of its address.
fn map_reads<Read: FnMut(&Expr) -> Option<Expr>>(
    statement: Statement,
    read: &mut Read,
) -> Statement {
    let mut value = |value: Expr| map_value(value, read);
    match statement {
        Statement::Assign { places, value: read } => {
            let places = places.into_iter().map(|place| in_memory(place, &mut value)).collect();
            Statement::Assign { places, value: value(read) }
        }
        Statement::Store { width, target, values } => {
            let target = match target {
                StoreTarget::Memory(address) => StoreTarget::Memory(value(address)),
                place @ StoreTarget::Place(_) => place,
            };
            Statement::Store { width, target, values: values.into_iter().map(value).collect() }
        }
        Statement::Call { callee, arguments, result } => {
            let callee = value(callee);
            Statement::Call {
                callee,
                arguments: arguments.into_iter().map(value).collect(),
                result,
            }
        }
        Statement::CallRegisters(callee) => Statement::CallRegisters(value(callee)),
        Statement::Goto(target) => Statement::Goto(value(target)),
        Statement::Branch { cond, target } => {
            let cond = value(cond);
            Statement::Branch { cond, target: value(target) }
        }
        Statement::Return => Statement::Return,
        Statement::ReturnIf(cond) => Statement::ReturnIf(value(cond)),
        Statement::Conditional { code, body } => {
            Statement::Conditional { code, body: map_entry_reads(body, read) }
        }
    }
}

/// [`map_reads`] of one value.
fn map_value<Read: FnMut(&Expr) -> Option<Expr>>(value: Expr, read: &mut Read) -> Expr {
    let mut inner = |value: Box<Expr>| Box::new(map_value(*value, read));
    match value {
        leaf @ (Expr::Name(_) | Expr::Register(_) | Expr::Role(..)) => read(&leaf).unwrap_or(leaf),
        Expr::Load { width, signed, address } => {
            Expr::Load { width, signed, address: inner(address) }
        }
        Expr::Memory(address) => Expr::Memory(inner(address)),
        Expr::AddressOfMemory(address) => Expr::AddressOfMemory(inner(address)),
        Expr::Unary(op, value) => Expr::Unary(op, inner(value)),
        Expr::Binary(op, left, right) => {
            let left = inner(left);
            Expr::Binary(op, left, inner(right))
        }
        Expr::Extend { value, from, signed, shift } => {
            Expr::Extend { value: inner(value), from, signed, shift }
        }
        Expr::Select { code, then, otherwise } => {
            let then = inner(then);
            Expr::Select { code, then, otherwise: inner(otherwise) }
        }
        Expr::Choose { test, then, otherwise } => {
            let test = inner(test);
            let then = inner(then);
            Expr::Choose { test, then, otherwise: inner(otherwise) }
        }
        Expr::Apply(callee, arguments) => {
            let callee = inner(callee);
            let arguments =
                arguments.into_iter().map(|argument| map_value(argument, read)).collect();
            Expr::Apply(callee, arguments)
        }
        Expr::Group(value) => Expr::Group(inner(value)),
        Expr::Immediate(value) => Expr::Immediate(inner(value)),
        Expr::AtWidth { width, value } => Expr::AtWidth { width, value: inner(value) },
        Expr::Pair { high, low } => {
            let high = inner(high);
            Expr::Pair { high, low: inner(low) }
        }
        Expr::Lane { vector, lane } => Expr::Lane { vector: inner(vector), lane },
        Expr::Aligned { address, bits } => Expr::Aligned { address: inner(address), bits },
        Expr::LoadList(address) => Expr::LoadList(inner(address)),
        Expr::SizedMemory { width, address } => {
            Expr::SizedMemory { width, address: inner(address) }
        }
        value @ (Expr::Const(_)
        | Expr::AddressOf(_)
        | Expr::Stack(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Flags(..)
        | Expr::LoadPlace { .. }
        | Expr::Float(_)
        | Expr::Object(_)
        | Expr::Raw(_)) => value,
    }
}

/// `statements` where a branch tests the folded `operand` against zero and
/// `value` is one relation, as `if ((a u< 5) != 0) goto`, with the relation
/// alone as its test: `if (a u< 5) goto`. A relation is 1 where it holds and
/// 0 where it does not, so a test that it is 0 tests the opposite relation.
fn plain_tested(statements: Vec<Statement>, operand: &Expr, value: &Expr) -> Vec<Statement> {
    let Expr::Binary(BinaryOp::Compare(relation), left, right) = value else { return statements };
    // The text names the relation by its parts that spaces outside
    // parentheses apart.
    if [left, right].iter().any(|side| prints_spaced(side)) {
        return statements;
    }
    let zero = Expr::Const(Constant::decimal(0));
    let mut statements = statements;
    if let Some(Statement::Branch { cond, .. } | Statement::ReturnIf(cond)) = statements.first_mut()
        && let Expr::Binary(BinaryOp::Compare(test), tested, against) = cond
        && tested.clone().without_widths() == operand.clone().without_widths()
        && **against == zero
    {
        let relation = match test {
            Relation::NotEqual => Some(*relation),
            Relation::Equal => Some(opposite(*relation)),
            Relation::Less
            | Relation::LessOrEqual
            | Relation::Greater
            | Relation::GreaterOrEqual
            | Relation::UnsignedLess
            | Relation::UnsignedLessOrEqual
            | Relation::UnsignedGreater
            | Relation::UnsignedGreaterOrEqual => None,
        };
        if let Some(relation) = relation {
            *cond = build::binary(BinaryOp::Compare(relation), (**left).clone(), (**right).clone());
        }
    }
    statements
}

/// The relation that holds where `relation` does not.
fn opposite(relation: Relation) -> Relation {
    match relation {
        Relation::Equal => Relation::NotEqual,
        Relation::NotEqual => Relation::Equal,
        Relation::Less => Relation::GreaterOrEqual,
        Relation::GreaterOrEqual => Relation::Less,
        Relation::Greater => Relation::LessOrEqual,
        Relation::LessOrEqual => Relation::Greater,
        Relation::UnsignedLess => Relation::UnsignedGreaterOrEqual,
        Relation::UnsignedGreaterOrEqual => Relation::UnsignedLess,
        Relation::UnsignedGreater => Relation::UnsignedLessOrEqual,
        Relation::UnsignedLessOrEqual => Relation::UnsignedGreater,
    }
}

/// `statements` with each operation on two constants in parentheses or
/// brackets worked out, as MIPS builds a constant in two halves: `(0x7fff0000
/// | 0xfff1)` is `0x7ffffff1`. A place at the address it names reads as
/// the place, as `[&table + 0x44]` is `[table + 0x44]`.
fn simplified_statements(statements: Vec<Statement>) -> Vec<Statement> {
    let mut statements = statements;
    // Each pass works out the innermost operations, which can leave an
    // operation on two constants one level out.
    for _ in 0..4 {
        let mut changed = false;
        statements = statements
            .into_iter()
            .map(|statement| {
                map_values(statement, &mut |value| worked_out_once(value, &mut changed))
            })
            .collect();
        if !changed {
            break;
        }
    }
    statements
        .into_iter()
        .map(|statement| {
            map_values(statement, &mut |value| place_of_address(subtract_negative(value)))
        })
        .map(|statement| {
            map_values(crate::words::stored_plainly(statement), &mut crate::words::extended_once)
        })
        .collect()
}

/// `statement` with `f` applied to each value it holds at the top: its
/// right side, its address and values, its callee and arguments, and its
/// test and target.
fn map_values<F: FnMut(Expr) -> Expr>(statement: Statement, f: &mut F) -> Statement {
    match statement {
        Statement::Assign { places, value } => {
            let places = places
                .into_iter()
                .map(|place| {
                    in_memory(place, &mut |address| in_place(f(Expr::Memory(Box::new(address)))))
                })
                .collect();
            Statement::Assign { places, value: f(value) }
        }
        Statement::Store { width, target, values } => {
            let target = match target {
                StoreTarget::Memory(address) => {
                    StoreTarget::Memory(in_place(f(Expr::Memory(Box::new(address)))))
                }
                place @ StoreTarget::Place(_) => place,
            };
            Statement::Store { width, target, values: values.into_iter().map(&mut *f).collect() }
        }
        Statement::Call { callee, arguments, result } => {
            let callee = f(callee);
            Statement::Call {
                callee,
                arguments: arguments.into_iter().map(&mut *f).collect(),
                result,
            }
        }
        Statement::CallRegisters(callee) => Statement::CallRegisters(f(callee)),
        Statement::Goto(target) => Statement::Goto(f(target)),
        Statement::Branch { cond, target } => {
            let cond = f(cond);
            Statement::Branch { cond, target: f(target) }
        }
        Statement::Return => Statement::Return,
        Statement::ReturnIf(cond) => Statement::ReturnIf(f(cond)),
        Statement::Conditional { code, body } => Statement::Conditional {
            code,
            body: body.into_iter().map(|inner| map_values(inner, f)).collect(),
        },
    }
}

/// `place` with `f` applied to its address, where it is a place in memory.
fn in_memory<F: FnMut(Expr) -> Expr>(place: TreePlace, f: &mut F) -> TreePlace {
    match place {
        TreePlace::Memory(address) => TreePlace::Memory(f(address)),
        named @ (TreePlace::Name(_)
        | TreePlace::Register(_)
        | TreePlace::Stack(_)
        | TreePlace::Part(_)) => named,
    }
}

/// The address of a memory operand, as a store names its target.
fn in_place(value: Expr) -> Expr {
    match value {
        Expr::Memory(address) => *address,
        other @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => other,
    }
}

/// A constant as the text names it: a negative one with its sign.
fn constant_value(value: &Expr) -> Option<i64> {
    match value {
        Expr::Const(constant) => i64::try_from(constant.value).ok(),
        Expr::Unary(UnaryOp::Negate, inner) => match &**inner {
            Expr::Const(constant) => i64::try_from(constant.value).ok().map(|value| -value),
            Expr::Name(_)
            | Expr::Register(_)
            | Expr::Role(..)
            | Expr::Stack(_)
            | Expr::AddressOf(_)
            | Expr::Absolute(_)
            | Expr::Slot(_)
            | Expr::Relative(_)
            | Expr::Load { .. }
            | Expr::LoadPlace { .. }
            | Expr::Memory(_)
            | Expr::AddressOfMemory(_)
            | Expr::Unary(..)
            | Expr::Binary(..)
            | Expr::Extend { .. }
            | Expr::Select { .. }
            | Expr::Choose { .. }
            | Expr::Flags(..)
            | Expr::Apply(..)
            | Expr::Group(_)
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_) => None,
        },
        Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Binary(..)
        | Expr::Extend { .. }
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_) => None,
    }
}

/// The tree of a worked out constant: hex, with its sign where it is
/// negative.
fn constant_tree(value: i64) -> Expr {
    match value < 0 {
        true => {
            Expr::Unary(UnaryOp::Negate, Box::new(Expr::Const(Constant::hex(value.unsigned_abs()))))
        }
        false => hereticus_il::constant_tree(value as u64),
    }
}

/// The operation on two constants that `op`, `left` and `right` name,
/// worked out. An address plus or minus a constant is another address.
fn worked_out_tree(op: BinaryOp, left: &Expr, right: &Expr) -> Option<Expr> {
    if let Expr::Absolute(address) = left
        && let (Ok(address), Some(distance)) = (i64::try_from(address.value), constant_value(right))
    {
        let address = match op {
            BinaryOp::Add => address.checked_add(distance)?,
            BinaryOp::Subtract => address.checked_sub(distance)?,
            BinaryOp::Multiply
            | BinaryOp::Scale
            | BinaryOp::Divide
            | BinaryOp::And
            | BinaryOp::Or
            | BinaryOp::Xor
            | BinaryOp::Shift(..)
            | BinaryOp::Compare(_)
            | BinaryOp::UnsignedMultiply
            | BinaryOp::UnsignedDivide
            | BinaryOp::Remainder
            | BinaryOp::UnsignedRemainder => return None,
        };
        return (address >= 0).then(|| Expr::Absolute(Constant::hex(address as u64)));
    }
    let (left, right) = (constant_value(left)?, constant_value(right)?);
    // A constant past 32 bits says that the operation has 64, where
    // `(1 << 32) - 1` is no `-1`.
    let is_wide = [left, right].iter().any(|&value| value > i64::from(u32::MAX));
    let value = match op {
        BinaryOp::Add => left.checked_add(right)?,
        BinaryOp::Subtract => left.checked_sub(right)?,
        BinaryOp::Or => left | right,
        BinaryOp::And => left & right,
        BinaryOp::Xor => left ^ right,
        BinaryOp::Shift(Shift::Left, ShiftSpelling::Operator) => {
            left.checked_shl(u32::try_from(right).ok()?)?
        }
        BinaryOp::Multiply
        | BinaryOp::Scale
        | BinaryOp::Divide
        | BinaryOp::Shift(..)
        | BinaryOp::Compare(_)
        | BinaryOp::UnsignedMultiply
        | BinaryOp::UnsignedDivide
        | BinaryOp::Remainder
        | BinaryOp::UnsignedRemainder => return None,
    };
    Some(match is_wide && value >= 0 {
        true => Expr::Const(Constant::hex(value as u64)),
        false => constant_tree(value),
    })
}

/// One pass of working out: each operation on two constants in
/// parentheses, or alone in the brackets of a memory operand, worked out.
/// A pass works out one level, and the parts of what it works out wait for
/// the next pass.
fn worked_out_once(value: Expr, changed: &mut bool) -> Expr {
    let mut inner = |value: Box<Expr>| Box::new(worked_out_once(*value, changed));
    let bracketed = |address: Box<Expr>, changed: &mut bool| -> Box<Expr> {
        if let Expr::Binary(op, left, right) = &*address
            && let Some(value) = worked_out_tree(*op, left, right)
        {
            *changed = true;
            return Box::new(value);
        }
        Box::new(worked_out_once(*address, changed))
    };
    match value {
        Expr::Group(group) => {
            if let Expr::Binary(op, left, right) = &*group
                && let Some(value) = worked_out_tree(*op, left, right)
            {
                *changed = true;
                return value;
            }
            Expr::Group(inner(group))
        }
        Expr::AtWidth { width, value } => Expr::AtWidth { width, value: inner(value) },
        Expr::Load { width, signed, address } => {
            Expr::Load { width, signed, address: bracketed(address, changed) }
        }
        Expr::Memory(address) => Expr::Memory(bracketed(address, changed)),
        Expr::AddressOfMemory(address) => Expr::AddressOfMemory(bracketed(address, changed)),
        Expr::Unary(op, value) => Expr::Unary(op, inner(value)),
        Expr::Binary(op, left, right) => {
            let left = inner(left);
            Expr::Binary(op, left, inner(right))
        }
        Expr::Extend { value, from, signed, shift } => {
            Expr::Extend { value: inner(value), from, signed, shift }
        }
        Expr::Select { code, then, otherwise } => {
            let then = inner(then);
            Expr::Select { code, then, otherwise: inner(otherwise) }
        }
        Expr::Choose { test, then, otherwise } => {
            let test = inner(test);
            let then = inner(then);
            Expr::Choose { test, then, otherwise: inner(otherwise) }
        }
        Expr::Apply(callee, arguments) => {
            let callee = inner(callee);
            let arguments =
                arguments.into_iter().map(|argument| worked_out_once(argument, changed)).collect();
            Expr::Apply(callee, arguments)
        }
        leaf @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::LoadPlace { .. }
        | Expr::Flags(..)
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => leaf,
    }
}

/// `value` with each add of a negative constant as a subtract: `arg4 +
/// -0x89f1` is `arg4 - 0x89f1`. As in the text, the sign comes off the
/// first constant of the right side, as `a + -1 * b` is `a - 1 * b`.
fn subtract_negative(value: Expr) -> Expr {
    let inner = |value: Box<Expr>| Box::new(subtract_negative(*value));
    match value {
        Expr::Binary(BinaryOp::Add, left, right) => {
            let left = inner(left);
            match without_leading_sign(*right) {
                Ok(right) => Expr::Binary(BinaryOp::Subtract, left, inner(Box::new(right))),
                Err(right) => Expr::Binary(BinaryOp::Add, left, inner(Box::new(right))),
            }
        }
        Expr::Binary(op, left, right) => {
            let left = inner(left);
            Expr::Binary(op, left, inner(right))
        }
        Expr::Load { width, signed, address } => {
            Expr::Load { width, signed, address: inner(address) }
        }
        Expr::Memory(address) => Expr::Memory(inner(address)),
        Expr::AddressOfMemory(address) => Expr::AddressOfMemory(inner(address)),
        Expr::Unary(op, value) => Expr::Unary(op, inner(value)),
        Expr::Extend { value, from, signed, shift } => {
            Expr::Extend { value: inner(value), from, signed, shift }
        }
        Expr::Select { code, then, otherwise } => {
            let then = inner(then);
            Expr::Select { code, then, otherwise: inner(otherwise) }
        }
        Expr::Choose { test, then, otherwise } => {
            let test = inner(test);
            let then = inner(then);
            Expr::Choose { test, then, otherwise: inner(otherwise) }
        }
        Expr::Apply(callee, arguments) => {
            Expr::Apply(inner(callee), arguments.into_iter().map(subtract_negative).collect())
        }
        Expr::Group(value) => Expr::Group(inner(value)),
        Expr::AtWidth { width, value } => Expr::AtWidth { width, value: inner(value) },
        leaf @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::LoadPlace { .. }
        | Expr::Flags(..)
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => leaf,
    }
}

/// `value` with the sign taken off its first constant, where it starts with
/// a negative constant, as the text `-1 * b` does; else `value` as it is.
fn without_leading_sign(value: Expr) -> Result<Expr, Expr> {
    match value {
        Expr::Unary(UnaryOp::Negate, constant) if matches!(*constant, Expr::Const(_)) => {
            Ok(*constant)
        }
        Expr::Binary(op, left, right) => match without_leading_sign(*left) {
            Ok(left) => Ok(Expr::Binary(op, Box::new(left), right)),
            Err(left) => Err(Expr::Binary(op, Box::new(left), right)),
        },
        Expr::Extend { value, from, signed, shift } => match without_leading_sign(*value) {
            Ok(value) => Ok(Expr::Extend { value: Box::new(value), from, signed, shift }),
            Err(value) => Err(Expr::Extend { value: Box::new(value), from, signed, shift }),
        },
        other @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::AddressOfMemory(_)
        | Expr::Unary(..)
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => Err(other),
    }
}

/// `value` with each place at an address it names as a place:
/// `[&table + 0x44]`, the place at the address of `table` and 0x44, is
/// `[table + 0x44]`, as the IL writes a place, and so is `[(&table +
/// 0x44)]`.
fn place_of_address(value: Expr) -> Expr {
    let inner = |value: Box<Expr>| Box::new(place_of_address(*value));
    let place = |address: Box<Expr>| -> Box<Expr> {
        let address = match *address {
            Expr::Group(grouped) if grouped.to_string().starts_with('&') => grouped,
            other @ (Expr::Const(_)
            | Expr::Name(_)
            | Expr::Register(_)
            | Expr::Role(..)
            | Expr::Stack(_)
            | Expr::AddressOf(_)
            | Expr::Absolute(_)
            | Expr::Slot(_)
            | Expr::Relative(_)
            | Expr::Load { .. }
            | Expr::LoadPlace { .. }
            | Expr::Memory(_)
            | Expr::AddressOfMemory(_)
            | Expr::Unary(..)
            | Expr::Binary(..)
            | Expr::Extend { .. }
            | Expr::Select { .. }
            | Expr::Choose { .. }
            | Expr::Flags(..)
            | Expr::Apply(..)
            | Expr::Group(_)
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_)) => Box::new(other),
        };
        Box::new(without_leading_address(place_of_address(*address)))
    };
    match value {
        Expr::Load { width, signed, address } => {
            Expr::Load { width, signed, address: place(address) }
        }
        Expr::Memory(address) => Expr::Memory(place(address)),
        Expr::AddressOfMemory(address) => Expr::AddressOfMemory(place(address)),
        Expr::Unary(op, value) => Expr::Unary(op, inner(value)),
        Expr::Binary(op, left, right) => {
            let left = inner(left);
            Expr::Binary(op, left, inner(right))
        }
        Expr::Extend { value, from, signed, shift } => {
            Expr::Extend { value: inner(value), from, signed, shift }
        }
        Expr::Select { code, then, otherwise } => {
            let then = inner(then);
            Expr::Select { code, then, otherwise: inner(otherwise) }
        }
        Expr::Choose { test, then, otherwise } => {
            let test = inner(test);
            let then = inner(then);
            Expr::Choose { test, then, otherwise: inner(otherwise) }
        }
        Expr::Apply(callee, arguments) => {
            Expr::Apply(inner(callee), arguments.into_iter().map(place_of_address).collect())
        }
        Expr::Group(value) => Expr::Group(inner(value)),
        Expr::AtWidth { width, value } => Expr::AtWidth { width, value: inner(value) },
        Expr::LoadList(address) => Expr::LoadList(place(address)),
        Expr::Pair { high, low } => {
            let high = inner(high);
            Expr::Pair { high, low: inner(low) }
        }
        leaf @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::LoadPlace { .. }
        | Expr::Flags(..)
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => leaf,
    }
}

/// `address` with the `&` taken off its first part, as the text `[&` reads
/// as `[`. A place on the stack keeps its `&`: a fold puts the value of the
/// place in an address, as `[var_78 - 0x7fc4]`, so `[&var_4c]` must stay
/// apart from `[var_4c]`.
fn without_leading_address(address: Expr) -> Expr {
    match address {
        Expr::AddressOf(Symbol::Stack(_)) => address,
        // `&@name`, the address of the slot of `name`, leaves the slot.
        Expr::AddressOf(Symbol::Named(name)) => match name.strip_prefix('@') {
            Some(slot) => Expr::Slot(slot.to_string()),
            None => Expr::Name(name),
        },
        Expr::AddressOf(Symbol::Number(constant)) => Expr::Const(constant),
        Expr::AddressOf(text @ (Symbol::Text(_) | Symbol::TextAt { .. })) => Expr::Object(text),
        Expr::AddressOfMemory(address) => Expr::Memory(address),
        Expr::Binary(op, left, right) => {
            Expr::Binary(op, Box::new(without_leading_address(*left)), right)
        }
        Expr::Extend { value, from, signed, shift } => {
            Expr::Extend { value: Box::new(without_leading_address(*value)), from, signed, shift }
        }
        other @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::Load { .. }
        | Expr::LoadPlace { .. }
        | Expr::Memory(_)
        | Expr::Unary(..)
        | Expr::Select { .. }
        | Expr::Choose { .. }
        | Expr::Flags(..)
        | Expr::Apply(..)
        | Expr::Group(_)
        | Expr::AtWidth { .. }
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => other,
    }
}

/// A call, as the high IL shows it.
#[derive(Debug)]
struct Call {
    index: usize,
    last: usize,
    callee: Expr,
    /// Each argument, as it shows.
    arguments: Vec<Expr>,
    /// The instructions that fold into the call.
    hidden: Vec<usize>,
    /// Whether code after the call reads what it gives back.
    gives: bool,
    /// The registers of the arguments it shows.
    reads: RegSet,
    /// The condition the call runs on.
    condition: Option<ConditionCode>,
    /// The places on the stack of the arguments that fold into the call.
    passed: Vec<i64>,
    /// The instructions that set a register which the call names.
    shown: Vec<usize>,
}

/// Functions of the C library that never return. The flow of the code
/// does not say so: the instruction after a call to one reads as the code
/// that runs after it.
const NO_RETURN: [&str; 14] = [
    "exit",
    "_exit",
    "_Exit",
    "abort",
    "err",
    "errx",
    "verr",
    "verrx",
    "longjmp",
    "siglongjmp",
    "pthread_exit",
    "__assert_fail",
    "__stack_chk_fail",
    "__fortify_fail",
];

impl Call {
    /// The line of the call, as `ret = strlen(x0)`. A call that holds a part
    /// as text reads as the text does.
    fn line(&self) -> Line {
        let returns = !NO_RETURN.contains(&self.callee.to_string().as_str());
        let result = match self.gives && returns {
            true => CallResult::Named,
            false => CallResult::Unnamed,
        };
        let callee = self.callee.clone();
        let arguments = self.arguments.clone();
        let call = Statement::Call { callee, arguments, result };
        let statement = match self.condition {
            Some(code) => Statement::Conditional { code, body: vec![call] },
            None => call,
        };
        build::text_if_raw(Line::Statements(vec![statement]))
    }
}

/// The instructions of one function, with what the high IL knows of each.
struct Body<'a> {
    arch: &'a dyn Arch,
    convention: CallingConvention,
    insns: &'a [Insn],
    lifts: Vec<Option<Named>>,
    /// Each instruction with its idioms read as the operations they are.
    canonical: Vec<Option<Lifted>>,
    /// Whether the IL shows each instruction as the decoder prints it, as
    /// one that it does not lift.
    as_printed: Vec<bool>,
    /// The instructions that can run right after each one.
    next: Vec<Vec<usize>>,
    /// How many edges reach each instruction.
    entries: Vec<usize>,
    /// For the last delay slot of a call, the index of the call.
    call_of_slot: Vec<Option<usize>>,
    /// Whether each instruction is in the delay slot of a call.
    in_call_slot: Vec<bool>,
    /// Whether each instruction is the last delay slot of a return, after
    /// which the caller reads the result.
    return_slot: Vec<bool>,
    /// Whether some path reaches each instruction after a call returns.
    after_call: Vec<bool>,
    /// The bytes that the callee of each call pops from the stack as it
    /// returns, by the index of the call, where it pops any.
    popped: HashMap<usize, i64>,
    /// The last instruction of each call whose callee writes no second
    /// result register, as [`calls_keeping_result_high`] finds them.
    keeps_high: HashSet<usize>,
    /// What each jump out of a callee passes in registers to a function
    /// that takes its first arguments there: see [`LocalRegisters`].
    jump_reads: HashMap<usize, RegSet>,
    /// Whether each instruction runs on a condition that a return on the
    /// same condition right after it tests, and moves the stack pointer
    /// alone, as `addeq sp, sp, #8` before `popeq {r4, r5, fp, pc}` of
    /// A32: where it runs, the function ends, so the path past the return
    /// holds what was there before it.
    before_return: Vec<bool>,
    /// What each register holds before each instruction.
    holding: Vec<Holding>,
    /// Whether each instruction only keeps the frame.
    upkeep: Vec<bool>,
    /// The register whose value at the entry each place on the stack holds,
    /// where a save put it there, by the place.
    save_slots: HashMap<i64, Reg>,
    /// Whether code can reach the places of the caller's area, above the
    /// stack pointer of the entry, through an address that the function
    /// takes there.
    caller_area: CallerArea,
    /// What the liveness takes an unknown read to be.
    unknown: Unknown,
    /// Whether a return reads the result register.
    returns: Returns,
    /// What the operands of the code and the convention call each register,
    /// in the order of the names.
    registers: HashMap<Reg, Vec<Register>>,
    /// The functions whose addresses the code loads, by name.
    callees: Vec<String>,
    /// The places on the stack that the code loads from, by their distance
    /// from the stack pointer at the entry.
    loaded_places: HashSet<i64>,
    /// The registers a call writes the return address to, as `lr` or `ra`:
    /// a function saves one, as it saves a register that a call keeps.
    links: RegSet,
    /// For each instruction that loads the address of a function from a
    /// slot of the global offset table, as `x26 = load.64 [@strcmp]`, the
    /// index of the function in [`Body::callees`].
    callee_loads: Vec<Option<usize>>,
    /// The registers that code from each instruction on can read before
    /// it writes them, where each call reads every argument register,
    /// worked out where a count of arguments first needs it.
    rough_live: std::cell::OnceCell<Vec<RegSet>>,
    /// The argument registers that code after each call reads before it
    /// writes them, by the instruction that ends the call: the compiler
    /// knows that the callee keeps them. Worked out where the liveness
    /// first needs it.
    kept_by_calls: std::cell::OnceCell<HashMap<usize, RegSet>>,
}

impl<'a> Body<'a> {
    /// The body of `insns`, which `printed` shows and `lifts` lifts, one of
    /// each for each instruction, with the flow that `known` tells.
    fn new(
        arch: &'a dyn Arch,
        convention: CallingConvention,
        insns: &'a [Insn],
        printed: &[Line],
        lifts: Vec<Option<Named>>,
        known: &KnownFlow,
    ) -> Self {
        let mut callees: Vec<String> = Vec::new();
        let callee_loads = printed
            .iter()
            .map(|line| {
                let name = loaded_function(line)?;
                let index = callees.iter().position(|known| known == name).unwrap_or_else(|| {
                    callees.push(name.to_string());
                    callees.len() - 1
                });
                Some(index)
            })
            .collect();
        // A word of data never runs, and neither does the padding after a jump.
        // A jump through a register can seem to reach them, so they must lead
        // nowhere. If not, a head after them joins what the registers held at
        // the jump.
        let is_data = |insn: &Insn| insn.opcode == hereticus_il::arch::Opcode::Data;
        let pads = |index: usize| {
            let name = hereticus_il::arch::printed_name(&insns[index]);
            matches!(name.as_str(), "nop" | "int3") || line_does_nothing(&printed[index])
        };
        let may_run = |index: usize| !is_data(&insns[index]) && !pads(index);
        let mut next = successors_with(insns, |insn| arch.delay_slots(insn), may_run);
        for (edges, insn) in next.iter_mut().zip(insns) {
            if is_data(insn) {
                edges.clear();
            }
        }
        // In an unlinked object, a jump to another function holds no target
        // yet, as `b $+0x0`: the relocation at it names the callee, and the
        // jump leaves the function, after its delay slots.
        for (index, (insn, line)) in insns.iter().zip(printed).enumerate() {
            let names_a_function = matches!(
                line,
                Line::Statements(statements)
                    if matches!(statements.first(), Some(Statement::Goto(target)) if !matches!(target, Expr::Relative(_)))
            );
            if matches!(insn.kind, InsnKind::Jump { target: Some(_) }) && names_a_function {
                let last = (index + arch.delay_slots(insn)).min(insns.len() - 1);
                next[last].clear();
            }
        }
        // What only a word of data led to, a jump through a register can
        // reach, as `successors` lets it reach each other unreached one.
        let unreached = unreachable_heads(&next, may_run);
        let index_of =
            |address: u64| insns.binary_search_by_key(&address, |insn| insn.address).ok();
        for (index, insn) in insns.iter().enumerate() {
            if insn.kind == (InsnKind::Jump { target: None }) {
                let last = (index + arch.delay_slots(insn)).min(insns.len() - 1);
                if let Some(table) = known.tables.iter().find(|table| table.jump == insn.address) {
                    let mut cases: Vec<usize> =
                        table.targets.iter().filter_map(|&target| index_of(target)).collect();
                    cases.sort_unstable();
                    cases.dedup();
                    next[last] = cases;
                    continue;
                }
                for &target in &unreached {
                    if !next[last].contains(&target) {
                        next[last].push(target);
                    }
                }
            }
        }
        // The jump through a table reaches its cases, so no other jump through
        // a register has to: `bx r3` after the `pop` of a tail call leaves the
        // function, and does not lead back to a case with the stack given up.
        let cases: HashSet<usize> = known
            .tables
            .iter()
            .flat_map(|table| &table.targets)
            .filter_map(|&target| index_of(target))
            .collect();
        for (index, insn) in insns.iter().enumerate() {
            let has_table = known.tables.iter().any(|table| table.jump == insn.address);
            if insn.kind == (InsnKind::Jump { target: None }) && !has_table {
                let last = (index + arch.delay_slots(insn)).min(insns.len() - 1);
                next[last].retain(|target| !cases.contains(target));
            }
        }
        // A call of a function that never returns ends its path, after its
        // delay slots. The code after it counts as reached above, so that
        // no jump through a register seems to reach it.
        for (index, insn) in insns.iter().enumerate() {
            if known.ending_calls.contains(&insn.address) {
                let last = (index + arch.delay_slots(insn)).min(insns.len() - 1);
                next[last].clear();
            }
        }
        for (jump, branches) in tables_of_branches(insns, &lifts) {
            let missing: Vec<usize> =
                branches.filter(|branch| !next[jump].contains(branch)).collect();
            next[jump].extend(missing);
        }
        let mut entries = vec![0; insns.len()];
        for &successor in next.iter().flatten() {
            entries[successor] += 1;
        }
        let mut call_of_slot = vec![None; insns.len()];
        let mut in_call_slot = vec![false; insns.len()];
        let mut return_slot = vec![false; insns.len()];
        for (index, insn) in insns.iter().enumerate() {
            let slots = arch.delay_slots(insn);
            let end = (index + slots).min(insns.len() - 1);
            if slots > 0 && insn.kind.is_call() {
                in_call_slot[index + 1..=end].fill(true);
                call_of_slot[end] = Some(index);
            }
            if slots > 0 && insn.kind == InsnKind::Return && end > index {
                return_slot[end] = true;
            }
        }
        let after_call = after_calls(insns, &next, |insn| arch.delay_slots(insn));
        let popped = insns
            .iter()
            .enumerate()
            .filter_map(|(index, insn)| Some((index, *known.popped.get(&insn.address)?)))
            .collect();
        let keeps_high = insns
            .iter()
            .enumerate()
            .filter(|(_, insn)| known.keeps_high.contains(&insn.address))
            .map(|(index, insn)| (index + arch.delay_slots(insn)).min(insns.len() - 1))
            .collect();
        let registers = registers_named(&lifts, arch, convention);
        let as_printed =
            insns.iter().zip(printed).map(|(insn, line)| reads_as_the_decoder(insn, line));
        let canonical =
            lifts.iter().map(|named| Some(named.as_ref()?.lifted.clone().canonical())).collect();
        let mut body = Self {
            arch,
            canonical,
            convention,
            insns,
            lifts,
            as_printed: as_printed.collect(),
            next,
            entries,
            call_of_slot,
            in_call_slot,
            return_slot,
            after_call,
            popped,
            keeps_high,
            jump_reads: HashMap::new(),
            before_return: Vec::new(),
            holding: Vec::new(),
            upkeep: Vec::new(),
            save_slots: HashMap::new(),
            caller_area: CallerArea::Reachable,
            unknown: Unknown::ReadsArguments,
            returns: Returns::Value,
            registers,
            callees,
            callee_loads,
            rough_live: std::cell::OnceCell::new(),
            kept_by_calls: std::cell::OnceCell::new(),
            links: RegSet::EMPTY,
            loaded_places: HashSet::new(),
        };
        body.links = convention.link.into_iter().collect();
        body.before_return = body.moves_stack_before_a_return();
        body.holding = body.held();
        // A load from a place that a save filled gives back the value it
        // saved, so the restore shows as such: PowerPC saves `lr` through
        // `r0`.
        body.save_slots = body.save_slots();
        if body.keeps_caller_area() {
            body.caller_area = CallerArea::Private;
        }
        if !body.save_slots.is_empty() || body.caller_area == CallerArea::Private {
            body.holding = body.held();
        }
        body.upkeep = body.frame_upkeep();
        body.loaded_places = (0..insns.len())
            .filter_map(|index| {
                let lifted = body.canonical(index)?;
                if lifted.memory?.kind == AccessKind::Store || body.loads_unread(index, lifted) {
                    return None;
                }
                Some(body.stack_addresses(index, lifted, &body.holding[index]))
            })
            .flatten()
            .collect();
        body
    }

    /// What the code calls `reg`, in the order of the names.
    fn names_of(&self, reg: Reg) -> &[Register] {
        self.registers.get(&reg).map_or(&[], Vec::as_slice)
    }

    /// The register of the IL that `register` is, where an operand of the
    /// function or the convention names it so. The registers that only the
    /// statement of an instruction names, as the `rsp` of `push rax`, are
    /// none, and show as they are.
    fn known(&self, register: &Register) -> Option<Reg> {
        let reg = register.reg()?;
        self.names_of(reg).contains(register).then_some(reg)
    }

    /// The register that `statement` writes and no other place.
    fn assigned(&self, statement: &Statement) -> Option<Reg> {
        self.known(assigned_register(statement)?)
    }

    /// The registers that `value` reads. They include those that no operand
    /// of the function names, as the `lo` of a MIPS `mflo`.
    fn registers_read(&self, value: &Expr) -> RegSet {
        let read = core::cell::Cell::new(RegSet::EMPTY);
        value.any(&|part| {
            if let Expr::Register(register) = part
                && let Some(reg) = register.reg()
            {
                read.set(read.get().union(RegSet::from_iter([reg])));
            }
            false
        });
        read.get()
    }

    /// Whether the load of instruction `index` gives registers that no code
    /// reads before it writes them again, on the straight path after it, as
    /// the x86 `pop eax` and `pop edx` that drop the arguments of a call
    /// read no value. A branch or a join on the path ends the search with
    /// the load read.
    fn loads_unread(&self, index: usize, lifted: &Lifted) -> bool {
        /// How far the search looks.
        const LOOKED_AT: usize = 16;
        let loaded = lifted.writes.difference(RegSet::from_iter([self.convention.stack]));
        if loaded.is_empty() {
            return false;
        }
        let mut unread = loaded;
        let mut at = index;
        for _ in 0..LOOKED_AT {
            if self.next[at] != [at + 1] || self.entries.get(at + 1) != Some(&1) {
                return false;
            }
            at += 1;
            let (reads, writes) = self.effects(at, &HashMap::new());
            if !reads.intersection(unread).is_empty() {
                return false;
            }
            unread = unread.difference(writes);
            if unread.is_empty() {
                return true;
            }
        }
        false
    }

    /// What each register holds before each instruction.
    fn held(&self) -> Vec<Holding> {
        let step = |index, holding: &mut Holding| self.step(index, holding);
        let mut holding = held_on_every_path_joined(&self.next, &[0], step, Held::join);
        if let Some(entry) = self.entry()
            && let Some(first) = holding.first_mut()
        {
            *first = entry;
        }
        holding
    }

    /// The MIPS16e `save` or `restore` at `index`, where the stack pointer
    /// holds a known place before it, which no lift reads.
    fn frame(&self, index: usize, holding: &Holding) -> Option<Frame> {
        let insn = &self.insns[index];
        let frame = crate::arch::rules_of(insn).whole_frame(insn)?;
        let Some(&Held::Stack(at)) = holding.reg(self.convention.stack) else { return None };
        let size = frame.size;
        // The kept registers sit at the top of the new frame, the lowest
        // first.
        let top = match frame.step {
            FrameStep::Makes => at,
            FrameStep::Drops => at + size,
        };
        let kept = frame.kept?;
        let first = top - 4 * kept.len() as i64;
        let places =
            kept.into_iter().enumerate().map(|(k, reg)| (first + 4 * k as i64, reg)).collect();
        // A `save` stores its arguments up from the stack pointer of the
        // entry, where the caller left room for them.
        let (stored, moved) = match frame.step {
            FrameStep::Makes => (frame.arguments.unwrap_or_default(), -size),
            FrameStep::Drops => (Vec::new(), size),
        };
        let arguments = (at..).step_by(4).zip(stored).collect();
        Some(Frame { step: frame.step, places, arguments, stack: at + moved })
    }

    /// The places on the stack that a line of the upkeep of the frame, which
    /// the high IL hides, fills with what a register held at the entry. No
    /// restore reads some of them, as the `lr` of a function that never
    /// returns.
    fn hidden_saves(&self) -> HashMap<i64, Reg> {
        let mut saves = HashMap::new();
        for index in (0..self.insns.len()).filter(|&index| self.upkeep[index]) {
            let holding = &self.holding[index];
            let Some(lifted) = self.canonical(index) else { continue };
            if lifted.memory.map(|access| access.kind) != Some(AccessKind::Store) {
                continue;
            }
            for (at, reg) in self.stack_places(index, lifted, holding).unwrap_or_default() {
                if let Some(&Held::Entry(saved)) = holding.reg(reg) {
                    saves.insert(at, saved);
                }
            }
        }
        saves
    }

    /// Where the code loses the place that the stack pointer or a frame
    /// pointer points to, and later code names the register: see
    /// [`LostPlace`].
    fn places_lost(&self, lines: &[Line]) -> Vec<LostPlace> {
        let mut names: Vec<(&Register, Reg)> = self
            .registers
            .iter()
            .filter(|(reg, _)| **reg == self.convention.stack || self.arch.is_frame_register(**reg))
            .flat_map(|(reg, names)| names.iter().map(|name| (name, *reg)))
            .collect();
        names.sort_unstable_by(|(left, _), (right, _)| left.name().cmp(right.name()));
        names.into_iter().flat_map(|(name, reg)| self.places_lost_of(name, reg, lines)).collect()
    }

    /// [`Body::places_lost`] of the register `reg`, as `register` names it.
    fn places_lost_of(&self, register: &Register, reg: Reg, lines: &[Line]) -> Vec<LostPlace> {
        let is_known = |holding: &Holding| matches!(holding.reg(reg), Some(Held::Stack(_)));
        let written = Written::Register(register.clone());
        let names_it = |line: &Line| match line {
            Line::Statements(statements) => {
                statements.iter().any(|statement| statement_names(statement, &written))
            }
            Line::Raw(text) => names_register(text, register.name()),
        };
        // The instructions from which code reaches a line that names the
        // register before the high IL knows its place again.
        let mut named: Vec<bool> = (0..self.insns.len())
            .map(|index| {
                !is_known(&self.holding[index]) && !self.upkeep[index] && names_it(&lines[index])
            })
            .collect();
        if !named.contains(&true) {
            return Vec::new();
        }
        let mut changed = true;
        while changed {
            changed = false;
            for index in (0..self.insns.len()).rev() {
                let reaches = !named[index]
                    && !is_known(&self.holding[index])
                    && self.next[index].iter().any(|&next| named[next]);
                named[index] |= reaches;
                changed |= reaches;
            }
        }
        let mut lost = Vec::new();
        for index in 0..self.insns.len() {
            if !self.next[index].iter().any(|&next| named[next]) {
                continue;
            }
            let mut after = self.holding[index].clone();
            self.step(index, &mut after);
            let Some(&Held::Stack(at)) = after.reg(reg) else { continue };
            // A delay slot shows before its branch, and runs with it.
            let owner = match index.checked_sub(1) {
                Some(before) if self.has_slots(before) => before,
                _ => index,
            };
            let order = match self.insns[owner].kind {
                InsnKind::Normal | InsnKind::Call { .. } | InsnKind::Unknown => Order::After,
                InsnKind::Jump { .. } | InsnKind::Branch { .. } | InsnKind::Return => Order::Before,
            };
            let place = Expr::AddressOf(Symbol::Stack(self.place_at(at)));
            lost.push(LostPlace { index: owner, order, register: register.clone(), place });
        }
        lost
    }

    /// Apply a MIPS16e `save` or `restore`.
    fn apply_frame(&self, frame: &Frame, holding: &mut Holding) {
        for &(at, reg) in &frame.arguments {
            match holding.reg(reg).copied() {
                Some(held) => holding.insert(Place::Slot(at), held),
                None => holding.remove(&Place::Slot(at)),
            };
        }
        if frame.step == FrameStep::Drops {
            for &(at, reg) in &frame.places {
                match self.save_slots.get(&at) {
                    Some(&saved) => holding.set(reg, Held::Entry(saved)),
                    None => holding.unset(reg),
                };
            }
        }
        holding.set(self.convention.stack, Held::Stack(frame.stack));
    }

    /// The places on the stack where a store puts the value that a register
    /// held at the entry, with that register.
    fn save_slots(&self) -> HashMap<i64, Reg> {
        let mut slots = HashMap::new();
        for index in 0..self.insns.len() {
            let holding = &self.holding[index];
            if let Some(frame) =
                self.frame(index, holding).filter(|frame| frame.step == FrameStep::Makes)
            {
                for &(at, reg) in &frame.places {
                    if let Some(&Held::Entry(saved)) = holding.reg(reg)
                        && self.is_saved_by_frame(saved)
                    {
                        slots.insert(at, saved);
                    }
                }
            }
            let Some(lifted) = self.canonical(index) else { continue };
            if lifted.memory.is_none_or(|access| access.kind != AccessKind::Store) {
                continue;
            }
            let holding = &self.holding[index];
            for (at, reg) in self.stack_places(index, lifted, holding).into_iter().flatten() {
                if let Some(&Held::Entry(saved)) = holding.reg(reg)
                    && self.is_saved_by_frame(saved)
                {
                    slots.insert(at, saved);
                }
            }
        }
        let spilled = self.spill_slots(&slots);
        slots.retain(|at, _| !spilled.contains(at));
        slots
    }

    /// The places of `saves` that the code uses for another value too: a
    /// store puts another value there, and a load reads the place into
    /// another register than the one saved there. A copy of what a register
    /// held at the entry can share such a place, as `r8 = r14` does in the
    /// handlers of the Zend engine of PHP, and its store must show.
    fn spill_slots(&self, saves: &HashMap<i64, Reg>) -> HashSet<i64> {
        let mut stored = HashSet::new();
        let mut loaded = HashSet::new();
        for index in 0..self.insns.len() {
            let Some(lifted) = self.canonical(index) else { continue };
            let Some(kind) = lifted.memory.map(|access| access.kind) else { continue };
            let holding = &self.holding[index];
            for (at, reg) in self.stack_places(index, lifted, holding).into_iter().flatten() {
                let Some(&saved) = saves.get(&at) else { continue };
                match kind {
                    AccessKind::Store if holding.reg(reg) != Some(&Held::Entry(saved)) => {
                        stored.insert(at);
                    }
                    AccessKind::Load if reg != saved && !self.links.contains(saved) => {
                        loaded.insert(at);
                    }
                    AccessKind::Load | AccessKind::Store | AccessKind::LoadStore => {}
                }
            }
        }
        stored.intersection(&loaded).copied().collect()
    }

    /// What the registers hold at the entry, where no edge comes back to
    /// it.
    fn entry(&self) -> Option<Holding> {
        if self.entries.first().is_none_or(|&count| count > 0) {
            return None;
        }
        let convention = self.convention;
        let own = (0..GENERAL_REGISTERS).map(Reg::General).map(|reg| (reg, Held::Entry(reg)));
        let arguments = convention
            .arguments
            .iter()
            .enumerate()
            .map(|(n, arg)| (arg.reg, Held::Argument(n + 1)));
        // A later entry takes the place of an earlier one: the result
        // register can be the first argument too.
        let mut entry: Holding = own
            .chain(arguments)
            .chain([(convention.stack, Held::Stack(0))])
            .map(|(reg, held)| (Place::Reg(reg), held))
            .collect();
        // An ABI that passes the arguments on the stack holds each in its
        // place there.
        if let Some(stack) = convention.stack_arguments {
            entry.extend((0..MOST_STACK_ARGUMENTS).map(|n| {
                (Place::Slot(stack.first + n as i64 * stack.width), Held::Argument(n + 1))
            }));
        }
        Some(entry)
    }

    /// The last delay slot of the branch, jump or return at `index`, where
    /// its slots can show before it: they write nothing it reads.
    fn slot_first(&self, index: usize) -> Option<usize> {
        let insn = &self.insns[index];
        if matches!(insn.kind, InsnKind::Normal | InsnKind::Unknown | InsnKind::Call { .. }) {
            return None;
        }
        let slots = self.arch.delay_slots(insn);
        let last = index + slots;
        if slots == 0 || last >= self.insns.len() || is_branch_likely(insn) {
            return None;
        }
        let reads = self.lifts[index].as_ref()?.lifted.reads;
        let writes_read = (index + 1..=last).any(|slot| {
            self.lifts[slot]
                .as_ref()
                .is_none_or(|named| named.lifted.writes.iter().any(|reg| reads.contains(reg)))
        });
        (!writes_read).then_some(last)
    }

    /// The registers instruction `index` reads, where it lifts. An idiom
    /// that sets a constant, as `xor eax, eax`, reads none.
    fn reads_of(&self, index: usize) -> RegSet {
        let Some(named) = &self.lifts[index] else { return RegSet::ALL };
        match self.canonical(index).map(|lifted| (lifted.op, lifted.operands.as_slice())) {
            Some((Op::Move, [Operand::Reg(_), Operand::Const(_)])) => {
                named.lifted.reads.difference(named.lifted.writes)
            }
            _ => named.lifted.reads,
        }
    }

    /// Whether a save of the value `reg` held at the entry keeps the frame:
    /// a call keeps `reg`, or writes its return address there.
    fn is_saved_by_frame(&self, reg: Reg) -> bool {
        self.convention.preserves(reg) || self.links.contains(reg)
    }

    fn is_call(&self, index: usize) -> bool {
        self.insns[index].kind.is_call()
    }

    fn has_slots(&self, index: usize) -> bool {
        self.arch.delay_slots(&self.insns[index]) > 0
    }

    /// Whether the return at `index` has a delay slot in the function,
    /// after which the caller reads the result.
    fn result_after_slot(&self, index: usize) -> bool {
        self.has_slots(index) && index + 1 < self.insns.len()
    }

    /// Instruction `index` with its idioms read as the operations they are,
    /// where it lifts.
    fn canonical(&self, index: usize) -> Option<&Lifted> {
        self.canonical[index].as_ref()
    }

    /// Apply instruction `index` to what the registers hold. A delay slot
    /// runs before its call, so the call applies after its last slot.
    fn step(&self, index: usize, holding: &mut Holding) {
        if index == 0
            && let Some(entry) = self.entry()
        {
            *holding = entry;
        }
        if let Some(call) = self.call_of_slot[index] {
            self.apply(index, holding);
            self.apply_call_at(call, index, holding);
        } else if self.is_call(index) {
            if !self.has_slots(index) {
                self.apply_call_at(index, index, holding);
            }
        } else {
            self.apply(index, holding);
        }
    }

    /// Whether an argument that the code stores in the caller's area, as a
    /// MIPS16e `save` does, stays there over a call: the function takes the
    /// address of no place there, as `va_start` does, so only its own code
    /// writes it.
    fn keeps_caller_area(&self) -> bool {
        let stores_arguments = (0..self.insns.len()).any(|index| {
            self.frame(index, &self.holding[index]).is_some_and(|frame| !frame.arguments.is_empty())
        });
        stores_arguments
            && (0..self.insns.len()).all(|index| {
                let Some(lifted) = self.canonical(index) else { return true };
                stack_arithmetic(lifted, &self.holding[index])
                    .is_none_or(|(dest, _, at)| dest == self.convention.stack || at < 0)
            })
    }

    /// Apply the call at `index`, which ends at instruction `end`. A call
    /// that runs on a condition, as the A32 `blne`, leaves what holds on
    /// both paths: past it or through it.
    fn apply_call_at(&self, index: usize, end: usize, holding: &mut Holding) {
        if !self.is_conditional(index) {
            self.apply_call(index, end, holding);
            return;
        }
        let before = holding.clone();
        self.apply_call(index, end, holding);
        let after = core::mem::take(holding);
        *holding = after
            .into_iter()
            .filter_map(|(place, held)| Some((place, before.get(&place)?.join(&held)?)))
            .collect();
    }

    /// Apply the call at `index`, which ends at instruction `end`: the
    /// result register holds what it gives back, each register that the
    /// call does not keep holds nothing known, and the stack pointer moves
    /// past what the callee pops. A copy of what an earlier call gave back
    /// is no longer `ret`.
    fn apply_call(&self, index: usize, end: usize, holding: &mut Holding) {
        let kept = match self.convention.stack_arguments {
            Some(_) => RegSet::EMPTY,
            None => self.kept_by_call(end),
        };
        holding.retain(|place, held| match place {
            Place::Reg(reg) => {
                (self.convention.preserves(*reg) || kept.contains(*reg))
                    && !matches!(held, Held::Result | Held::ResultLow(_))
            }
            Place::Slot(at) => held.outlives_unknown_stores() || self.keeps_argument_at(*at, held),
        });
        holding.set(self.convention.result.reg, Held::Result);
        let stack = self.convention.stack;
        if let Some(&popped) = self.popped.get(&index)
            && let Some(&Held::Stack(at)) = holding.reg(stack)
        {
            holding.set(stack, Held::Stack(at + popped));
        }
    }

    /// Whether the place `at` in the area of the caller keeps the argument
    /// that it holds as `held` over a call or a store through an address
    /// the high IL does not know: where the function takes no address
    /// there, neither can reach it.
    fn keeps_argument_at(&self, at: i64, held: &Held) -> bool {
        at >= 0 && self.caller_area == CallerArea::Private && held.argument().is_some()
    }

    /// Forget which registers hold the argument that the ABI passes in the
    /// place `at`, where a store puts `stored` there: `arg3` names what the
    /// place holds, as after `arg3 = luaL_checkinteger(…)` in
    /// `luaL_optinteger` of Lua, and a register can still hold the old
    /// value.
    fn forget_argument_at(&self, at: i64, stored: Option<Held>, holding: &mut Holding) {
        let Some(stack) = self.convention.stack_arguments else { return };
        if at < stack.first || (at - stack.first) % stack.width != 0 {
            return;
        }
        let number = ((at - stack.first) / stack.width) as usize + 1;
        if stored != Some(Held::Argument(number)) {
            holding.retain(|_, held| held.argument() != Some(number));
        }
    }

    /// Apply an instruction that is no call.
    fn apply(&self, index: usize, holding: &mut Holding) {
        // A return that runs only on a condition, as `poplt {r4, pc}`,
        // changes nothing on the path past it: where it runs, the function
        // ends.
        let returns = self.canonical(index).is_some_and(|lifted| lifted.op == Op::Return);
        if self.is_conditional(index) && returns {
            return;
        }
        // The move of the stack pointer right before such a return changes
        // nothing past it either.
        if self.before_return[index] {
            return;
        }
        if let Some(frame) = self.frame(index, holding) {
            self.apply_frame(&frame, holding);
            return;
        }
        // An instruction that the IL cannot read can write any register except
        // the stack pointer. Compilers move the stack pointer only with
        // instructions that each lifter reads. The places of the frame keep
        // what a call keeps.
        let Some(lifted) = self.canonical(index) else {
            let stack = self.convention.stack;
            holding.retain(|place, held| match place {
                Place::Reg(reg) => *reg == stack,
                Place::Slot(at) => {
                    held.outlives_unknown_stores() || self.keeps_argument_at(*at, held)
                }
            });
            return;
        };
        let mut gained: Vec<(Reg, Held)> = Vec::new();
        if let Some((dest, source)) = copy_of(lifted)
            && let Some(&held) = holding.reg(source)
            && let Some(held) = self.copied(index, source, held)
        {
            gained.push((dest, held));
        }
        if let Some((dest, _, at)) = self.stack_sum(index, lifted, holding) {
            gained.push((dest, Held::Stack(at)));
        }
        let write_back = self.lifts[index].as_ref().and_then(|named| named.write_back.as_ref());
        for operand in &lifted.operands {
            let Operand::Memory { base: Some(base), offset, update, .. } = *operand else {
                continue;
            };
            let Some(&Held::Stack(at)) = holding.reg(base) else { continue };
            let moved = match update {
                Update::None => None,
                Update::Before => Some(displacement(offset)),
                // A `pop` of A32 names its list alone, and its lift says how
                // far it moves the stack pointer.
                Update::After => match write_back {
                    Some(write_back) => write_back.signed_constant(),
                    None => offset.map(|offset| displacement(Some(offset))),
                },
            };
            if let Some(moved) = moved {
                gained.push((base, Held::Stack(at + moved)));
            }
        }
        let stack = self.convention.stack;
        let moved = match lifted.operands.as_slice() {
            // An A32 or T32 `push` or `pop` names its list and its base
            // alone, and writes the base back: `stm sp, {r7, ip}` moves
            // nothing. T32 `push` and `pop` name the list alone.
            [Operand::Reg(base), Operand::RegisterList(list)]
                if *base == stack && lifted.writes.contains(stack) =>
            {
                crate::arch::rules_of(&self.insns[index])
                    .list_offsets(&self.insns[index], lifted, list.len())
                    .map(|(_, moved)| moved)
            }
            [Operand::RegisterList(list)] if lifted.writes.contains(stack) => {
                crate::arch::rules_of(&self.insns[index])
                    .list_offsets(&self.insns[index], lifted, list.len())
                    .map(|(_, moved)| moved)
            }
            // An x86 `push` or `pop` names its value alone, as a register,
            // a constant, or a place in memory, and `call $+5` pushes its
            // own address, which is no constant.
            [Operand::Reg(_) | Operand::Const(_) | Operand::Memory { .. } | Operand::Other]
                if lifted.writes.contains(stack) =>
            {
                match lifted.op {
                    Op::Store => Some(-self.width(lifted)),
                    Op::Load => Some(self.width(lifted)),
                    Op::Move
                    | Op::Address
                    | Op::Add
                    | Op::Subtract
                    | Op::Multiply
                    | Op::MultiplyAdd
                    | Op::Divide
                    | Op::And
                    | Op::Or
                    | Op::Xor
                    | Op::AndNot
                    | Op::OrNot
                    | Op::Not
                    | Op::Negate
                    | Op::ShiftLeft
                    | Op::ShiftRight
                    | Op::ShiftRightArithmetic
                    | Op::Rotate
                    | Op::Extend
                    | Op::BitField
                    | Op::Bits
                    | Op::Select
                    | Op::Atomic
                    | Op::Compare
                    | Op::Branch
                    | Op::Jump
                    | Op::Call
                    | Op::Return
                    | Op::FloatAdd
                    | Op::FloatSubtract
                    | Op::FloatMultiply
                    | Op::FloatMultiplyAdd
                    | Op::FloatDivide
                    | Op::FloatSign
                    | Op::FloatSquareRoot
                    | Op::FloatConvert
                    | Op::FloatRoundDown
                    | Op::FloatRoundUp
                    | Op::FloatRoundNearest
                    | Op::FloatRoundTowardZero
                    | Op::FloatMinMax
                    | Op::Float
                    | Op::Vector
                    | Op::System
                    | Op::Other
                    | Op::AddCarry
                    | Op::SubtractBorrow
                    | Op::MultiplyPart => None,
                }
            }
            _ => None,
        };
        if let Some(moved) = moved
            && let Some(&Held::Stack(at)) = holding.reg(stack)
        {
            gained.push((stack, Held::Stack(at + moved)));
        }
        if let Some(callee) = self.callee_loads[index]
            && let Some(dest) = lifted.writes.iter().next()
        {
            gained.push((dest, Held::Callee(callee)));
        }
        let places = self.stack_places(index, lifted, holding);
        let mut stored: Vec<(i64, Option<Held>)> = Vec::new();
        match (lifted.memory.map(|access| access.kind), &places) {
            (Some(AccessKind::Load), Some(places)) => {
                for &(at, reg) in places {
                    let held = holding.get(&Place::Slot(at)).copied();
                    let saved = self.save_slots.get(&at).map(|&saved| Held::Entry(saved));
                    if let Some(held) = held.or(saved)
                        && let Some(held) = self.loaded(lifted, held)
                    {
                        gained.push((reg, held));
                    }
                }
            }
            (Some(AccessKind::Store), Some(places)) => {
                stored = places.iter().map(|&(at, reg)| (at, holding.reg(reg).copied())).collect();
            }
            // An operation that writes a place it names, as `add [esp], eax`, gives
            // the place a new value. A store through an unknown address can reach a
            // place whose address escaped. It cannot reach an argument in the area
            // of the caller if the function takes no address there.
            (Some(AccessKind::Store | AccessKind::LoadStore), None) => {
                let written = self.stack_addresses(index, lifted, holding);
                match written.is_empty() {
                    false => written.iter().for_each(|&at| {
                        self.forget_argument_at(at, None, holding);
                        holding.remove(&Place::Slot(at));
                    }),
                    true => holding.retain(|place, held| match place {
                        Place::Reg(_) => true,
                        Place::Slot(at) => {
                            held.outlives_unknown_stores() || self.keeps_argument_at(*at, held)
                        }
                    }),
                }
            }
            _ => {}
        }
        // An instruction that runs only on a condition leaves each place it
        // writes holding one of two values, which the high IL does not name.
        if self.is_conditional(index) {
            gained.clear();
            stored.iter_mut().for_each(|(_, held)| *held = None);
        }
        for reg in lifted.writes.iter() {
            holding.unset(reg);
        }
        // A store also changes each place it overlaps.
        let width = self.width(lifted);
        for &(at, _) in &stored {
            holding.retain(|place, _| match *place {
                Place::Slot(other) => other == at || other + 8 <= at || other >= at + width,
                Place::Reg(_) => true,
            });
        }
        for (at, held) in stored {
            self.forget_argument_at(at, held, holding);
            match held {
                Some(held) => holding.insert(Place::Slot(at), held),
                None => holding.remove(&Place::Slot(at)),
            };
        }
        holding.extend(gained.into_iter().map(|(reg, held)| (Place::Reg(reg), held)));
    }

    /// `line`, the IL statement of instruction `index`, with each place on
    /// the stack and each register named for what it holds before the
    /// instruction.
    fn rename(&self, index: usize, tree: &Line) -> Line {
        if let Some(renamed) = self.rename_tree(index, tree) {
            return renamed;
        }
        // An instruction that the IL does not lift, or shows as the decoder
        // prints it, shows as it is.
        match tree {
            Line::Statements(_) if self.as_printed[index] => Line::Raw(tree.to_string()),
            Line::Statements(_) | Line::Raw(_) => tree.clone(),
        }
    }

    /// [`Body::rename`] on the tree of the line, where the tree holds no
    /// part as text. `None` where the tree does not hold the line, or names
    /// a place on the stack in a form that names no one place.
    fn rename_tree(&self, index: usize, tree: &Line) -> Option<Line> {
        let named = self.lifts[index].as_ref()?;
        let Line::Statements(statements) = tree else { return None };
        if tree.raw_parts() > 0 || self.as_printed[index] {
            return None;
        }
        let holding = &self.holding[index];
        let stack = self.convention.stack;
        let mut statements = statements.clone();
        // The writeback of an access to the stack pointer does not show. The
        // move that a `push` makes does: it names no memory.
        let moves_stack = named.lifted.operands.iter().zip(&named.trees).any(|(operand, tree)| {
            matches!(operand,
                    Operand::Memory { base: Some(base), update: Update::Before | Update::After, .. }
                        if *base == stack)
                && matches!(tree, Expr::Memory(_))
        });
        if moves_stack
            && let Some(at) =
                statements.iter().rposition(|statement| self.assigned(statement) == Some(stack))
            && at > 0
        {
            statements.truncate(at);
        }
        // The x86 `push` and `pop`.
        if let Some(pushed) = self.pushed_or_popped_tree(index, &named.lifted, &statements) {
            statements = pushed;
        }
        let mut unsupported = false;
        for (operand, shown) in named.lifted.operands.iter().zip(&named.trees) {
            let (
                Operand::Memory { base: Some(base), offset, index: None, update },
                Expr::Memory(shown),
            ) = (*operand, shown)
            else {
                continue;
            };
            let Some(&Held::Stack(at)) = holding.reg(base) else { continue };
            let at = if update == Update::After { at } else { at + displacement(offset) };
            let mut done = false;
            let located = match self.loaded_argument(index, at) {
                Some(argument) => Located::Value(argument),
                None => Located::Place(self.place_at(at)),
            };
            statements = statements
                .into_iter()
                .map(|statement| {
                    map_memory(statement, &mut |address| {
                        if done || address != &**shown {
                            return None;
                        }
                        done = true;
                        Some(located.clone())
                    })
                })
                .collect();
        }
        if let Some(lifted) = self.canonical(index)
            && let Some((_, _, at)) = self.stack_sum(index, lifted, holding)
            && !self.moves_frame(index, lifted, holding)
            && let Some(Expr::Register(dest)) = named.trees.first()
            && let Some(Statement::Assign { places, .. }) = statements.first()
            && let [TreePlace::Register(place)] = places.as_slice()
            && place == dest
        {
            let address = Expr::AddressOf(Symbol::Stack(self.place_at(at)));
            statements = vec![Statement::Assign { places: places.clone(), value: address }];
        }
        if let Some(&Held::Stack(at)) = holding.reg(stack) {
            statements = statements
                .into_iter()
                .map(|statement| {
                    map_memory(statement, &mut |address| {
                        let (offset, index) = self.stack_offset(address, &mut unsupported)?;
                        let place = self.place_at(at + offset);
                        Some(match index {
                            None => Located::Place(place),
                            Some(index) => Located::Address(Expr::Binary(
                                BinaryOp::Add,
                                Box::new(Expr::AddressOf(Symbol::Stack(place))),
                                Box::new(index),
                            )),
                        })
                    })
                })
                .collect();
        }
        if unsupported {
            return None;
        }
        // A conditional load, as `if (ne) r1 = load.32 var_c`, takes the
        // plain form inside its condition; a conditional store keeps its
        // width, as the text of the line did.
        let one = match statements.as_mut_slice() {
            [Statement::Conditional { body, .. }] => match body.as_mut_slice() {
                [statement @ Statement::Assign { .. }] => Some(statement),
                _ => None,
            },
            [statement] => Some(statement),
            _ => None,
        };
        if let Some(statement) = one
            && let Some(plain) =
                plain_slot_statement(statement, |value, bits| self.wider_than(value, bits))
        {
            *statement = plain;
        }
        let renamed = map_entry_reads(statements, &mut |read| self.shown_read(index, read));
        Some(Line::Statements(renamed))
    }

    /// The place that `address` names through the stack pointer, as the
    /// offset from what the stack pointer holds and the index it adds, as
    /// `[rsp + ecx + 0xf]` adds `ecx`. Sets `unsupported` for a form that
    /// names no place, as `[rsp + ecx + edx]`.
    fn stack_offset(&self, address: &Expr, unsupported: &mut bool) -> Option<(i64, Option<Expr>)> {
        let stack = self.convention.stack;
        let is_stack = |expr: &Expr| matches!(expr, Expr::Register(register) if self.known(register) == Some(stack));
        let constant = |expr: &Expr| match expr {
            Expr::Const(constant) => i64::try_from(constant.value).ok(),
            Expr::Name(_)
            | Expr::Register(_)
            | Expr::Role(..)
            | Expr::Stack(_)
            | Expr::AddressOf(_)
            | Expr::Absolute(_)
            | Expr::Slot(_)
            | Expr::Relative(_)
            | Expr::Load { .. }
            | Expr::LoadPlace { .. }
            | Expr::Memory(_)
            | Expr::AddressOfMemory(_)
            | Expr::Unary(..)
            | Expr::Binary(..)
            | Expr::Extend { .. }
            | Expr::Select { .. }
            | Expr::Choose { .. }
            | Expr::Flags(..)
            | Expr::Apply(..)
            | Expr::Group(_)
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_) => None,
        };
        let single = |expr: &Expr| match expr {
            Expr::Register(_) | Expr::Role(..) | Expr::Binary(BinaryOp::Scale, ..) => true,
            Expr::Const(_)
            | Expr::Name(_)
            | Expr::Stack(_)
            | Expr::AddressOf(_)
            | Expr::Absolute(_)
            | Expr::Slot(_)
            | Expr::Relative(_)
            | Expr::Load { .. }
            | Expr::LoadPlace { .. }
            | Expr::Memory(_)
            | Expr::AddressOfMemory(_)
            | Expr::Unary(..)
            | Expr::Binary(..)
            | Expr::Extend { .. }
            | Expr::Select { .. }
            | Expr::Choose { .. }
            | Expr::Flags(..)
            | Expr::Apply(..)
            | Expr::Group(_)
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_) => false,
        };
        match address {
            name if is_stack(name) => Some((0, None)),
            Expr::Binary(op @ (BinaryOp::Add | BinaryOp::Subtract), left, right) => {
                let sign = if *op == BinaryOp::Add { 1 } else { -1 };
                if is_stack(left) {
                    if let Some(value) = constant(right) {
                        return Some((sign * value, None));
                    }
                    if *op == BinaryOp::Add && matches!(**right, Expr::Binary(BinaryOp::Scale, ..))
                    {
                        return Some((0, Some((**right).clone())));
                    }
                    if *op == BinaryOp::Add && single(right) {
                        return None;
                    }
                    *unsupported = true;
                    return None;
                }
                if let Expr::Binary(BinaryOp::Add, inner, index) = &**left
                    && is_stack(inner)
                {
                    match constant(right) {
                        Some(value) if single(index) => {
                            return Some((sign * value, Some((**index).clone())));
                        }
                        _ => *unsupported = true,
                    }
                }
                None
            }
            Expr::Const(_)
            | Expr::Name(_)
            | Expr::Register(_)
            | Expr::Role(..)
            | Expr::Stack(_)
            | Expr::AddressOf(_)
            | Expr::Absolute(_)
            | Expr::Slot(_)
            | Expr::Relative(_)
            | Expr::Load { .. }
            | Expr::LoadPlace { .. }
            | Expr::Memory(_)
            | Expr::AddressOfMemory(_)
            | Expr::Unary(..)
            | Expr::Binary(..)
            | Expr::Extend { .. }
            | Expr::Select { .. }
            | Expr::Choose { .. }
            | Expr::Flags(..)
            | Expr::Apply(..)
            | Expr::Group(_)
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_) => None,
        }
    }

    /// [`Body::pushed_or_popped`] on statements.
    fn pushed_or_popped_tree(
        &self,
        index: usize,
        lifted: &Lifted,
        statements: &[Statement],
    ) -> Option<Vec<Statement>> {
        let stack = self.convention.stack;
        let Some(&Held::Stack(at)) = self.holding[index].reg(stack) else { return None };
        let bytes = i64::from(lifted.memory?.width?.bits() / 8);
        let (moves, pointer) =
            statements.iter().enumerate().find_map(|(index, statement)| match statement {
                Statement::Assign {
                    value: Expr::Binary(BinaryOp::Add | BinaryOp::Subtract, left, _),
                    ..
                } if self.assigned(statement) == Some(stack)
                    && matches!(&**left, Expr::Register(read) if self.known(read) == Some(stack)) =>
                {
                    Some((index, (**left).clone()))
                }
                Statement::Assign { .. }
                | Statement::Store { .. }
                | Statement::Call { .. }
                | Statement::CallRegisters(_)
                | Statement::Goto(_)
                | Statement::Branch { .. }
                | Statement::Return
                | Statement::ReturnIf(_)
                | Statement::Conditional { .. } => None,
            })?;
        let (place, at) = match lifted.op {
            Op::Store => {
                let below = Expr::Const(Constant::hex(bytes as u64));
                (build::binary(BinaryOp::Subtract, pointer, below), at - bytes)
            }
            Op::Load => (pointer, at),
            Op::Move
            | Op::Address
            | Op::Add
            | Op::Subtract
            | Op::Multiply
            | Op::MultiplyAdd
            | Op::Divide
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::AndNot
            | Op::OrNot
            | Op::Not
            | Op::Negate
            | Op::ShiftLeft
            | Op::ShiftRight
            | Op::ShiftRightArithmetic
            | Op::Rotate
            | Op::Extend
            | Op::BitField
            | Op::Bits
            | Op::Select
            | Op::Atomic
            | Op::Compare
            | Op::Branch
            | Op::Jump
            | Op::Call
            | Op::Return
            | Op::FloatAdd
            | Op::FloatSubtract
            | Op::FloatMultiply
            | Op::FloatMultiplyAdd
            | Op::FloatDivide
            | Op::FloatSign
            | Op::FloatSquareRoot
            | Op::FloatConvert
            | Op::FloatRoundDown
            | Op::FloatRoundUp
            | Op::FloatRoundNearest
            | Op::FloatRoundTowardZero
            | Op::FloatMinMax
            | Op::Float
            | Op::Vector
            | Op::System
            | Op::Other
            | Op::AddCarry
            | Op::SubtractBorrow
            | Op::MultiplyPart => return None,
        };
        let mut done = false;
        let kept: Vec<Statement> = statements[..moves]
            .iter()
            .cloned()
            .map(|statement| {
                map_memory(statement, &mut |address| {
                    if done || *address != place {
                        return None;
                    }
                    done = true;
                    Some(Located::Place(self.place_at(at)))
                })
            })
            .collect();
        done.then_some(kept)
    }

    /// Whether instruction `index` sits in the delay slot of a call and
    /// shows after the call, as `sll s0, s0, 2` after `jalr t9` does. A
    /// slot that sets an argument folds into the call.
    fn shows_after_call(&self, index: usize) -> bool {
        let sets_argument = self.lifts[index].as_ref().is_some_and(|named| {
            self.convention.arguments.iter().any(|arg| named.lifted.writes.contains(arg.reg))
        });
        self.in_call_slot[index] && !sets_argument
    }

    /// [`Body::read_of`] of `read`, where it reads a register.
    fn shown_read(&self, index: usize, read: &Expr) -> Option<Expr> {
        match read {
            Expr::Register(register) => self.read_of(index, register),
            Expr::Const(_)
            | Expr::Name(_)
            | Expr::Role(..)
            | Expr::Stack(_)
            | Expr::AddressOf(_)
            | Expr::Absolute(_)
            | Expr::Slot(_)
            | Expr::Relative(_)
            | Expr::Load { .. }
            | Expr::LoadPlace { .. }
            | Expr::Memory(_)
            | Expr::AddressOfMemory(_)
            | Expr::Unary(..)
            | Expr::Binary(..)
            | Expr::Extend { .. }
            | Expr::Select { .. }
            | Expr::Choose { .. }
            | Expr::Flags(..)
            | Expr::Apply(..)
            | Expr::Group(_)
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_) => None,
        }
    }

    /// What a read of `register` before instruction `index`
    /// shows: the role it holds, as `arg1` or `ret`, with its width where
    /// the code reads fewer bits. Where the register holds only the low
    /// bits of a role and the read takes more, as `rax` after `mov eax,
    /// esi`, the role keeps the width of the read on the tree, which the
    /// check reads.
    fn read_of(&self, index: usize, register: &Register) -> Option<Expr> {
        let reg = self.known(register)?;
        let (role, low) = match self.holding[index].reg(reg)? {
            Held::Argument(n) => (Role::Argument(*n), None),
            Held::ArgumentLow(n, bits) => (Role::Argument(*n), Some(*bits)),
            // The line shows after the call, where `ret` names what the
            // call gives back.
            Held::Result | Held::ResultLow(_) if self.shows_after_call(index) => return None,
            Held::Result => (Role::Result, None),
            Held::ResultLow(bits) => (Role::Result, Some(*bits)),
            // The high IL hides the lines that move the stack pointer, and
            // that make the frame pointer from it, so a read of either
            // names the place it points to, as `&var_30`, or `&var_2168`
            // where GCC stores `fp` of A32 in `str_gsub` of Lua.
            Held::Stack(at)
                if (reg == self.convention.stack || self.arch.is_frame_register(reg))
                    && *at != 0 =>
            {
                return Some(Expr::AddressOf(Symbol::Stack(self.place_at(*at))));
            }
            Held::Stack(_) | Held::Entry(_) | Held::Callee(_) => return None,
        };
        // A role names the low bits of the register, and `ch` holds bits 8
        // to 15 of `rcx`.
        if register.is_high_byte() {
            let shift = BinaryOp::Shift(Shift::Right, ShiftSpelling::Operator);
            let eight = Box::new(Expr::Const(Constant::decimal(8)));
            let shifted = Expr::Binary(shift, Box::new(Expr::Role(role, None)), eight);
            return Some(Expr::AtWidth { width: Width::Bits8, value: Box::new(shifted) });
        }
        let full = self.arch.register_width() as u32 * 8;
        let read = self.register_bits(register);
        let bits = low.map_or(read, |low| low.min(read));
        let shown = Expr::Role(role, width_of_bits(bits).filter(|_| bits < full));
        match (bits < read, width_of_bits(read)) {
            (true, Some(width)) => Some(Expr::AtWidth { width, value: Box::new(shown) }),
            _ => Some(shown),
        }
    }

    /// Whether instruction `index` sets a high part of `reg` alone, as `mov
    /// dh, 1` does of `rdx`, so that the rest keeps what it held.
    fn sets_high_part(&self, index: usize, reg: Reg) -> bool {
        self.lifts[index].as_ref().is_some_and(|named| {
            named.lifted.writes.contains(reg) && named.trees.first().is_some_and(is_high_byte)
        })
    }

    /// What the copy at `index` from `source`, which holds `held`, puts in
    /// the register it writes. A copy of fewer bits than a register, as
    /// `mov w1, w0`, takes the low bits of the result, and nothing known of
    /// a place on the stack or of what a register held at the entry.
    fn copied(&self, index: usize, source: Reg, held: Held) -> Option<Held> {
        let named = self.lifts[index].as_ref()?;
        // `mov ch, bl` sets a part of `rcx`, and `mov bl, ch` copies one.
        if named.trees.iter().any(is_high_byte) {
            return None;
        }
        let read = named
            .lifted
            .operands
            .iter()
            .zip(&named.trees)
            .find(|(operand, _)| **operand == Operand::Reg(source));
        let full = self.arch.register_width() as u32 * 8;
        let bits = match read {
            Some((_, Expr::Register(register))) => self.register_bits(register),
            _ => full,
        };
        if bits >= full {
            return Some(held);
        }
        held.low_bits(bits)
    }

    /// What the load `lifted` of a place that holds `held` puts in its
    /// register: all of it, or the low bits, as `movzx edx, byte ptr [esp +
    /// 0x14]` takes 8 bits of `arg1`. A load that copies the sign, or that
    /// takes the high bits, as a byte at the address of a big-endian word,
    /// gives nothing known.
    fn loaded(&self, lifted: &Lifted, held: Held) -> Option<Held> {
        let access = lifted.memory?;
        let full = self.arch.register_width() as u32 * 8;
        match access.width.map(Width::bits) {
            Some(bits) if bits < full => {
                let takes_low = access.extension == Extension::Zero
                    && self.arch.data_order() == ByteOrder::Little;
                held.low_bits(bits).filter(|_| takes_low)
            }
            _ => Some(held),
        }
    }

    /// Whether `value`, a register or a role, holds more than `bits` bits.
    fn wider_than(&self, value: &Expr, bits: u32) -> bool {
        self.bits_of(value).is_some_and(|held| held > bits)
    }

    /// How many bits `value`, a register or a role, holds: a role holds a
    /// whole register, as `arg2`, or the width it names, as `arg2.32`.
    /// `None` where `value` is neither.
    fn bits_of(&self, value: &Expr) -> Option<u32> {
        match value {
            Expr::Role(_, Some(width)) => Some(width.bits()),
            Expr::Role(_, None) => Some(self.arch.register_width() as u32 * 8),
            Expr::Register(register) => Some(self.register_bits(register)),
            Expr::Const(_)
            | Expr::Name(_)
            | Expr::Stack(_)
            | Expr::AddressOf(_)
            | Expr::Absolute(_)
            | Expr::Slot(_)
            | Expr::Relative(_)
            | Expr::Load { .. }
            | Expr::LoadPlace { .. }
            | Expr::Memory(_)
            | Expr::AddressOfMemory(_)
            | Expr::Unary(..)
            | Expr::Binary(..)
            | Expr::Extend { .. }
            | Expr::Select { .. }
            | Expr::Choose { .. }
            | Expr::Flags(..)
            | Expr::Apply(..)
            | Expr::Group(_)
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_) => None,
        }
    }

    /// How many bits `register` holds. A vector register counts as a whole
    /// general register: no role is wider.
    fn register_bits(&self, register: &Register) -> u32 {
        let whole = self.arch.register_width() as u32 * 8;
        match (register.reg(), register.width()) {
            (Some(Reg::Vector(_)), _) | (_, None) => whole,
            (_, Some(width)) => width.bits(),
        }
    }

    /// Whether each instruction only keeps the frame: it saves a register
    /// that holds what it held at the entry, restores a register saved so,
    /// moves the stack pointer, or makes the frame pointer from it.
    fn frame_upkeep(&self) -> Vec<bool> {
        let stack = self.convention.stack;
        let mut upkeep = vec![false; self.insns.len()];
        for (index, keeps) in upkeep.iter_mut().enumerate() {
            // A MIPS16e `save` or `restore` makes or drops the frame whole.
            let insn = &self.insns[index];
            if crate::arch::rules_of(insn).whole_frame(insn).is_some() {
                *keeps = self.frame(index, &self.holding[index]).is_some();
                continue;
            }
            let Some(lifted) = self.canonical(index) else { continue };
            let holding = &self.holding[index];
            let places =
                self.stack_places(index, lifted, holding).filter(|places| !places.is_empty());
            *keeps = match (lifted.memory.map(|access| access.kind), places) {
                // A save, or the link of a PowerPC frame to the one before,
                // which moves the stack pointer too. A store of the stack
                // pointer alone writes the address of a local, as GCC for
                // MIPS64 does where a buffer opens the frame.
                (Some(AccessKind::Store), Some(places)) => places.iter().all(|(at, reg)| {
                    *reg == stack && lifted.writes.contains(stack)
                        || (self.save_slots.contains_key(at)
                            && matches!(holding.reg(*reg), Some(&Held::Entry(saved)) if self.is_saved_by_frame(saved)))
                }),
                // A restore, into the register saved there, or a return
                // address into a register that passes it on, as PowerPC
                // restores `lr` through `r0`. A `pop` into the program
                // counter is the return.
                (Some(AccessKind::Load), Some(places)) => {
                    self.insns[index].kind == InsnKind::Normal
                        && places.iter().all(|(at, reg)| match self.save_slots.get(at) {
                            Some(&saved) => saved == *reg || self.links.contains(saved),
                            None => false,
                        })
                }
                // A restore through another register, of a register that
                // the caller gets back. The caller gets no other register
                // back, so the code reads what the copy puts there.
                (None, _) => {
                    self.moves_frame(index, lifted, holding)
                        || copy_of(lifted).is_some_and(|(dest, source)| {
                            dest != source
                                && holding.reg(source) == Some(&Held::Entry(dest))
                                && self.is_saved_by_frame(dest)
                        })
                }
                _ => false,
            };
        }
        // A copy of what a register held at the entry that only a save
        // reads, as `r0 = lr` before PowerPC saves `r0`.
        for index in 0..self.insns.len() {
            if let Some((dest, source)) = self.canonical(index).and_then(copy_of)
                && self.holding[index].reg(source) == Some(&Held::Entry(source))
                && self.next_reader(index, dest).is_some_and(|reader| upkeep[reader])
            {
                upkeep[index] = true;
            }
        }
        upkeep
    }

    /// The argument registers that code after the call that ends at
    /// instruction `end` reads before it writes them, on some path.
    fn kept_by_call(&self, end: usize) -> RegSet {
        let kept = self.kept_by_calls.get_or_init(|| {
            let arguments: Vec<Reg> = self.convention.arguments.iter().map(|arg| arg.reg).collect();
            let ends = (0..self.insns.len()).filter(|&index| {
                self.call_of_slot[index].is_some()
                    || (self.is_call(index) && !self.has_slots(index))
            });
            ends.map(|end| {
                let read =
                    arguments.iter().copied().filter(|&reg| self.read_on_some_path(end, reg));
                (end, read.collect())
            })
            .collect()
        });
        kept.get(&end).copied().unwrap_or(RegSet::EMPTY)
    }

    /// Whether code after the call that ends at instruction `index`, on
    /// some path, reads `reg` before it writes it. A call writes the two
    /// registers of its result alone here, as code that reads another
    /// after it reads what was there before, as `a1` after a MIPS16e
    /// `jalr` and a branch in `inflateResetKeep` of zlib. A callee of the
    /// binary that does not write the second one keeps it too.
    fn read_on_some_path(&self, index: usize, reg: Reg) -> bool {
        let gives_high = reg == self.convention.result_high && !self.keeps_high.contains(&index);
        if reg == self.convention.result.reg || gives_high {
            return false;
        }
        let mut seen = vec![false; self.insns.len()];
        let mut pending: Vec<usize> = self.next[index].clone();
        while let Some(at) = pending.pop() {
            if core::mem::replace(&mut seen[at], true) {
                continue;
            }
            let Some(named) = &self.lifts[at] else { continue };
            if named.lifted.reads.contains(reg) {
                return true;
            }
            if !named.lifted.writes.contains(reg) {
                pending.extend(&self.next[at]);
            }
        }
        false
    }

    /// The next instruction after `index` on its one path that reads `reg`,
    /// where nothing before it writes `reg`.
    fn next_reader(&self, index: usize, reg: Reg) -> Option<usize> {
        let mut at = index;
        while self.next[at] == [at + 1] && self.entries[at + 1] == 1 {
            at += 1;
            let lifted = &self.lifts[at].as_ref()?.lifted;
            if lifted.reads.contains(reg) {
                return Some(at);
            }
            if lifted.writes.contains(reg) {
                return None;
            }
        }
        None
    }

    /// The bytes of each value that `lifted` stores or loads.
    fn width(&self, lifted: &Lifted) -> i64 {
        let bits = lifted.memory.and_then(|access| access.width).map(Width::bits);
        bits.map_or(self.arch.pointer_width() as i64, |bits| i64::from(bits / 8))
    }

    /// How many arguments come before the `...` of the function, where it
    /// takes more: `va_start` needs the arguments in memory, so the function
    /// stores each argument register from the first it does not name to
    /// the last, as it came in. A function that names each argument stores
    /// no more than it names. A store that also keeps a register the
    /// convention preserves saves registers, as the A32 `push {r3, r4, r5,
    /// lr}`, whose `r3` only keeps the stack aligned to 8 bytes.
    fn variadic_from(&self) -> Option<usize> {
        let count = self.convention.arguments.len();
        let mut stored = vec![false; count];
        for index in 0..self.insns.len() {
            let Some(lifted) = self.canonical(index) else { continue };
            if lifted.memory.is_none_or(|access| access.kind != AccessKind::Store) {
                continue;
            }
            if self.saves_registers(index) {
                continue;
            }
            let holding = &self.holding[index];
            for (_, reg) in self.stack_places(index, lifted, holding).into_iter().flatten() {
                if let Some(&Held::Argument(n)) = holding.reg(reg) {
                    stored[n - 1] = true;
                }
            }
        }
        let fixed = stored.iter().rposition(|stored| !stored).map_or(0, |last| last + 1);
        (fixed < count && count > 1).then_some(fixed)
    }

    /// The places on the stack that instruction `index` reads or writes,
    /// with no regard to which register a value comes from or goes to, as
    /// `add eax, [esp + 4]` reads `arg1`.
    fn stack_addresses(&self, index: usize, lifted: &Lifted, holding: &Holding) -> Vec<i64> {
        if let Some(places) = self.stack_places(index, lifted, holding) {
            return places.into_iter().map(|(at, _)| at).collect();
        }
        lifted
            .operands
            .iter()
            .filter_map(|operand| match *operand {
                Operand::Memory { base: Some(base), offset, index: None, update: Update::None } => {
                    match holding.reg(base) {
                        Some(&Held::Stack(at)) => Some(at + displacement(offset)),
                        _ => None,
                    }
                }
                Operand::Reg(_)
                | Operand::Zero
                | Operand::Const(_)
                | Operand::Shifted { .. }
                | Operand::Memory { .. }
                | Operand::Target(_)
                | Operand::RegisterList(_)
                | Operand::Other => None,
            })
            .collect()
    }

    /// The places on the stack that instruction `index` stores to or loads
    /// from, each with the register it stores or loads there, where every
    /// place it reaches is on the stack.
    fn stack_places(
        &self,
        index: usize,
        lifted: &Lifted,
        holding: &Holding,
    ) -> Option<Vec<(i64, Reg)>> {
        let access = lifted.memory?;
        let stack = self.convention.stack;
        let at_of = |reg: Reg| match holding.reg(reg) {
            Some(&Held::Stack(at)) => Some(at),
            _ => None,
        };
        let width = self.width(lifted);
        let memory: Vec<&Operand> = lifted
            .operands
            .iter()
            .filter(|operand| match operand {
                Operand::Memory { .. } => true,
                Operand::Reg(_)
                | Operand::Zero
                | Operand::Const(_)
                | Operand::Shifted { .. }
                | Operand::Target(_)
                | Operand::RegisterList(_)
                | Operand::Other => false,
            })
            .collect();
        let (start, values): (i64, Vec<Reg>) = match (memory.as_slice(), lifted.operands.as_slice())
        {
            // Only a load or a store moves values between registers and the
            // place: `add eax, [esp + 4]` reads `eax` and the place.
            ([Operand::Memory { base: Some(base), offset, index: None, update }], operands)
                if matches!(lifted.op, Op::Load | Op::Store) =>
            {
                let at = at_of(*base)?;
                let start = if *update == Update::After { at } else { at + displacement(*offset) };
                let values = operands
                    .iter()
                    .filter_map(|operand| match operand {
                        Operand::Reg(reg) => Some(*reg),
                        Operand::Zero
                        | Operand::Const(_)
                        | Operand::Shifted { .. }
                        | Operand::Memory { .. }
                        | Operand::Target(_)
                        | Operand::RegisterList(_)
                        | Operand::Other => None,
                    })
                    .collect();
                (start, values)
            }
            ([], [Operand::Reg(base), Operand::RegisterList(list)]) => {
                let (start, _) = crate::arch::rules_of(&self.insns[index]).list_offsets(
                    &self.insns[index],
                    lifted,
                    list.len(),
                )?;
                (at_of(*base)? + start, list.iter().collect())
            }
            ([], [Operand::RegisterList(list)]) if lifted.writes.contains(stack) => {
                let (start, _) = crate::arch::rules_of(&self.insns[index]).list_offsets(
                    &self.insns[index],
                    lifted,
                    list.len(),
                )?;
                (at_of(stack)? + start, list.iter().collect())
            }
            ([], [Operand::Reg(value)]) if lifted.writes.contains(stack) => {
                let at = at_of(stack)?;
                let start = if access.kind == AccessKind::Store { at - width } else { at };
                (start, vec![*value])
            }
            _ => return None,
        };
        // A store of a constant, as `mov dword [esp + 0xc], 7`, moves no
        // register: the caller works out its place from the address alone.
        if values.is_empty() {
            return None;
        }
        let places = values.into_iter().enumerate();
        Some(places.map(|(k, reg)| (start + k as i64 * width, reg)).collect())
    }

    /// The address of a place on the stack that instruction `index` puts in
    /// a register, as [`stack_arithmetic`] finds it, or as the sum of an
    /// address on the stack and a register that the straight path before
    /// set to a constant, as `add r1, sp, r2` after `mov r2, #4`.
    fn stack_sum(
        &self,
        index: usize,
        lifted: &Lifted,
        holding: &Holding,
    ) -> Option<(Reg, Reg, i64)> {
        if let Some(sum) = stack_arithmetic(lifted, holding) {
            return Some(sum);
        }
        let (Op::Add, [Operand::Reg(dest), Operand::Reg(left), Operand::Reg(right)]) =
            (lifted.op, lifted.operands.as_slice())
        else {
            return None;
        };
        [(*left, *right), (*right, *left)].into_iter().find_map(|(base, added)| {
            let Held::Stack(at) = *holding.reg(base)? else { return None };
            Some((*dest, base, at + self.constant_before(index, added)?))
        })
    }

    /// The constant that the straight path before instruction `index` last
    /// put in `reg`, where a move of a constant was the last write of it.
    fn constant_before(&self, index: usize, reg: Reg) -> Option<i64> {
        let mut at = index;
        while let Some(previous) = at.checked_sub(1)
            && self.entries[at] == 1
            && self.next[previous] == [at]
        {
            let lifted = self.canonical(previous)?;
            if lifted.writes.contains(reg) {
                return match (lifted.op, lifted.operands.as_slice()) {
                    (Op::Move, [Operand::Reg(dest), Operand::Const(value)])
                        if *dest == reg && lifted.writes == RegSet::from_iter([reg]) =>
                    {
                        Some(signed(*value))
                    }
                    _ => None,
                };
            }
            at = previous;
        }
        None
    }

    /// Whether `lifted`, of instruction `index`, moves the stack pointer by
    /// a constant, makes a frame pointer from it, or puts it back from the
    /// frame pointer.
    fn moves_frame(&self, index: usize, lifted: &Lifted, holding: &Holding) -> bool {
        let stack = self.convention.stack;
        let is_frame = |reg: Reg| reg == stack || self.arch.is_frame_register(reg);
        // The prologue sets the frame pointer from the stack pointer, before
        // any call. A register that is set in another way holds the address of
        // a place, as in Clang's `lea rbp, [rsp + 0x2038]` after a call.
        //
        // A frame pointer points at or below the stack pointer at the entry.
        // The arguments of the caller are above it, so `lea ebp, [esp + 0x28]`
        // takes the address of an argument.
        if let Some((dest, source, at)) = stack_arithmetic(lifted, holding) {
            let first_set = holding.reg(dest) == Some(&Held::Entry(dest));
            let in_prologue = first_set && !self.after_call[index] && at <= 0;
            return dest == stack || (is_frame(dest) && is_frame(source) && in_prologue);
        }
        copy_of(lifted).is_some_and(|(dest, source)| is_frame(dest) && is_frame(source))
    }

    /// The instructions that put a page in a register for the next one to
    /// add its offset to, as `x0 = &page` before `x0 = &"usage"`. The next
    /// one names the whole address. In an object of MIPS, the `addiu` that
    /// adds the offset can sit past a branch, so each path from the page
    /// counts: on each, the first instruction that reads the register sets
    /// it alone, and names the whole address.
    fn page_feeders(&self, lines: &[Line]) -> Vec<usize> {
        let mut feeders = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            let Some(register) = page_of(line) else { continue };
            if self.reads_complete_the_page(index, register, lines) {
                feeders.push(index);
            }
        }
        feeders
    }

    /// Whether, on each path from the page that instruction `index` puts in
    /// `register`, the first instruction that reads it sets it alone, and
    /// shows a line of its own, other than `page`, and one such instruction
    /// is there. A call ends a path where it can change `reg`; a register
    /// that the convention preserves keeps the page past it, as `s4` in
    /// `ll_loadfunc` of Lua for MIPS, which code reads again after two
    /// calls.
    fn reads_complete_the_page(&self, index: usize, register: &Register, lines: &[Line]) -> bool {
        let Some(reg) = self.known(register) else { return false };
        let mut completed = false;
        let mut seen = HashSet::new();
        // Each instruction to look at, and whether its path ends after it,
        // as one in the delay slot of a call does.
        let mut work: Vec<(usize, bool)> = self.next[index].iter().map(|&at| (at, false)).collect();
        while let Some((at, last)) = work.pop() {
            if !seen.insert(at) || at == index {
                continue;
            }
            // The delay slot of a call runs before the callee.
            if self.is_call(at) && !self.convention.preserves(reg) {
                if self.has_slots(at) && at + 1 < self.insns.len() {
                    work.push((at + 1, true));
                }
                continue;
            }
            let Some(named) = &self.lifts[at] else { return false };
            let lifted = &named.lifted;
            if lifted.reads.contains(reg) {
                // It names the whole address, as `a2 = &"text"` of
                // `addiu a2, v0, %lo(text)` and `store.32 [counter] = w1`,
                // and no other use of the register.
                let line = &lines[at];
                if page_of(line) == Some(register) || reads_whole_address(line, register) {
                    return false;
                }
                completed = true;
                if !lifted.writes.contains(reg) && !last {
                    work.extend(self.next[at].iter().map(|&next| (next, false)));
                }
                continue;
            }
            if !lifted.writes.contains(reg) && !last {
                work.extend(self.next[at].iter().map(|&next| (next, false)));
            }
        }
        completed
    }

    /// The call at `index`, where the IL names it as `call <callee>`, with
    /// the instructions before it.
    fn call_site(
        &self,
        index: usize,
        printed: &[Line],
        trees: &[Line],
        folds: &[Fold],
    ) -> Option<CallSite> {
        if !self.is_call(index) || folds[index] != Fold::Own {
            return None;
        }
        let condition = match &trees[index] {
            Line::Statements(statements) => match statements.as_slice() {
                [Statement::Conditional { code, .. }] => Some(*code),
                _ => None,
            },
            Line::Raw(_) => None,
        };
        let (callee, callee_tree) = self.callee(index, &printed[index], &trees[index])?;
        let slots = self.arch.delay_slots(&self.insns[index]);
        let last = (index + slots).min(self.insns.len() - 1);
        if self.lifts[index + 1..=last].iter().any(Option::is_none) {
            return None;
        }
        let mut start = index;
        while let Some(previous) = start.checked_sub(1)
            && index - previous <= MOST_LOOKED_BACK
            && self.entries[start] == 1
            && self.next[previous].contains(&start)
            && self.lifts[previous].is_some()
            && !self.is_call(previous)
            && !self.in_call_slot[previous]
            && self.insns[previous].kind != InsnKind::Return
        {
            start = previous;
        }
        let mut site = CallSite {
            index,
            last,
            callee,
            callee_tree,
            condition,
            order: (start..index).chain(index + 1..=last).collect(),
            count: 0,
            counted: Counted::ByCaller,
            in_registers: LocalRegisters::None,
            fewest_read: None,
        };
        site.count = match self.convention.stack_arguments {
            Some(_) => self.stack_argument_count(&site),
            None => self.argument_count(&site),
        };
        Some(site)
    }

    /// The callee of the call at `index`, whose IL statement is `printed`,
    /// and `line` with its registers named for what they hold, by its name
    /// and as a tree: the name the IL gives it, or the one register the call
    /// goes through, as the `ctr` of PowerPC `bctrl`. A register keeps its
    /// name here, so that the call reads as one through a register. A callee
    /// in memory shows as the load of it, as `(load.64 [arg1 + 0x10])`.
    fn callee(&self, index: usize, printed: &Line, line: &Line) -> Option<(String, Expr)> {
        let register_named =
            |register: &Register| (register.name().to_string(), Expr::Register(register.clone()));
        if let Some(Expr::Register(callee)) = called(printed)
            && let Some(target) = self.known(callee)
        {
            // A register that holds the address of one function on every
            // path, as one loaded from the stack where the code kept it,
            // names that function.
            return match self.holding[index].reg(target) {
                Some(&Held::Callee(function)) => {
                    let name = &self.callees[function];
                    Some((name.clone(), Expr::Name(name.clone())))
                }
                _ => Some(register_named(callee)),
            };
        }
        // A call that shows as the decoder prints it, as `call $+0x20`, names
        // no register to rename.
        let shown = match line {
            Line::Raw(_) if self.as_printed[index] => printed,
            line @ (Line::Statements(_) | Line::Raw(_)) => line,
        };
        let Some(callee) = called(shown) else {
            let mut targets = self.targets(index).iter();
            let (Some(target), None) = (targets.next(), targets.next()) else { return None };
            return self.names_of(target).first().map(register_named);
        };
        let callee = match callee {
            Expr::Memory(address) => {
                let width = match self.arch.pointer_width() {
                    8 => Width::Bits64,
                    _ => Width::Bits32,
                };
                let signed = crate::tree::Signedness::Unsigned;
                Expr::Group(Box::new(Expr::Load { width, signed, address: address.clone() }))
            }
            callee @ (Expr::Const(_)
            | Expr::Name(_)
            | Expr::Register(_)
            | Expr::Role(..)
            | Expr::Stack(_)
            | Expr::AddressOf(_)
            | Expr::Absolute(_)
            | Expr::Slot(_)
            | Expr::Relative(_)
            | Expr::Load { .. }
            | Expr::LoadPlace { .. }
            | Expr::AddressOfMemory(_)
            | Expr::Unary(..)
            | Expr::Binary(..)
            | Expr::Extend { .. }
            | Expr::Select { .. }
            | Expr::Choose { .. }
            | Expr::Flags(..)
            | Expr::Apply(..)
            | Expr::Group(_)
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_)) => callee.clone(),
        };
        Some((callee.to_string(), callee))
    }

    /// The registers that the call at `index` goes through, where its
    /// target is in a register.
    fn targets(&self, index: usize) -> RegSet {
        let mut targets =
            self.lifts[index].as_ref().map_or(RegSet::EMPTY, |named| named.lifted.reads);
        for reg in [Reg::Stack, Reg::Flags, Reg::ProgramCounter, self.convention.stack] {
            targets.remove(reg);
        }
        targets
    }

    /// How many arguments the call of `site` shows: up to the last one that
    /// the code before it sets and nothing but a test or a copy reads. A
    /// call right before the site sets the result register.
    /// Whether a path that leaves `path` at one of its branches, before the
    /// call at `call`, can read `reg` before it writes it.
    fn read_off_the_path(&self, path: &[usize], call: usize, reg: Reg) -> bool {
        let live = self.rough_live.get_or_init(|| self.live_in(&[]));
        let on_path = |at: usize| at == call || path.contains(&at);
        path.iter().any(|&at| {
            self.next[at].len() > 1
                && self.next[at].iter().any(|&away| !on_path(away) && live[away].contains(reg))
        })
    }

    fn argument_count(&self, site: &CallSite) -> usize {
        let targets = self.targets(site.index);
        let lifted = |index: usize| &self.lifts[index].as_ref().expect("a site holds lifts").lifted;
        let start = site.order.first().copied().unwrap_or(site.index).min(site.index);
        let after_call = start.checked_sub(1).is_some_and(|previous| {
            self.entries[start] == 1
                && self.next[previous] == [start]
                && (self.call_of_slot[previous].is_some()
                    || (self.is_call(previous) && !self.has_slots(previous)))
        });
        let passed = |reg: Reg| {
            let from =
                match site.order.iter().rposition(|&index| lifted(index).writes.contains(reg)) {
                    Some(position) => position + 1,
                    None if after_call && reg == self.convention.result.reg => 0,
                    None => return false,
                };
            // A value that a branch tests and a path away from the call
            // still reads is kept for that path, as `r5` is where it holds
            // the case of a switch. A value tested and then passed, as
            // `x0` where code tests for a null pointer, is dead there.
            let tested = site.order[from..].iter().any(|&later| {
                let later = lifted(later);
                later.reads.contains(reg)
                    && later.memory.is_none()
                    && later.writes.difference(RegSet::from_iter([Reg::Flags])).is_empty()
            });
            if tested && self.read_off_the_path(&site.order[from..], site.index, reg) {
                return false;
            }
            site.order[from..].iter().all(|&later| {
                let later = lifted(later);
                let is_test = later.memory.is_none()
                    && later.writes.difference(RegSet::from_iter([Reg::Flags])).is_empty();
                let copies = copy_of(&later.clone().canonical())
                    .is_some_and(|(dest, source)| source == reg && dest != reg);
                !later.reads.contains(reg) || is_test || copies
            })
        };
        // A call through an argument register passes no argument there,
        // as the register holds the callee, nor any after it.
        let before_target = self
            .convention
            .arguments
            .iter()
            .position(|arg| targets.contains(arg.reg))
            .unwrap_or(self.convention.arguments.len());
        self.convention.arguments[..before_target]
            .iter()
            .rposition(|arg| passed(arg.reg))
            .map_or(0, |position| position + 1)
    }

    /// What instruction `index` reads and writes, for the registers that
    /// can be live after it, with a call after its delay slot.
    fn effects(&self, index: usize, reads_of_call: &HashMap<usize, RegSet>) -> (RegSet, RegSet) {
        let convention = self.convention;
        let all_arguments: RegSet = convention.arguments.iter().map(|arg| arg.reg).collect();
        let result = RegSet::from_iter([convention.result.reg]);
        let (unknown_reads, all_arguments) = match self.unknown {
            Unknown::ReadsArguments => (RegSet::ALL, all_arguments),
            Unknown::ReadsNothing => (RegSet::EMPTY, RegSet::EMPTY),
        };
        let own = || match &self.lifts[index] {
            None => (unknown_reads, RegSet::EMPTY),
            Some(named) if self.is_conditional(index) => (self.reads_of(index), RegSet::EMPTY),
            Some(named) => (self.reads_of(index), named.lifted.writes),
        };
        // A call changes its result and each register that it does not keep. If
        // code reads such a register after the call before it writes it, the
        // compiler knows that the callee keeps it. GCC does this for functions
        // in the same file.
        //
        // A 32-bit x86 thunk, such as `__x86.get_pc_thunk.cx`, writes a
        // register that the call does not name, so there a call changes each
        // register.
        let kept_by_callee = |reg: &Reg| match convention.stack_arguments {
            Some(_) => convention.preserves(*reg),
            None => !convention.arguments.iter().any(|arg| arg.reg == *reg),
        };
        let changed: RegSet = (0..GENERAL_REGISTERS)
            .map(Reg::General)
            .filter(|reg| !kept_by_callee(reg))
            .chain([convention.result.reg, convention.result_high])
            .collect();
        let call = |call: usize, end: usize| {
            // A call the high IL does not show may read any argument.
            let arguments = reads_of_call.get(&call).copied().unwrap_or(all_arguments);
            let kept = match convention.stack_arguments {
                Some(_) => RegSet::EMPTY,
                None => self.kept_by_call(end),
            };
            (arguments.union(self.targets(call)), changed.difference(kept))
        };
        if let Some(at) = self.call_of_slot[index] {
            let ((slot_reads, slot_writes), (call_reads, call_writes)) = (own(), call(at, index));
            let reads = slot_reads.union(call_reads.difference(slot_writes));
            return (reads, slot_writes.union(call_writes));
        }
        let returned = match self.returns {
            Returns::Value => result,
            Returns::Nothing => RegSet::EMPTY,
        };
        // The caller reads the result after the delay slot of the return,
        // which can write it, as `jr ra; move v0, s0` does.
        if self.return_slot[index] {
            let (reads, writes) = own();
            return (reads.union(returned.difference(writes)), writes);
        }
        match self.insns[index].kind {
            InsnKind::Call { .. } if self.has_slots(index) => (RegSet::EMPTY, RegSet::EMPTY),
            InsnKind::Call { .. } => call(index, index),
            InsnKind::Return if self.result_after_slot(index) => (own().0, RegSet::EMPTY),
            InsnKind::Return => (own().0.union(returned), RegSet::EMPTY),
            _ if self.returns_on_condition(index) => (own().0.union(returned), RegSet::EMPTY),
            // A jump out of the function is a call that returns for it.
            InsnKind::Jump { .. } if self.next[index].is_empty() => {
                let returned = match self.returns {
                    Returns::Value => result,
                    Returns::Nothing => RegSet::EMPTY,
                };
                let passed = self.jump_reads.get(&index).copied().unwrap_or(all_arguments);
                (own().0.union(passed).union(returned), RegSet::EMPTY)
            }
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. } => own(),
        }
    }

    /// The registers that instruction `index` reads and its text does not
    /// name: the result that a return gives back, and the arguments and
    /// result that a jump out of the function passes on.
    fn reads_unnamed(&self, index: usize) -> RegSet {
        let returned = match self.returns {
            Returns::Value => RegSet::from_iter([self.convention.result.reg]),
            Returns::Nothing => RegSet::EMPTY,
        };
        if self.return_slot[index] {
            return returned;
        }
        match self.insns[index].kind {
            InsnKind::Return if self.result_after_slot(index) => RegSet::EMPTY,
            InsnKind::Return => returned,
            _ if self.returns_on_condition(index) => returned,
            InsnKind::Jump { .. } if self.next[index].is_empty() => self
                .convention
                .arguments
                .iter()
                .map(|arg| arg.reg)
                .collect::<RegSet>()
                .union(returned),
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Call { .. } => RegSet::EMPTY,
        }
    }

    /// The registers that code from each instruction on can read before
    /// it writes them, on some path.
    fn live_in(&self, sites: &[CallSite]) -> Vec<RegSet> {
        let reads_of_call = self.reads_of_calls(sites);
        let effects: Vec<(RegSet, RegSet)> =
            (0..self.insns.len()).map(|index| self.effects(index, &reads_of_call)).collect();
        let failing = self.writes_kept_until();
        let mut live = vec![RegSet::EMPTY; self.insns.len()];
        let mut changed = true;
        while changed {
            changed = false;
            for index in (0..self.insns.len()).rev() {
                let (reads, writes) = effects[index];
                let after = match failing[index] {
                    // The register keeps its value only where the condition
                    // fails, and the branch on it then falls through.
                    Some((written, fails_to)) => {
                        let after = self.live_after(&live, index);
                        after
                            .difference(written)
                            .union(after.intersection(written).intersection(live[fails_to]))
                    }
                    None => self.live_after(&live, index),
                };
                let before = reads.union(after.difference(writes));
                if before != live[index] {
                    live[index] = before;
                    changed = true;
                }
            }
        }
        live
    }

    /// The registers that each call of `sites` reads, by the instruction of
    /// the call.
    fn reads_of_calls(&self, sites: &[CallSite]) -> HashMap<usize, RegSet> {
        sites
            .iter()
            .map(|site| {
                // A guessed count can leave out an argument the callee reads.
                let count = match (site.counted, self.unknown) {
                    (Counted::ByCaller, Unknown::ReadsArguments) => self.convention.arguments.len(),
                    _ => site.count,
                };
                let registers = &self.convention.arguments;
                let read = registers[..count.min(registers.len())].iter().map(|arg| arg.reg);
                // A local function of 32-bit x86 can take registers, which a
                // guessed count does not say.
                let in_registers =
                    match (site.counted, self.unknown, self.convention.stack_arguments) {
                        (Counted::ByCaller, Unknown::ReadsArguments, Some(_)) => {
                            LocalRegisters::all()
                        }
                        _ => site.in_registers,
                    };
                let local = in_registers.registers().iter().map(|arg| arg.reg);
                (site.index, read.chain(local).collect())
            })
            .collect()
    }

    /// Whether code reads what `reg` held at the entry only where it saves
    /// it beside a register that the convention preserves, as the A32
    /// `push {r3, r4, r5, lr}` does to keep the stack aligned to 8 bytes.
    fn entry_only_saved(&self, reg: Reg, sites: &[CallSite]) -> bool {
        let reads_of_call = self.reads_of_calls(sites);
        let mut reached = vec![false; self.insns.len()];
        let mut work = vec![0];
        let mut read = false;
        while let Some(index) = work.pop() {
            if core::mem::replace(&mut reached[index], true) {
                continue;
            }
            let (reads, writes) = self.effects(index, &reads_of_call);
            if reads.contains(reg) {
                if !self.saves_registers(index) {
                    return false;
                }
                read = true;
            }
            if !writes.contains(reg) {
                work.extend(self.next[index].iter().filter(|&&next| !reached[next]));
            }
        }
        read
    }

    /// Whether instruction `index` stores to the stack a register that the
    /// convention preserves and that holds no argument: a save of
    /// registers.
    fn saves_registers(&self, index: usize) -> bool {
        let Some(lifted) = self.canonical(index) else { return false };
        if lifted.memory.is_none_or(|access| access.kind != AccessKind::Store) {
            return false;
        }
        let holding = &self.holding[index];
        let places = self.stack_places(index, lifted, holding).unwrap_or_default();
        places.iter().any(|&(_, reg)| {
            self.convention.preserves(reg) && !matches!(holding.reg(reg), Some(Held::Argument(_)))
        })
    }

    /// Whether code reads what `reg` held at the entry only to make room on
    /// the stack, as Clang's 32-bit x86 `push eax` does. Each instruction
    /// that the value reaches before a write of `reg`, and that reads `reg`,
    /// pushes it where no call takes it as an argument. GCC keeps an
    /// argument on the stack with a move to its place, not with a push.
    fn entry_only_makes_room(&self, reg: Reg, sites: &[CallSite]) -> bool {
        let reads_of_call = self.reads_of_calls(sites);
        let mut reached = vec![false; self.insns.len()];
        let mut work = vec![0];
        while let Some(index) = work.pop() {
            if core::mem::replace(&mut reached[index], true) {
                continue;
            }
            let (reads, writes) = self.effects(index, &reads_of_call);
            if reads.contains(reg) && !self.makes_room(index, reg, sites) {
                return false;
            }
            if !writes.contains(reg) {
                work.extend(self.next[index].iter().filter(|&&next| !reached[next]));
            }
        }
        true
    }

    /// Whether instruction `index` pushes `reg` where no call of `sites`
    /// takes it as an argument. Where the callee reads at least some
    /// arguments, a push past those makes room, as GCC's `push edx; push
    /// edx` before the two arguments of a call does.
    fn makes_room(&self, index: usize, reg: Reg, sites: &[CallSite]) -> bool {
        let Some(lifted) = self.canonical(index) else { return false };
        let pushes = lifted.memory.is_some_and(|access| access.kind == AccessKind::Store)
            && lifted.writes.contains(self.convention.stack)
            && self
                .stack_places(index, lifted, &self.holding[index])
                .is_some_and(|places| places.iter().any(|&(_, stored)| stored == reg));
        let passed = sites.iter().any(|site| {
            index < site.index
                && site.order.contains(&index)
                && self.stack_at(site.index).is_some_and(|at_call| {
                    self.stack_argument_of(index, at_call).is_some_and(|(argument, _)| {
                        argument < site.fewest_read.map_or(site.count, |n| n.min(site.count))
                    })
                })
        });
        pushes && !passed
    }

    fn live_after(&self, live_in: &[RegSet], index: usize) -> RegSet {
        self.next[index]
            .iter()
            .fold(RegSet::EMPTY, |live, &successor| live.union(live_in[successor]))
    }

    /// For each instruction, the registers that it writes on a condition,
    /// and the instruction where its code goes where the condition fails,
    /// where a branch on the same condition follows it, with only
    /// instructions on that condition between and no write of the flags, as
    /// the A32
    ///
    /// ```text
    /// if (lt) r2 = ip + (r1 lsl 4)
    /// if (flags.SignedLess) goto $+0x40
    /// ```
    ///
    /// does. Where the condition holds, the branch is taken and the register
    /// holds the new value, so only the code where it fails reads the old
    /// one.
    ///
    /// One pass from the end finds each such branch, as a run of words of
    /// zero, which decode as `andeq r0, r0, r0`, can be long.
    fn writes_kept_until(&self) -> Vec<Option<(RegSet, usize)>> {
        let count = self.insns.len();
        let conditions: Vec<Option<&'static str>> = self
            .insns
            .iter()
            .map(|insn| crate::arch::rules_of(insn).condition(insn, None))
            .collect();
        let lifted = |at: usize| self.lifts[at].as_ref().map(|named| &named.lifted);
        let is_branch = |at: usize| lifted(at).is_some_and(|lifted| lifted.op == Op::Branch);
        // The first instruction after each that does not run on its
        // condition alone, or that branches.
        let mut stop: Vec<Option<usize>> = vec![None; count];
        for index in (0..count.saturating_sub(1)).rev() {
            let next = index + 1;
            stop[index] = match conditions[next] != conditions[index] || is_branch(next) {
                true => Some(next),
                false => stop[next],
            };
        }
        // How many instructions before each write the flags or lift to
        // nothing, so that a range of them can be checked at once.
        let mut unkept = vec![0_usize; count + 1];
        for at in 0..count {
            let keeps = lifted(at).is_some_and(|lifted| !lifted.writes.contains(Reg::Flags));
            unkept[at + 1] = unkept[at] + usize::from(!keeps);
        }
        (0..count)
            .map(|index| {
                let condition = conditions[index]?;
                let written = lifted(index)?.writes;
                let branch = stop[index]?;
                let same = conditions[branch] == Some(condition);
                // The branch tests the flags that the condition tested only
                // where nothing between writes them.
                let keeps_flags = unkept[branch] == unkept[index];
                if !is_branch(branch) || !same || !keeps_flags || self.next[branch].len() != 2 {
                    return None;
                }
                let fails_to = branch + 1;
                self.next[branch].contains(&fails_to).then_some((written, fails_to))
            })
            .collect()
    }

    /// Whether each instruction is a move of the stack pointer alone on a
    /// condition, right before a return on that condition: see
    /// [`Body::before_return`]. A write of another register before such a
    /// return can be read on the same condition before it, as `ldrne r0,
    /// [r0, r1, lsl #2]` after `ldrne r0, …` in `lua_typename` of Lua, so
    /// it joins what was there.
    fn moves_stack_before_a_return(&self) -> Vec<bool> {
        let condition = |at: usize| {
            let insn = &self.insns[at];
            crate::arch::rules_of(insn).condition(insn, None)
        };
        let stack = RegSet::from_iter([self.convention.stack]);
        (0..self.insns.len())
            .map(|index| {
                let next = index + 1;
                let Some(tested) = condition(index) else { return false };
                next < self.insns.len()
                    && condition(next) == Some(tested)
                    && self.next[index] == [next]
                    && self.canonical(index).is_some_and(|lifted| lifted.writes == stack)
                    && self.canonical(next).is_some_and(|lifted| lifted.op == Op::Return)
            })
            .collect()
    }

    /// Whether instruction `index` returns where a condition holds, as
    /// `bgtlr` of PowerPC does. Such an instruction decodes as a branch.
    fn returns_on_condition(&self, index: usize) -> bool {
        self.insns[index].kind == (InsnKind::Branch { target: None })
            && self.canonical(index).is_some_and(|lifted| lifted.op == Op::Return)
    }

    /// Whether instruction `index` runs only on a condition, as A32 code
    /// can.
    fn is_conditional(&self, index: usize) -> bool {
        let insn = &self.insns[index];
        crate::arch::rules_of(insn).condition(insn, None).is_some()
    }

    /// The argument that instruction `index` loads from the place on the
    /// stack `at` bytes from the stack pointer at the entry, where it loads
    /// a whole register from a place that holds one, as after a MIPS16e
    /// `save`.
    fn loaded_argument(&self, index: usize, at: i64) -> Option<Expr> {
        let lifted = self.canonical(index)?;
        let whole = self.arch.register_width() as i64;
        if lifted.memory?.kind != AccessKind::Load || self.width(lifted) != whole {
            return None;
        }
        match self.holding[index].get(&Place::Slot(at)) {
            Some(&Held::Argument(n)) => Some(Expr::Role(Role::Argument(n), None)),
            _ => None,
        }
    }

    /// The place on the stack `at` bytes from the stack pointer at the
    /// entry: an argument where the ABI passes one there, as `arg1`.
    fn place_at(&self, at: i64) -> StackPlace {
        match self.convention.stack_arguments {
            Some(stack) if at >= stack.first && (at - stack.first) % stack.width == 0 => {
                StackPlace::Argument(((at - stack.first) / stack.width) as usize + 1)
            }
            _ => StackPlace::At(at),
        }
    }

    /// The place on the stack that instruction `index` stores one value to,
    /// and the value, as `push esi` and `store.32 [esp + 0x8] = 3` do.
    fn stack_store(&self, index: usize) -> Option<(i64, Expr)> {
        let named = self.lifts[index].as_ref()?;
        let lifted = &named.lifted;
        // A push of a place in memory loads and stores at once.
        if lifted.memory?.kind == AccessKind::Load {
            return None;
        }
        let holding = &self.holding[index];
        let stack = self.convention.stack;
        let at_of = |reg: Reg| match holding.reg(reg) {
            Some(&Held::Stack(at)) => Some(at),
            _ => None,
        };
        let (at, value) = match lifted.operands.as_slice() {
            // A push stores below the stack pointer, and moves it there.
            [value @ (Operand::Reg(_) | Operand::Const(_) | Operand::Memory { .. })]
                if lifted.writes.contains(stack) && lifted.op == Op::Store =>
            {
                (at_of(stack)? - self.width(lifted), (value, named.trees.first()?))
            }
            [
                Operand::Memory { base: Some(base), offset, index: None, update: Update::None },
                value,
            ] if matches!(value, Operand::Reg(_) | Operand::Const(_)) => {
                (at_of(*base)? + displacement(*offset), (value, named.trees.get(1)?))
            }
            _ => return None,
        };
        let shown = match value {
            (Operand::Reg(_), Expr::Register(register)) => self.held_expr(index, register),
            // A push of a place in memory passes what the place holds.
            (Operand::Memory { base: Some(base), offset, index: None, .. }, ..)
                if matches!(holding.reg(*base), Some(Held::Stack(_))) =>
            {
                let Some(&Held::Stack(base_at)) = holding.reg(*base) else { return None };
                self.place_at(base_at + displacement(*offset)).value()
            }
            (Operand::Memory { .. }, tree) => match tree {
                Expr::Memory(address) => {
                    let address = address.clone();
                    let width = lifted.memory.and_then(|access| access.width).unwrap_or(match self
                        .arch
                        .pointer_width()
                    {
                        8 => Width::Bits64,
                        _ => Width::Bits32,
                    });
                    let signed = crate::tree::Signedness::Unsigned;
                    let load = Expr::Load { width, signed, address };
                    map_value(load, &mut |read| self.shown_read(index, read))
                }
                Expr::Const(_)
                | Expr::Name(_)
                | Expr::Register(_)
                | Expr::Role(..)
                | Expr::Stack(_)
                | Expr::AddressOf(_)
                | Expr::Absolute(_)
                | Expr::Slot(_)
                | Expr::Relative(_)
                | Expr::Load { .. }
                | Expr::LoadPlace { .. }
                | Expr::AddressOfMemory(_)
                | Expr::Unary(..)
                | Expr::Binary(..)
                | Expr::Extend { .. }
                | Expr::Select { .. }
                | Expr::Choose { .. }
                | Expr::Flags(..)
                | Expr::Apply(..)
                | Expr::Group(_)
                | Expr::AtWidth { .. }
                | Expr::Immediate(_)
                | Expr::Float(_)
                | Expr::Pair { .. }
                | Expr::Lane { .. }
                | Expr::Aligned { .. }
                | Expr::Object(_)
                | Expr::LoadList(_)
                | Expr::SizedMemory { .. }
                | Expr::Raw(_) => return None,
            },
            (_, tree) => tree.clone(),
        };
        Some((at, shown))
    }

    /// The argument that the store at `index` sets for a call at whose entry
    /// the stack pointer holds `at_call`, counted from 0.
    fn stack_argument_of(&self, index: usize, at_call: i64) -> Option<(usize, Expr)> {
        let stack = self.convention.stack_arguments?;
        // A save of a register is no argument.
        if self.upkeep.get(index).copied().unwrap_or(false) {
            return None;
        }
        let (at, value) = self.stack_store(index)?;
        let distance = at - at_call;
        let argument = (distance >= 0 && distance % stack.width == 0)
            .then(|| (distance / stack.width) as usize)
            .filter(|&argument| argument < MOST_STACK_ARGUMENTS)?;
        Some((argument, value))
    }

    /// The places on the stack that a call of `sites` passes as arguments
    /// where the code of its site does not set them.
    fn passed_unset(&self, sites: &[CallSite]) -> HashSet<i64> {
        let Some(stack) = self.convention.stack_arguments else { return HashSet::new() };
        sites
            .iter()
            .filter_map(|site| Some((site, self.stack_at(site.index)?)))
            .flat_map(|(site, at_call)| {
                let set: HashSet<usize> = site
                    .order
                    .iter()
                    .filter(|&&at| at < site.index)
                    .filter_map(|&at| Some(self.stack_argument_of(at, at_call)?.0))
                    .collect();
                (0..site.count)
                    .filter(move |argument| !set.contains(argument))
                    .map(move |argument| at_call + argument as i64 * stack.width)
            })
            .collect()
    }

    /// What the stack pointer holds at the call at `index`.
    fn stack_at(&self, index: usize) -> Option<i64> {
        match self.holding[index].reg(self.convention.stack) {
            Some(&Held::Stack(at)) => Some(at),
            _ => None,
        }
    }

    /// How many arguments on the stack the code before the call of `site`
    /// sets, each from the first, with none left out.
    fn stack_argument_count(&self, site: &CallSite) -> usize {
        let Some(at_call) = self.stack_at(site.index) else { return 0 };
        let mut set = [false; MOST_STACK_ARGUMENTS];
        for &index in site.order.iter().filter(|&&index| index < site.index) {
            if let Some((argument, _)) = self.stack_argument_of(index, at_call) {
                set[argument] = true;
            }
        }
        set.iter().take_while(|&&set| set).count()
    }

    /// What `register` shows as where the code before the call at `index`
    /// does not set it, by what it holds there: its role, the address of a
    /// place or a function, or else the register.
    fn held_expr(&self, index: usize, register: &Register) -> Expr {
        self.held_in(&self.holding[index], register)
    }

    /// What [`Body::held_expr`] shows where the registers hold `holding`.
    fn held_in(&self, holding: &Holding, register: &Register) -> Expr {
        match register.reg().and_then(|reg| holding.reg(reg)) {
            Some(&Held::Argument(n)) => Expr::Role(Role::Argument(n), None),
            Some(Held::Result) => Expr::Role(Role::Result, None),
            Some(&Held::ResultLow(bits)) => Expr::Role(Role::Result, width_of_bits(bits)),
            Some(&Held::ArgumentLow(n, bits)) => Expr::Role(Role::Argument(n), width_of_bits(bits)),
            Some(&Held::Stack(at)) => Expr::AddressOf(Symbol::Stack(self.place_at(at))),
            Some(&Held::Callee(callee)) => {
                Expr::AddressOf(Symbol::Named(self.callees[callee].clone()))
            }
            Some(Held::Entry(_)) | None => Expr::Register(register.clone()),
        }
    }
}

/// A call site, with what folds into the call.
struct Block<'b, 'a> {
    body: &'b Body<'a>,
    /// The line of each instruction, with its registers named for their
    /// roles.
    trees: &'b [Line],
    folds: &'b [Fold],
    /// The places on the stack that a call passes as arguments where the
    /// code before it does not set them, as Clang passes `this` again.
    passed_again: &'b HashSet<i64>,
    site: CallSite,
    /// The instructions that fold into the call.
    hidden: HashSet<usize>,
    /// The places on the stack of the arguments that fold into the call.
    passed: Vec<i64>,
    /// The instructions that set a register which the call names.
    shown: Vec<usize>,
}

impl<'b, 'a> Block<'b, 'a> {
    fn new(
        body: &'b Body<'a>,
        trees: &'b [Line],
        folds: &'b [Fold],
        passed_again: &'b HashSet<i64>,
        site: CallSite,
    ) -> Self {
        Self {
            body,
            trees,
            folds,
            passed_again,
            site,
            hidden: HashSet::new(),
            passed: Vec::new(),
            shown: Vec::new(),
        }
    }

    fn lifted(&self, index: usize) -> &'b Lifted {
        // A call site holds only lifted instructions.
        &self.body.lifts[index].as_ref().expect("a site holds lifts").lifted
    }

    /// The position in the order of the site of the last instruction before
    /// position `end` that writes `reg`.
    fn last_setting(&self, reg: Reg, end: usize) -> Option<usize> {
        self.site.order[..end].iter().rposition(|&index| self.lifted(index).writes.contains(reg))
    }

    fn read_between(&self, reg: Reg, positions: core::ops::Range<usize>) -> bool {
        self.site.order[positions].iter().any(|&index| {
            self.lifted(index).reads.contains(reg) || self.body.reads_unnamed(index).contains(reg)
        })
    }

    /// The value that instruction `index` puts in `reg`, where it does
    /// nothing else, as what follows `a0 = `.
    fn only_sets(&self, index: usize, reg: Reg) -> Option<Expr> {
        let lifted = self.lifted(index);
        // A setting on the condition of the call, as `movhs r0, r4` before
        // `blhs`, runs where the call runs, unless the flags change between.
        let Line::Statements(statements) = &self.trees[index] else { return None };
        let statements = match statements.as_slice() {
            [Statement::Conditional { code, body }]
                if self.site.condition == Some(*code) && !self.flags_change_after(index) =>
            {
                body.as_slice()
            }
            _ if self.body.is_conditional(index) => return None,
            statements => statements,
        };
        let pure = lifted.writes == RegSet::from_iter([reg])
            && lifted.memory.is_none_or(|access| access.kind == AccessKind::Load)
            && self.folds[index] == Fold::Own;
        if !pure {
            return None;
        }
        match statements {
            [statement @ Statement::Assign { value, .. }]
                // A write of `dh` sets a part of `rdx` alone.
                if self.body.assigned(statement) == Some(reg)
                    && !assigned_register(statement).is_some_and(Register::is_high_byte)
                    && !value.any(&reads_program_counter) =>
            {
                Some(value.clone())
            }
            _ => None,
        }
    }

    /// Whether an instruction of the site after `index`, before the call,
    /// writes the flags.
    fn flags_change_after(&self, index: usize) -> bool {
        self.site
            .order
            .iter()
            .skip_while(|&&at| at != index)
            .skip(1)
            .filter(|&&at| at < self.site.index)
            .any(|&at| self.lifted(at).writes.contains(Reg::Flags))
    }

    /// What instruction `index` calls `reg` among the places it writes, as
    /// `x1` of `x3, x1 = …`.
    fn written_register(&self, index: usize, reg: Reg) -> Option<&'b Register> {
        let Line::Statements(statements) = &self.trees[index] else { return None };
        match statements.first()? {
            Statement::Assign { places, .. } => places
                .iter()
                .filter_map(TreePlace::register)
                .find(|register| self.body.known(register) == Some(reg)),
            Statement::Store { .. }
            | Statement::Call { .. }
            | Statement::CallRegisters(_)
            | Statement::Goto(_)
            | Statement::Branch { .. }
            | Statement::Return
            | Statement::ReturnIf(_)
            | Statement::Conditional { .. } => None,
        }
    }

    /// Whether no path that leaves the site after position `position` reads
    /// `reg` before it writes it.
    fn stays_inside(&self, reg: Reg, position: usize, live: &[RegSet]) -> bool {
        self.site.order[position..].iter().filter(|&&index| index < self.site.index).all(|&index| {
            self.body.next[index]
                .iter()
                .filter(|&&successor| successor != index + 1)
                .all(|&successor| !live[successor].contains(reg))
        })
    }

    /// Whether the setting at `position` can move into the call: nothing
    /// after it reads `reg`, changes a value it reads, or stores where it
    /// loads, and no path that leaves reads `reg`. A save of a register to
    /// the new frame stores nowhere that a load can read. A register that shows
    /// by its role, as `arg1`, or as a place on the stack, names a value
    /// that a later write to the register does not change. Where the call
    /// runs on a condition, the path past it can read `reg` too.
    fn can_move(&self, position: usize, reg: Reg, live: &[RegSet]) -> bool {
        if self.site.condition.is_some() && self.body.live_after(live, self.site.last).contains(reg)
        {
            return false;
        }
        // Code that reads the register after the call reads this value, because
        // the compiler knows that the callee keeps it. The liveness assumes
        // that the call changes it. For an argument, code on any path after the
        // call counts.
        let is_argument = self.body.convention.arguments.iter().any(|arg| arg.reg == reg);
        let read_after = match is_argument {
            true => self.body.read_on_some_path(self.site.last, reg),
            false => self.body.next_reader(self.site.last, reg).is_some(),
        };
        if reg != self.body.convention.result.reg && read_after {
            return false;
        }
        let setter = self.site.order[position];
        let lifted = self.lifted(setter);
        let loads = lifted.memory.is_some();
        let holding = &self.body.holding[setter];
        let inputs: RegSet = lifted
            .reads
            .iter()
            .filter(|reg| {
                !matches!(
                    holding.reg(*reg),
                    Some(Held::Argument(_) | Held::ArgumentLow(..) | Held::Stack(_))
                )
            })
            .collect();
        !self.read_between(reg, position + 1..self.site.order.len())
            && self.stays_inside(reg, position, live)
            && self.site.order[position + 1..].iter().all(|&index| {
                let later = self.lifted(index);
                let changes_input = later.writes.iter().any(|written| inputs.contains(written));
                let stores = !self.body.upkeep[index]
                    && later.memory.is_some_and(|access| match access.kind {
                        AccessKind::Store | AccessKind::LoadStore => true,
                        AccessKind::Load => false,
                    });
                !changes_input && !(loads && stores)
            })
    }

    /// Hide the page that the setting at `position` adds its offset to, as
    /// `x1 = &page` before `x1 = load.64 [@setgid]`: the setting names the
    /// whole address. Any other value that it reads stays.
    fn hide_feeders(&mut self, reg: Reg, mut position: usize, live: &[RegSet]) {
        let names_whole = |line: &Line| {
            self.body.names_of(reg).iter().all(|name| !reads_whole_address(line, name))
        };
        while self.lifted(self.site.order[position]).reads.contains(reg)
            && names_whole(&self.trees[self.site.order[position]])
            && let Some(earlier) = self.last_setting(reg, position)
            && self.only_sets(self.site.order[earlier], reg)
                == Some(Expr::AddressOf(Symbol::Named("page".to_string())))
            && !self.read_between(reg, earlier + 1..position)
            && self.stays_inside(reg, earlier, live)
        {
            self.hidden.insert(self.site.order[earlier]);
            position = earlier;
        }
    }

    fn into_call(mut self, live: &[RegSet]) -> Call {
        let body = self.body;
        let index = self.site.index;
        let targets = body.targets(index);
        // A callee the IL names takes the place of the register the call
        // goes through, so the setting of that register folds away.
        // A call reads its target before its delay slot runs.
        let before_call = self.site.order.iter().take_while(|&&at| at < index).count();
        // A register that keeps its value over the call, as `x21`, can take
        // a callee that a later call reads again. Code after the call can
        // read no other register before it sets it.
        let live_after_call = body.live_after(live, self.site.last);
        let convention_keeps = |reg: Reg| body.convention.preserves(reg);
        let dead_after =
            |target: Reg| !convention_keeps(target) || !live_after_call.contains(target);
        let mut callee = self.site.callee_tree.clone();
        let through = match &self.site.callee_tree {
            Expr::Register(register) => Some(register.clone()),
            Expr::Const(_)
            | Expr::Name(_)
            | Expr::Role(..)
            | Expr::Stack(_)
            | Expr::AddressOf(_)
            | Expr::Absolute(_)
            | Expr::Slot(_)
            | Expr::Relative(_)
            | Expr::Load { .. }
            | Expr::LoadPlace { .. }
            | Expr::Memory(_)
            | Expr::AddressOfMemory(_)
            | Expr::Unary(..)
            | Expr::Binary(..)
            | Expr::Extend { .. }
            | Expr::Select { .. }
            | Expr::Choose { .. }
            | Expr::Flags(..)
            | Expr::Apply(..)
            | Expr::Group(_)
            | Expr::AtWidth { .. }
            | Expr::Immediate(_)
            | Expr::Float(_)
            | Expr::Pair { .. }
            | Expr::Lane { .. }
            | Expr::Aligned { .. }
            | Expr::Object(_)
            | Expr::LoadList(_)
            | Expr::SizedMemory { .. }
            | Expr::Raw(_) => None,
        };
        match through {
            None => {
                for target in targets.iter() {
                    if let Some(position) = self.last_setting(target, before_call)
                        && let Some(value) = self.only_sets(self.site.order[position], target)
                        && !self.read_between(target, position + 1..self.site.order.len())
                        && self.stays_inside(target, position, live)
                        && dead_after(target)
                    {
                        // A callee in memory, as `(load.64 [rax + 0x48])`,
                        // names the register: the value takes its place.
                        let named = body.names_of(target).iter().find(|register| {
                            callee.any(&|part| *part == Expr::Register((*register).clone()))
                        });
                        // The value moves to the call, so nothing between
                        // may change what it reads. A callee the IL names
                        // takes no value: its setting only hides.
                        if let Some(register) = named {
                            let Some(folded) =
                                replace_tree_read_once(&callee, register, &operand_expr(value))
                                    .filter(|_| self.can_move(position, target, live))
                            else {
                                continue;
                            };
                            callee = folded;
                        }
                        self.hidden.insert(self.site.order[position]);
                        self.hide_feeders(target, position, live);
                    }
                }
            }
            // A call through a loaded register shows the load, as `(load.32 [arg1 +
            // 0x8])(…)`. The register keeps its name if the call reads a second
            // register, as AArch64 `blraa` does, or if it holds a constant.
            Some(register) => {
                callee = body.held_expr(index, &register);
                if targets.len() == 1
                    && let Some(target) = register.reg()
                    && let Some(position) = self.last_setting(target, before_call)
                    && let Some(value) = self.only_sets(self.site.order[position], target)
                    && !value.to_string().starts_with(|c: char| c.is_ascii_digit() || c == '-')
                    && self.can_move(position, target, live)
                    && dead_after(target)
                {
                    callee = Expr::Group(Box::new(value));
                    self.hidden.insert(self.site.order[position]);
                    self.hide_feeders(target, position, live);
                }
            }
        }
        let (arguments, registers) = match body.convention.stack_arguments {
            // The registers of a local function come first, then the stack.
            Some(_) => {
                let registers = self.site.in_registers.registers();
                let mut arguments = self.register_arguments(registers, targets, live);
                arguments.extend(self.stack_arguments());
                (arguments, registers)
            }
            None => {
                let registers = &body.convention.arguments[..self.site.count];
                (self.register_arguments(registers, targets, live), registers)
            }
        };
        let reads = registers.iter().map(|arg| arg.reg).collect();
        let gives = body.live_after(live, self.site.last).contains(body.convention.result.reg);
        let mut hidden: Vec<usize> = self.hidden.into_iter().collect();
        hidden.sort_unstable();
        let condition = self.site.condition;
        let last = self.site.last;
        let (passed, shown) = (self.passed, self.shown);
        Call { index, last, callee, arguments, hidden, gives, reads, condition, passed, shown }
    }

    /// The arguments of the call that `registers` pass: each the value its
    /// setting puts there, which folds into the call where it can move, or
    /// else the register.
    /// `value`, as the setting `setter` writes it to `reg`: at the width of
    /// the name it writes, where that is narrower than the register, as the
    /// 32 bits of `esi = &[rax - 0x1]`. A constant needs no width.
    fn at_written_width(&self, setter: usize, reg: Reg, value: Expr) -> Expr {
        let full = self.body.arch.register_width() as u32 * 8;
        let narrow = self
            .written_register(setter, reg)
            .map(|register| self.body.register_bits(register))
            .filter(|&bits| bits < full)
            .and_then(width_of_bits);
        match narrow {
            Some(width) if constant_value(&value).is_none() => {
                Expr::AtWidth { width, value: Box::new(value) }
            }
            _ => value,
        }
    }

    fn register_arguments(
        &mut self,
        registers: &[NamedReg],
        targets: RegSet,
        live: &[RegSet],
    ) -> Vec<Expr> {
        let body = self.body;
        let index = self.site.index;
        let end = self.site.order.len();
        // The callee reads each argument after the delay slots of the call.
        let mut at_call = body.holding[index].clone();
        (index + 1..=self.site.last).for_each(|slot| body.apply(slot, &mut at_call));
        let mut arguments = Vec::with_capacity(registers.len());
        for arg in registers {
            let passed = convention_register(body.arch, arg);
            let setting = self.last_setting(arg.reg, end).filter(|_| !targets.contains(arg.reg));
            let shown = match setting {
                Some(position) => {
                    let setter = self.site.order[position];
                    match self.only_sets(setter, arg.reg) {
                        Some(value) if self.can_move(position, arg.reg, live) => {
                            self.hidden.insert(setter);
                            self.hide_feeders(arg.reg, position, live);
                            self.at_written_width(setter, arg.reg, value)
                        }
                        // The setting stays, so the argument shows as the
                        // register it names, as `x1` of `x3, x1 = …`, or
                        // as what it holds.
                        _ => {
                            // A write of `dh` sets a part of the argument.
                            let written = self
                                .written_register(setter, arg.reg)
                                .filter(|register| !register.is_high_byte());
                            self.shown.push(setter);
                            body.held_in(&at_call, written.unwrap_or(&passed))
                        }
                    }
                }
                None => body.held_in(&at_call, &passed),
            };
            arguments.push(shown);
        }
        arguments
    }
}

/// The most instructions after a call that [`call_facts`] follows on each
/// path for a read of the result.
const MOST_FOLLOWED: usize = 32;

/// What the binary tells of where the jumps and calls of a function go,
/// which its own code does not.
#[derive(Debug, Default)]
struct KnownFlow {
    /// The jumps through a table of cases. A jump through a register that
    /// no table holds can reach each instruction that no other edge
    /// reaches, as the padding before a loop.
    tables: Vec<JumpTable>,
    /// The addresses of the calls of a function that never returns.
    ending_calls: HashSet<u64>,
    /// The bytes that the callee of each call pops from the stack as it
    /// returns, by the address of the call, where it pops any.
    popped: HashMap<u64, i64>,
    /// The calls whose callee writes no second result register: see
    /// [`calls_keeping_result_high`].
    keeps_high: HashSet<u64>,
}

/// The [`KnownFlow`] of `insns`, which `context` tells.
fn known_flow(arch: &dyn Arch, insns: &[Insn], context: Option<Context<'_>>) -> KnownFlow {
    KnownFlow {
        tables: case_tables(arch, insns, context),
        ending_calls: ending_calls(arch, insns, context),
        popped: popped_by_callees(arch, insns, context),
        keeps_high: calls_keeping_result_high(arch, insns, context),
    }
}

/// The addresses of the calls of `insns` whose callee in `context` writes
/// no second result register, as `x1` of AArch64. The compiler knows this
/// of a function in the same file, and reads after the call what the
/// register held before it, as `leaveblock` of Lua reads `w1` after
/// `removevars`.
pub(crate) fn calls_keeping_result_high(
    arch: &dyn Arch,
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> HashSet<u64> {
    /// How many levels of calls the search reads.
    const DEPTH: usize = 3;
    let Some(context) = context else { return HashSet::new() };
    let Some(convention) = arch.calling_convention(context.abi) else { return HashSet::new() };
    let high = convention.result_high;
    // A function that never reads the register keeps no value there.
    let reads_high = insns.iter().any(|insn| {
        hereticus_il::arch::lift_named(insn).is_some_and(|named| named.lifted.reads.contains(high))
    });
    if !reads_high {
        return HashSet::new();
    }
    insns
        .iter()
        .filter(|insn| {
            let InsnKind::Call { target: Some(target) } = insn.kind else { return false };
            let read = || keeps_register(arch, context, target, high, DEPTH).then_some(());
            let kept = match context.calls {
                Some(calls) => calls.keeps_result_high.get_or_read(target, read),
                None => read(),
            };
            kept.is_some()
        })
        .map(|insn| insn.address)
        .collect()
}

/// Whether the function at `address`, and each function it calls or jumps
/// to, down to `depth` levels, writes `reg` nowhere. Code that `context`
/// does not hold, or that does not lift, can write any register.
fn keeps_register(
    arch: &dyn Arch,
    context: Context<'_>,
    address: u64,
    reg: Reg,
    depth: usize,
) -> bool {
    let Some(function) =
        function_at(context, address).filter(|function| function.address == address)
    else {
        return false;
    };
    let arch = arch_of(arch, context, address);
    let (insns, _) = hereticus_recovery::arch::decode_all(arch, &function.code, address);
    let code = address..address + function.code.len() as u64;
    let keeps_beyond =
        |target: u64| depth > 0 && keeps_register(arch, context, target, reg, depth - 1);
    !insns.is_empty()
        && insns.len() <= MOST_READ_OF_A_CALLEE
        && insns.iter().all(|insn| {
            let writes = hereticus_il::arch::lift_named(insn)
                .is_none_or(|named| named.lifted.writes.contains(reg));
            !writes
                && match insn.kind {
                    InsnKind::Call { target } => target.is_some_and(keeps_beyond),
                    InsnKind::Jump { target } | InsnKind::Branch { target } => {
                        target.is_none_or(|target| code.contains(&target) || keeps_beyond(target))
                            && insn.kind != (InsnKind::Jump { target: None })
                    }
                    InsnKind::Normal | InsnKind::Unknown | InsnKind::Return => true,
                }
        })
}

/// The bytes that the callee of each call of `insns` pops from the stack
/// as it returns, by the address of the call, where `context` holds the
/// code of the callee and each of its returns pops the same number, as
/// `ret 4` of a function of 32-bit x86 that gives back a structure through
/// a pointer it pops. A call that the stack moves past wrongly makes the
/// high IL lose the places of the frame, as in `u32_dedup` of smallvec.
pub(crate) fn popped_by_callees(
    arch: &dyn Arch,
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> HashMap<u64, i64> {
    let Some(context) = context else { return HashMap::new() };
    // Only a convention that passes arguments on the stack pops them.
    let on_stack =
        arch.calling_convention(context.abi).and_then(|convention| convention.stack_arguments);
    if on_stack.is_none() {
        return HashMap::new();
    }
    let pops = |callee: &hereticus_image::Function| -> Option<u16> {
        let arch = arch_of(arch, context, callee.address);
        let (code, _) = hereticus_recovery::arch::decode_all(arch, &callee.code, callee.address);
        let mut returns = code.iter().filter(|insn| insn.kind == InsnKind::Return).map(|insn| {
            let lifted = hereticus_il::arch::lift_named(insn)?.lifted;
            match lifted.operands.as_slice() {
                [Operand::Const(bytes)] => u16::try_from(*bytes).ok(),
                [] => Some(0),
                _ => None,
            }
        });
        let first = returns.next()??;
        returns.all(|other| other == Some(first)).then_some(first).filter(|&bytes| bytes > 0)
    };
    insns
        .iter()
        .filter_map(|insn| {
            let InsnKind::Call { target: Some(target) } = insn.kind else { return None };
            let callee = function_at(context, target).filter(|callee| callee.address == target)?;
            let popped = match context.calls {
                Some(calls) => calls.popped.get_or_read(callee.address, || pops(callee)),
                None => pops(callee),
            }?;
            Some((insn.address, i64::from(popped)))
        })
        .collect()
}

/// The addresses of the calls of `insns` whose callee in `context` never
/// returns: a function of the binary whose code has no way out, or a
/// function of the C library that ends the process or jumps away, as
/// `exit` and `longjmp`.
pub(crate) fn ending_calls(
    arch: &dyn Arch,
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> HashSet<u64> {
    let Some(context) = context else { return HashSet::new() };
    let local = |insn: &Insn| match (insn.kind, context.calls) {
        (InsnKind::Call { target: Some(target) }, Some(calls)) => function_at(context, target)
            .is_some_and(|callee| calls.never_return.contains(&callee.address)),
        _ => false,
    };
    let mut ending: HashSet<u64> =
        insns.iter().filter(|insn| local(insn)).map(|insn| insn.address).collect();
    for (index, target) in arch.call_targets(insns) {
        let insn = &insns[index];
        if insn.kind.is_call()
            && let Some(name) = target.and_then(|target| context.callee_of(arch, target))
            && NO_RETURN.contains(&name.as_str())
        {
            ending.insert(insn.address);
        }
    }
    ending
}

/// Each jump of `insns` into a table of branches, as the A32 `addls pc, pc,
/// r0, lsl #2`, with the branches it can go to. `pc` reads two instructions
/// ahead, so case 0 is the second instruction after the jump, and the first
/// is the branch to the default case.
fn tables_of_branches<'a>(
    insns: &'a [Insn],
    lifts: &'a [Option<Named>],
) -> impl Iterator<Item = (usize, core::ops::Range<usize>)> + 'a {
    let is_jump = |insn: &Insn| match insn.kind {
        InsnKind::Jump { target: Some(_) } => true,
        InsnKind::Normal
        | InsnKind::Unknown
        | InsnKind::Jump { .. }
        | InsnKind::Branch { .. }
        | InsnKind::Call { .. }
        | InsnKind::Return => false,
    };
    lifts.iter().enumerate().filter_map(move |(index, named)| {
        let lifted = &named.as_ref()?.lifted;
        let moves = lifted.op == Op::Add
            && lifted
                .operands
                .iter()
                .take(2)
                .eq(&[Operand::Reg(Reg::ProgramCounter), Operand::Reg(Reg::ProgramCounter)]);
        if !moves || !is_jump(insns.get(index + 1)?) {
            return None;
        }
        let first = index + 2;
        let count = insns[first..].iter().take_while(|insn| is_jump(insn)).count();
        Some((index, first..first + count))
    })
}

/// The addresses of the calls of `insns` that `lines`, the line of each,
/// name as calls of a function of the C library that never returns, as
/// `call exit` through a register that code loads from the global offset
/// table.
fn calls_named_to_end(insns: &[Insn], lines: &[Line]) -> Vec<u64> {
    let ends = insns.iter().zip(lines).filter(|(_, line)| calls_to_end(line));
    ends.map(|(insn, _)| insn.address).collect()
}

/// Whether `line` is a call, on no condition, of a function of the C library
/// that never returns.
pub(crate) fn calls_to_end(line: &Line) -> bool {
    let Line::Statements(statements) = line else { return false };
    let callee = match statements.as_slice() {
        [Statement::CallRegisters(callee) | Statement::Call { callee, .. }] => callee,
        _ => return false,
    };
    matches!(callee, Expr::Name(name) if NO_RETURN.contains(&name.as_str()))
}

/// The bytes of each table of cases of `insns`, by the address of its
/// first, where `context` gives the memory that holds them.
pub(crate) fn case_table_bytes(
    arch: &dyn Arch,
    insns: &[Insn],
    context: Option<Context<'_>>,
) -> Vec<(u64, Vec<u8>)> {
    let Some(context) = context else { return Vec::new() };
    let regions = context.links.regions();
    let memory = hereticus_recovery::arch::Memory::new(&regions);
    case_tables(arch, insns, Some(context))
        .into_iter()
        .filter_map(|table| {
            let length = usize::try_from(table.words.end.checked_sub(table.words.start)?).ok()?;
            Some((table.words.start, memory.bytes(table.words.start, length)?.to_vec()))
        })
        .collect()
}

/// The jumps through a table of cases in `insns`, where `context` gives the
/// memory that holds the tables.
fn case_tables(arch: &dyn Arch, insns: &[Insn], context: Option<Context<'_>>) -> Vec<JumpTable> {
    let (Some(context), Some(first), Some(last)) = (context, insns.first(), insns.last()) else {
        return Vec::new();
    };
    if !insns.iter().any(|insn| match insn.kind {
        InsnKind::Jump { target: None } => true,
        InsnKind::Normal
        | InsnKind::Unknown
        | InsnKind::Jump { .. }
        | InsnKind::Branch { .. }
        | InsnKind::Call { .. }
        | InsnKind::Return => false,
    }) {
        return Vec::new();
    }
    let regions = context.links.regions();
    let memory = hereticus_recovery::arch::Memory::new(&regions);
    let code = first.address..last.address + last.bytes_len as u64;
    arch.jump_tables(&memory, code, insns)
}

/// Whether code of `insns`, which fills `code`, never returns: it holds no
/// return, and no jump out of `code` or through a register.
fn never_returns(insns: &[Insn], code: core::ops::Range<u64>) -> bool {
    insns.iter().all(|insn| match insn.kind {
        InsnKind::Return | InsnKind::Jump { target: None } => false,
        InsnKind::Jump { target: Some(target) } => code.contains(&target),
        InsnKind::Normal | InsnKind::Unknown | InsnKind::Branch { .. } | InsnKind::Call { .. } => {
            true
        }
    })
}

/// What the direct calls of `binary` tell of their callees.
///
/// A function gives back no result where on each path after each call,
/// the code writes the result register before it reads it, within
/// [`MOST_FOLLOWED`] instructions. A return after the call reads it, as
/// the caller can give it back, and so does a path that runs longer. A
/// function whose address the code forms, as a callback, can give a result
/// to a call through a pointer, so it is none of these, and nor is one
/// that the binary exports, or that no call reaches.
///
/// The fewest arguments that each callee takes are the fewest that a call
/// of it sets, by [`arguments_set`], of the calls that set any.
pub fn call_facts(binary: &hereticus_image::Binary) -> hereticus_image::CallFacts {
    let addresses: HashSet<u64> =
        binary.functions.iter().map(|function| function.address).collect();
    let regions = binary.links.regions();
    let memory = hereticus_recovery::arch::Memory::new(&regions);
    let arch = binary.isa.arch();
    let width = match arch.pointer_width() {
        8 => hereticus_image::links::Width::Bits64,
        _ => hereticus_image::links::Width::Bits32,
    };
    let order = match arch.data_order() {
        hereticus_il::arch::ByteOrder::Little => hereticus_image::links::ByteOrder::Little,
        hereticus_il::arch::ByteOrder::Big => hereticus_image::links::ByteOrder::Big,
    };
    let word_at = |address: u64| binary.links.word_at(address, width, order);
    let naming = Context {
        links: &binary.links,
        space: &binary.addresses,
        functions: &binary.functions,
        paired: None,
        abi: binary.abi,
        calls: None,
    };
    // Each function reads apart from the others, so they read on every
    // core: one at a time, the facts of an iPhone kernelcache took 5 s.
    let read_all = || -> Vec<FunctionCalls> {
        facts_threads().install(|| {
            binary
                .functions
                .par_iter()
                .filter_map(|function| {
                    calls_of_function(binary, function, &addresses, &memory, &word_at, naming)
                })
                .collect()
        })
    };
    // A thread outside each pool waits for the work and takes up nothing
    // else, and so does the thread that joins it: see [`facts_threads`].
    let of_each = std::thread::scope(|scope| {
        scope.spawn(read_all).join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    });
    let mut fewest_set: HashMap<String, usize> = HashMap::new();
    let mut read: HashSet<u64> = HashSet::new();
    let mut called: HashSet<u64> = HashSet::new();
    // The slots of the global offset table that calls go through, which
    // hold the address of a callee but make it no callback.
    let mut call_slots: HashSet<u64> = HashSet::new();
    // Each tail call, by the function that makes it and its callee.
    let mut tail_calls: Vec<(u64, u64)> = Vec::new();
    let mut never_return: HashSet<u64> = HashSet::new();
    for one in of_each {
        for (name, set) in one.fewest_set {
            let fewest = fewest_set.entry(name).or_insert(set);
            *fewest = (*fewest).min(set);
        }
        read.extend(one.read);
        called.extend(one.called);
        call_slots.extend(one.call_slots);
        tail_calls.extend(one.tail_calls);
        never_return.extend(one.never_returns);
    }
    // A function whose address the data holds, as a table of callbacks
    // does, can give a result to a call through a pointer.
    read.extend(
        binary
            .links
            .words(width, order)
            .filter(|(address, _)| !call_slots.contains(address))
            .filter_map(|(_, value)| function_at_address(&addresses, value)),
    );
    // Code of another binary can call an exported function, and read its
    // result.
    read.extend(binary.exported.iter().copied());
    // A tail call gives the result on to the caller of its caller, which
    // reads it unless that caller gives back nothing in turn.
    loop {
        let unread: HashSet<u64> = called.difference(&read).copied().collect();
        let before = read.len();
        for &(caller, callee) in &tail_calls {
            if !unread.contains(&caller) {
                read.insert(callee);
            }
        }
        if read.len() == before {
            return hereticus_image::CallFacts {
                unread_results: unread,
                fewest_set,
                arities: hereticus_image::ArityCache::default(),
                callee_arities: hereticus_image::ArityCache::default(),
                popped: hereticus_image::ArityCache::default(),
                keeps_result_high: hereticus_image::ArityCache::default(),
                by_label: labels_of(&binary.functions),
                never_return,
                mixed: binary.isa.other_set().map(|other| hereticus_image::MixedSets {
                    isa: binary.isa,
                    other,
                    other_set: binary.other_set.clone(),
                }),
            };
        }
    }
}

/// The threads that read the calls of a binary for [`call_facts`].
///
/// A binary keeps its facts in a `OnceLock`, which the high IL fills where
/// it first needs them, often on a thread of the global pool. While a
/// thread of a pool waits for parallel work, even in another pool, it
/// takes up other work of its own pool, as the high IL of another function,
/// which waits for the same `OnceLock` on the same thread: the two never
/// end. And the threads of the global pool can all wait for that
/// `OnceLock`, with none left for the work. So the work runs on threads of
/// its own, for a thread outside each pool, which waits and takes up
/// nothing.
fn facts_threads() -> &'static rayon::ThreadPool {
    static THREADS: std::sync::OnceLock<rayon::ThreadPool> = std::sync::OnceLock::new();
    THREADS.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .thread_name(|index| format!("call-facts-{index}"))
            .build()
            .expect("the threads start")
    })
}

/// What the calls of one function tell of their callees, for
/// [`call_facts`] to join with the others.
#[derive(Default)]
struct FunctionCalls {
    fewest_set: Vec<(String, usize)>,
    read: Vec<u64>,
    called: Vec<u64>,
    call_slots: Vec<u64>,
    tail_calls: Vec<(u64, u64)>,
    never_returns: Option<u64>,
}

/// The calls of `function` of `binary`, as [`call_facts`] reads them.
fn calls_of_function(
    binary: &hereticus_image::Binary,
    function: &hereticus_image::Function,
    addresses: &HashSet<u64>,
    memory: &hereticus_recovery::arch::Memory<'_>,
    word_at: &(impl Fn(u64) -> Option<u64> + Sync),
    naming: Context<'_>,
) -> Option<FunctionCalls> {
    let arch = binary.isa_of(function).arch();
    let convention = arch.calling_convention(binary.abi)?;
    let (insns, _) = hereticus_recovery::arch::decode_all(arch, &function.code, function.address);
    if insns.is_empty() {
        return None;
    }
    let mut one = FunctionCalls::default();
    if never_returns(&insns, function.address..function.address + function.code.len() as u64) {
        one.never_returns = Some(function.address);
    }
    // A formed address of a function makes it a callback.
    let formed = arch.formed_addresses(&function.code, &insns, &binary.addresses, memory);
    one.read.extend(formed.iter().flatten().filter(|address| addresses.contains(address)));
    let mut loads_of_slot: HashMap<u64, usize> = HashMap::new();
    for &slot in formed.iter().flatten() {
        *loads_of_slot.entry(slot).or_default() += 1;
    }
    let mut calls_through_slot: HashMap<u64, usize> = HashMap::new();
    let next = successors(&insns, |insn| arch.delay_slots(insn));
    let lifts: Vec<Option<Lifted>> = insns
        .iter()
        .map(|insn| hereticus_il::arch::lift_named(insn).map(|named| named.lifted))
        .collect();
    let entries = entries_of(&next);
    let result = convention.result.reg;
    // A call that passes the result on, as `f(g())` on AArch64, reads it.
    let takes_result = convention.arguments.iter().any(|arg| arg.reg == result)
        || convention.stack_arguments.is_some();
    let next_call = if takes_result { NextCall::TakesResult } else { NextCall::IgnoresResult };
    for (index, target) in arch.call_targets(&insns) {
        use hereticus_recovery::arch::CallTarget;
        let is_call = insns[index].kind.is_call();
        let name = binary
            .links
            .site_name_in(
                insns[index].address,
                insns[index].address + insns[index].bytes_len as u64,
            )
            .map(str::to_string)
            .or_else(|| naming.callee_of(arch, target?));
        if let Some(name) = name.filter(|_| is_call && convention.stack_arguments.is_none()) {
            let calls = Calls { insns: &insns, next: &next, entries: &entries, lifts: &lifts };
            let set = calls.arguments_set(index, arch, convention);
            if set > 0 {
                one.fewest_set.push((name, set));
            }
        }
        let target = match target {
            Some(CallTarget::Address(address)) => Some(address),
            // MIPS PIC calls through a slot of the global offset table,
            // or adds an offset to the page a slot holds.
            Some(CallTarget::Slot(slot)) => {
                one.call_slots.push(slot);
                *calls_through_slot.entry(slot).or_default() += 1;
                word_at(slot)
            }
            Some(CallTarget::PageOffset { slot, offset }) => {
                word_at(slot).and_then(|page| page.checked_add(offset))
            }
            None => None,
        };
        let Some(target) = target.and_then(|target| function_at_address(addresses, target)) else {
            continue;
        };
        one.called.push(target);
        // A jump out of the function is a tail call: the caller gives
        // back what the callee gives back, which the fixpoint of
        // `call_facts` weighs.
        if insns[index].kind.is_jump() {
            one.tail_calls.push((function.address, target));
            continue;
        }
        let last = (index + arch.delay_slots(&insns[index])).min(insns.len() - 1);
        if result_read_after(&insns, &next, &lifts, last, result, next_call) {
            one.read.push(target);
        }
    }
    // A slot that the code loads more often than it calls through it
    // gives the address of its function to some other use, as a
    // callback.
    for (slot, loads) in loads_of_slot {
        let calls = calls_through_slot.get(&slot).copied().unwrap_or(0);
        if calls > 0
            && loads > calls
            && let Some(callee) =
                word_at(slot).and_then(|word| function_at_address(addresses, word))
        {
            one.read.push(callee);
        }
    }
    Some(one)
}

/// What the call of the IL `line` goes to, as `x3` of `call x3`, also
/// where it runs on a condition, as `if (ne) call x3`.
fn called(line: &Line) -> Option<&Expr> {
    let Line::Statements(statements) = line else { return None };
    let statements = match statements.as_slice() {
        [Statement::Conditional { body, .. }] => body.as_slice(),
        statements => statements,
    };
    match statements {
        [Statement::CallRegisters(target)] => Some(target),
        _ => None,
    }
}

/// The function of `addresses` that a pointer `value` to code names: the
/// address itself, or with bit 0 clear, which a pointer sets for a T32 or a
/// MIPS16e function.
fn function_at_address(addresses: &HashSet<u64>, value: u64) -> Option<u64> {
    [value, value & !1].into_iter().find(|address| addresses.contains(address))
}

/// How many paths lead into each instruction of a function, by its
/// successors `next`.
fn entries_of(next: &[Vec<usize>]) -> Vec<usize> {
    let mut entries = vec![0; next.len()];
    for &successor in next.iter().flatten() {
        entries[successor] += 1;
    }
    entries
}

/// The code of one function, as [`call_facts`] reads its calls.
struct Calls<'a> {
    insns: &'a [Insn],
    next: &'a [Vec<usize>],
    entries: &'a [usize],
    lifts: &'a [Option<Lifted>],
}

impl Calls<'_> {
    /// How many argument registers the code right before the call at
    /// `index` sets for it: the last that the straight code before the
    /// call, and its delay slots, write and then read only to test or copy
    /// it. The call can change each argument register, so the code sets
    /// one only to pass it.
    fn arguments_set(&self, index: usize, arch: &dyn Arch, convention: CallingConvention) -> usize {
        let (insns, lifts) = (self.insns, self.lifts);
        // A delay slot runs before its call, which can change what the
        // slot sets. No architecture has more than one.
        let slots_of_call = |at: usize| {
            at > 0 && insns[at - 1].kind.is_call() && arch.delay_slots(&insns[at - 1]) > 0
        };
        let mut start = index;
        while start > 0
            && index - start < MOST_LOOKED_BACK
            && self.entries[start] == 1
            && self.next[start - 1] == [start]
            && lifts[start - 1].is_some()
            && !insns[start - 1].kind.is_call()
            && !slots_of_call(start - 1)
        {
            start -= 1;
        }
        let last = (index + arch.delay_slots(&insns[index])).min(insns.len() - 1);
        let order: Vec<&Lifted> =
            (start..index).chain(index + 1..=last).filter_map(|at| lifts[at].as_ref()).collect();
        let passed = |reg: Reg| {
            let Some(written) = order.iter().rposition(|lifted| lifted.writes.contains(reg)) else {
                return false;
            };
            order[written + 1..].iter().all(|later| {
                let is_test = later.memory.is_none()
                    && later.writes.difference(RegSet::from_iter([Reg::Flags])).is_empty();
                let copies = copy_of(&(*later).clone().canonical())
                    .is_some_and(|(dest, source)| source == reg && dest != reg);
                !later.reads.contains(reg) || is_test || copies
            })
        };
        convention.arguments.iter().rposition(|arg| passed(arg.reg)).map_or(0, |at| at + 1)
    }
}

/// What the next call does with the result of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NextCall {
    /// It can read the result as an argument, as in `f(g())`.
    TakesResult,
    IgnoresResult,
}

/// Whether code after instruction `last` reads `result` before it writes
/// it, on some path, as [`call_facts`] follows the paths.
fn result_read_after(
    insns: &[Insn],
    next: &[Vec<usize>],
    lifts: &[Option<Lifted>],
    last: usize,
    result: Reg,
    next_call: NextCall,
) -> bool {
    let mut work: Vec<(usize, usize)> = next[last].iter().map(|&at| (at, 0)).collect();
    let mut seen: HashSet<usize> = HashSet::new();
    while let Some((at, steps)) = work.pop() {
        if steps >= MOST_FOLLOWED {
            return true;
        }
        if !seen.insert(at) {
            continue;
        }
        let Some(lifted) = &lifts[at] else { return true };
        match insns[at].kind {
            InsnKind::Return | InsnKind::Unknown => return true,
            InsnKind::Jump { .. } if next[at].is_empty() => return true,
            InsnKind::Call { .. } => match next_call {
                NextCall::TakesResult => return true,
                NextCall::IgnoresResult => continue,
            },
            InsnKind::Normal | InsnKind::Jump { .. } | InsnKind::Branch { .. } => {}
        }
        if lifted.reads.contains(result) {
            return true;
        }
        if lifted.writes.contains(result) {
            continue;
        }
        if next[at].is_empty() {
            return true;
        }
        work.extend(next[at].iter().map(|&successor| (successor, steps + 1)));
    }
    false
}

/// How many arguments the callee `name` reads: by its prototype, where the
/// table of [`arity`] holds it, or else by its code, where `context` holds
/// a function of that name.
fn arity_of(
    arch: &dyn Arch,
    convention: CallingConvention,
    context: Option<Context<'_>>,
    name: &str,
) -> Option<Takes> {
    if let Some(arity) = arity::known(name) {
        return Some(arity.into());
    }
    let context = context?;
    let function = function_named(context, name)?;
    let read = || {
        let arch = arch_of(arch, context, function.address);
        let takes = arity_of_code_in(
            arch,
            convention,
            &function.code,
            function.address,
            Some(context),
            CALLEE_DEPTH,
        )?;
        Some(takes.into_parts())
    };
    // Each function that calls the callee reads its code again otherwise,
    // which took most of the time of the high IL of a kernel.
    let parts = match context.calls {
        Some(calls) => calls.callee_arities.get_or_read(function.address, read),
        None => read(),
    }?;
    Some(Takes::of_parts(parts))
}

/// The instruction set of the function at `address`: that of the binary,
/// as `arch` reads it, or the other where the binary mixes two, as A32
/// code calls T32 functions in a library of both.
fn arch_of<'a>(arch: &'a dyn Arch, context: Context<'_>, address: u64) -> &'a dyn Arch {
    match context.calls.and_then(|calls| calls.isa_at(address)) {
        Some(isa) => isa.arch(),
        None => arch,
    }
}

/// How many levels of calls [`arity_of_code_in`] reads into: the code of a
/// callee, and the code of each function it calls.
const CALLEE_DEPTH: usize = 1;

/// The function of `context` that starts at `address`.
fn function_at(context: Context<'_>, address: u64) -> Option<&hereticus_image::Function> {
    let functions = context.functions;
    let at = functions.partition_point(|function| function.address < address);
    functions.get(at).filter(|function| function.address == address)
}

/// The function that the view names `name`, by its label or the label of
/// its pair.
fn function_named<'a>(context: Context<'a>, name: &str) -> Option<&'a hereticus_image::Function> {
    let Some(calls) = context.calls else { return function_named_by_search(context, name) };
    let paired = context.paired;
    // A function with a label from its pair no longer goes by its own.
    let own = calls
        .by_label
        .get(name)
        .into_iter()
        .flatten()
        .copied()
        .find(|&address| paired.is_none_or(|paired| paired.of(address).is_none()));
    let from_pair = paired.and_then(|paired| paired.by_label.get(name)?.first().copied());
    // The functions are in the order of their addresses, one at each, so
    // the lowest address is the first function that a search finds.
    let address = own.into_iter().chain(from_pair).min()?;
    function_at(context, address)
}

/// [`function_named`] where the binary has no facts of its calls: the first
/// function whose label is `name`.
fn function_named_by_search<'a>(
    context: Context<'a>,
    name: &str,
) -> Option<&'a hereticus_image::Function> {
    let label = |function: &hereticus_image::Function| {
        let paired = context.paired.and_then(|paired| paired.of(function.address));
        paired.cloned().unwrap_or_else(|| function.label())
    };
    context.functions.iter().find(|function| label(function) == name)
}

/// The addresses of `functions` by their own label, each list from the
/// lowest, as [`hereticus_image::CallFacts::by_label`] holds them.
fn labels_of(functions: &[hereticus_image::Function]) -> HashMap<String, Vec<u64>> {
    let mut by_label: HashMap<String, Vec<u64>> = HashMap::new();
    for function in functions {
        by_label.entry(function.label()).or_default().push(function.address);
    }
    by_label
}

/// The fewest arguments that a call of the callee `name` sets, of the
/// calls of it in the binary that set any, by [`call_facts`].
fn fewest_set(context: Option<Context<'_>>, name: &str) -> Option<usize> {
    let context = context?;
    // The facts name a function by its own label, where the view can name
    // it by the label of its pair.
    let own = function_named(context, name).map(hereticus_image::Function::label);
    context.calls?.fewest_set.get(own.as_deref().unwrap_or(name)).copied()
}

/// How many arguments the function of `code`, at `address`, reads before it
/// writes them. A function that jumps out to another reads at least as
/// many as it reads itself, as the other can read more.
#[cfg(test)]
fn arity_of_code(
    arch: &dyn Arch,
    convention: CallingConvention,
    code: &[u8],
    address: u64,
) -> Option<Takes> {
    arity_of_code_in(arch, convention, code, address, None, 0)
}

/// [`arity_of_code`], where each call of the code takes the arguments
/// that its callee in `context` reads, down to `depth` levels of calls. A
/// call whose callee says nothing passes each argument register that the
/// code sets before it, and a register that the code keeps over the call,
/// as GCC keeps one over a call to a function of the same file, looks like
/// one it passes.
fn arity_of_code_in(
    arch: &dyn Arch,
    convention: CallingConvention,
    code: &[u8],
    address: u64,
    context: Option<Context<'_>>,
    depth: usize,
) -> Option<Takes> {
    let (insns, _) = hereticus_recovery::arch::decode_all(arch, code, address);
    if insns.is_empty() || insns.len() > MOST_READ_OF_A_CALLEE {
        return None;
    }
    let printed = instruction_trees(arch, code, &insns, None);
    let lifts = insns.iter().map(hereticus_il::arch::lift_named).collect();
    let known = known_flow(arch, &insns, context);
    let mut body = Body::new(arch, convention, &insns, &printed, lifts, &known);
    body.unknown = Unknown::ReadsNothing;
    // A register that only a return reads is no argument, as the result
    // register of a function that gives nothing back is not.
    body.returns = Returns::Nothing;
    let folds = folds(arch, &insns);
    let mut sites: Vec<CallSite> = (0..insns.len())
        .filter_map(|index| body.call_site(index, &printed, &printed, &folds))
        .collect();
    if let Some(context) = context.filter(|_| depth > 0) {
        let most = match convention.stack_arguments {
            Some(_) => MOST_STACK_ARGUMENTS,
            None => convention.arguments.len(),
        };
        for site in &mut sites {
            let InsnKind::Call { target: Some(target) } = insns[site.index].kind else { continue };
            let Some(callee) = function_at(context, target) else { continue };
            let takes = arity::known(&callee.name)
                .map(Takes::from)
                .or_else(|| takes_by_code(arch, convention, callee, context, depth - 1));
            if let Some(Takes { arity: Arity::AtLeast(count), .. }) = takes {
                site.fewest_read = Some(count);
            }
            // A callee that reads an exact count of arguments reads no more
            // than that, which bounds the guess. A guess of the callee
            // itself can be too high, so it raises no count.
            if let Some(Takes { arity: Arity::Exact(count), in_registers }) = takes
                && count.min(most) <= site.count
            {
                site.count = count.min(most);
                site.counted = Counted::ByCallee;
                site.in_registers = in_registers;
            }
        }
    }
    // A jump to a function that takes its first arguments in registers
    // passes them on, as `freeexp` of Lua for i686 passes `eax` to
    // `freereg`, which it does not read itself.
    if let Some(context) = context.filter(|_| depth > 0 && convention.stack_arguments.is_some()) {
        for (index, insn) in insns.iter().enumerate() {
            let InsnKind::Jump { target: Some(target) } = insn.kind else { continue };
            if body.next[index].is_empty()
                && let Some(callee) =
                    function_at(context, target).filter(|callee| callee.address == target)
                && let Some(takes) = takes_by_code(arch, convention, callee, context, depth - 1)
            {
                let registers = takes.in_registers.registers().iter().map(|arg| arg.reg);
                body.jump_reads.insert(index, registers.collect());
            }
        }
    }
    let live = body.live_in(&sites);
    let read = *live.first()?;
    let count = convention
        .arguments
        .iter()
        .rposition(|arg| read.contains(arg.reg) && !body.entry_only_saved(arg.reg, &sites))
        .map_or(0, |position| position + 1);
    // An ABI that passes the arguments on the stack: the callee reads them
    // from the places above the stack pointer at its entry.
    if let Some(stack) = convention.stack_arguments {
        let read = (0..insns.len())
            .filter_map(|index| {
                let lifted = body.canonical(index)?;
                if lifted.memory?.kind == AccessKind::Store {
                    return None;
                }
                Some(body.stack_addresses(index, lifted, &body.holding[index]))
            })
            .flatten()
            .filter(|&at| at >= stack.first && (at - stack.first) % stack.width == 0)
            .map(|at| ((at - stack.first) / stack.width) as usize + 1)
            .max()
            .unwrap_or(0)
            .min(MOST_STACK_ARGUMENTS);
        let jumps_out =
            insns.iter().zip(&body.next).any(|(insn, next)| insn.kind.is_jump() && next.is_empty());
        // GCC and LLVM can pass the first arguments of a local function in
        // registers: the callee reads them before it writes them.
        let at_entry = live.first().copied().unwrap_or(RegSet::EMPTY);
        let in_registers = LocalRegisters::of_reads(|reg| {
            at_entry.contains(reg) && !body.entry_only_makes_room(reg, &sites)
        });
        let arity = if jumps_out { Arity::AtLeast(read) } else { Arity::Exact(read) };
        return Some(Takes { arity, in_registers });
    }
    if let Some(fixed) = body.variadic_from() {
        return Some(Arity::AtLeast(fixed).into());
    }
    let jumps_out =
        insns.iter().zip(&body.next).any(|(insn, next)| insn.kind.is_jump() && next.is_empty());
    Some(if jumps_out { Arity::AtLeast(count) } else { Arity::Exact(count) }.into())
}

/// What the code of `callee` takes, by [`arity_of_code_in`]. The facts of
/// the binary keep it, so that each function is read once.
fn takes_by_code(
    arch: &dyn Arch,
    convention: CallingConvention,
    callee: &hereticus_image::Function,
    context: Context<'_>,
    depth: usize,
) -> Option<Takes> {
    let read = || {
        let arch = arch_of(arch, context, callee.address);
        let takes =
            arity_of_code_in(arch, convention, &callee.code, callee.address, Some(context), depth)?;
        Some(takes.into_parts())
    };
    let parts = match context.calls {
        Some(calls) => calls.arities.get_or_read(callee.address, read),
        None => read(),
    }?;
    Some(Takes::of_parts(parts))
}

impl Block<'_, '_> {
    /// Whether one of the instructions `later` stores where instruction
    /// `setter` loads from, other than the place of the argument `place`
    /// that it sets: on the stack, the same place, and off it, any store
    /// whose place the high IL does not know.
    fn stored_over(&self, setter: usize, later: &[usize], place: i64) -> bool {
        let body = self.body;
        let lifted = self.lifted(setter);
        let loads =
            |lifted: &Lifted| lifted.memory.is_some_and(|access| access.kind != AccessKind::Store);
        if !loads(lifted) {
            return false;
        }
        // The place that the memory operand names: a push names the place
        // it loads, and stores to the argument by the stack pointer alone.
        let holding = &body.holding[setter];
        let read: Vec<i64> = lifted
            .operands
            .iter()
            .filter_map(|operand| match *operand {
                Operand::Memory { base: Some(base), offset, index: None, update: Update::None } => {
                    match holding.reg(base) {
                        Some(&Held::Stack(at)) => Some(at + displacement(offset)),
                        _ => None,
                    }
                }
                Operand::Reg(_)
                | Operand::Zero
                | Operand::Const(_)
                | Operand::Shifted { .. }
                | Operand::Memory { .. }
                | Operand::Target(_)
                | Operand::RegisterList(_)
                | Operand::Other => None,
            })
            .filter(|&at| at != place)
            .collect();
        later.iter().any(|&at| {
            let lifted = self.lifted(at);
            if lifted.memory.is_none_or(|access| access.kind == AccessKind::Load) {
                return false;
            }
            let written = body.stack_addresses(at, lifted, &body.holding[at]);
            match read.is_empty() {
                true => written.is_empty(),
                false => written.iter().any(|written| read.contains(written)),
            }
        })
    }

    /// The arguments of a call that the ABI passes on the stack: each the
    /// value the code before the call stores where the argument sits, which
    /// folds into the call, or else the place, by its name.
    fn stack_arguments(&mut self) -> Vec<Expr> {
        let body = self.body;
        let index = self.site.index;
        let Some(stack) = body.convention.stack_arguments else { return Vec::new() };
        let Some(at_call) = body.stack_at(index) else { return Vec::new() };
        let before: Vec<usize> = self.site.order.iter().copied().filter(|&at| at < index).collect();
        (0..self.site.count)
            .map(|argument| {
                let place = at_call + argument as i64 * stack.width;
                let setting = before.iter().rposition(|&at| {
                    body.stack_argument_of(at, at_call).is_some_and(|(set, _)| set == argument)
                });
                let named = || body.place_at(place).value();
                let Some(position) = setting else { return named() };
                let setter = before[position];
                let Some((_, value)) = body.stack_argument_of(setter, at_call) else {
                    return named();
                };
                // The value folds where nothing after its store changes a
                // register it reads.
                let lifted = self.lifted(setter);
                let inputs = lifted.reads.difference(RegSet::from_iter([body.convention.stack]));
                let changed = before[position + 1..].iter().any(|&later| {
                    self.lifted(later)
                        .writes
                        .iter()
                        .any(|written| inputs.contains(written) && written != body.convention.stack)
                });
                // A value loaded from memory folds where nothing after its
                // load stores there, as `mov [esp + 0xc], eax` after `push
                // dword [esp + 4]` in `XMLPrinter::Print` of tinyxml2 writes
                // the place the push read.
                let stored_over = self.stored_over(setter, &before[position + 1..], place);
                // A place the code loads from again holds a value of its
                // own, as GCC keeps locals right above the arguments on
                // 32-bit x86, and so does a place that a later call passes
                // again: its store stays.
                let read_again =
                    body.loaded_places.contains(&place) || self.passed_again.contains(&place);
                if changed || stored_over || read_again {
                    return named();
                }
                self.hidden.insert(setter);
                self.passed.push(place);
                value
            })
            .collect()
    }
}

/// Whether some path of `next` reaches each instruction of `insns` after a
/// call returns, past the delay slots of the call.
fn after_calls<DelaySlots: Fn(&Insn) -> usize>(
    insns: &[Insn],
    next: &[Vec<usize>],
    delay_slots: DelaySlots,
) -> Vec<bool> {
    let mut reached = vec![false; insns.len()];
    let mut work: Vec<usize> = insns
        .iter()
        .enumerate()
        .filter(|(_, insn)| insn.kind.is_call())
        .filter_map(|(index, insn)| next.get(index + delay_slots(insn)))
        .flatten()
        .copied()
        .collect();
    while let Some(index) = work.pop() {
        if !core::mem::replace(&mut reached[index], true) {
            work.extend(next[index].iter().filter(|&&successor| !reached[successor]));
        }
    }
    reached
}

/// Where `lifted` adds a constant to a register that holds a place on the
/// stack, or copies one, the register it writes, the register it reads,
/// and the place it then holds.
fn stack_arithmetic(lifted: &Lifted, holding: &Holding) -> Option<(Reg, Reg, i64)> {
    let (dest, source, value) = match (lifted.op, lifted.operands.as_slice()) {
        (
            Op::Add | Op::Subtract,
            [Operand::Reg(dest), Operand::Reg(source), Operand::Const(value)],
        )
        | (Op::Add, [Operand::Reg(dest), Operand::Const(value), Operand::Reg(source)]) => {
            (*dest, *source, signed(*value))
        }
        // An x86 `lea` forms the address of a place.
        (
            Op::Add,
            [
                Operand::Reg(dest),
                Operand::Memory { base: Some(source), offset, index: None, update: Update::None },
            ],
        ) => (*dest, *source, displacement(*offset)),
        _ => {
            let (dest, source) = copy_of(lifted)?;
            (dest, source, 0)
        }
    };
    let Held::Stack(at) = *holding.reg(source)? else { return None };
    Some((dest, source, if lifted.op == Op::Subtract { at - value } else { at + value }))
}

/// Where `lifted` copies one register to another, the register it writes
/// and the one it reads. AArch64 lifts `mov x29, sp` and `mov x19, x0`
/// with a zero operand.
fn copy_of(lifted: &Lifted) -> Option<(Reg, Reg)> {
    let zero = |operand: &Operand| match operand {
        Operand::Zero | Operand::Const(0) => true,
        Operand::Reg(_)
        | Operand::Const(_)
        | Operand::Shifted { .. }
        | Operand::Memory { .. }
        | Operand::Target(_)
        | Operand::RegisterList(_)
        | Operand::Other => false,
    };
    match (lifted.op, lifted.operands.as_slice()) {
        (Op::Move, [Operand::Reg(dest), Operand::Reg(source)]) => Some((*dest, *source)),
        (Op::Move, [Operand::Reg(dest), Operand::Reg(source), other])
        | (Op::Move, [Operand::Reg(dest), other, Operand::Reg(source)])
            if zero(other) =>
        {
            Some((*dest, *source))
        }
        _ => None,
    }
}

/// The function whose address the IL statement `line` loads from a slot of
/// the global offset table, as `strcmp` of `x26 = load.64 [@strcmp]`.
fn loaded_function(line: &Line) -> Option<&str> {
    let Line::Statements(statements) = line else { return None };
    let statement = match statements.as_slice() {
        [Statement::Conditional { body, .. }] => body.as_slice(),
        statements => statements,
    };
    let [Statement::Assign { value: Expr::Load { signed, address, .. }, .. }] = statement else {
        return None;
    };
    let Expr::Slot(name) = &**address else { return None };
    let is_name = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@'));
    (is_name && *signed == crate::tree::Signedness::Unsigned).then_some(name)
}

/// What the operands of `lifts` and `convention` call each register, in the
/// order of the names.
fn registers_named(
    lifts: &[Option<Named>],
    arch: &dyn Arch,
    convention: CallingConvention,
) -> HashMap<Reg, Vec<Register>> {
    let mut registers: HashSet<Register> = convention
        .arguments
        .iter()
        .chain([&convention.result])
        .map(|arg| convention_register(arch, arg))
        .collect();
    for named in lifts.iter().flatten() {
        for (operand, tree) in named.lifted.operands.iter().zip(&named.trees) {
            let is_read = |reg: Reg| match *operand {
                // An extended register, as `w1 sxtw 4`, is no name of its
                // register, so a read of it shows as the code has it.
                Operand::Reg(read) => matches!(tree, Expr::Register(_)) && read == reg,
                Operand::Shifted { reg: read, .. } => read == reg,
                Operand::Memory { base, index, .. } => {
                    [base, index.map(|(index, _)| index)].contains(&Some(reg))
                }
                // The registers of a `push`.
                Operand::RegisterList(list) => list.iter().any(|read| read == reg),
                Operand::Zero | Operand::Const(_) | Operand::Target(_) | Operand::Other => false,
            };
            let found = core::cell::RefCell::new(&mut registers);
            tree.any(&|part| {
                if let Expr::Register(register) = part
                    && register.reg().is_some_and(is_read)
                    && !found.borrow().contains(register)
                {
                    found.borrow_mut().insert(register.clone());
                }
                false
            });
        }
    }
    let mut by_reg: HashMap<Reg, Vec<Register>> = HashMap::new();
    for register in registers {
        if let Some(reg) = register.reg() {
            by_reg.entry(reg).or_default().push(register);
        }
    }
    for names in by_reg.values_mut() {
        names.sort_unstable_by(|left, right| left.name().cmp(right.name()));
    }
    by_reg
}

/// The register `arg` of a convention, whole, as the code names it.
fn convention_register(arch: &dyn Arch, arg: &NamedReg) -> Register {
    Register::new(arg.reg, Width::from_bits(arch.register_width() as u32 * 8), arg.name)
}

/// Whether `line` writes a place that it names, as `x19 = arg1`, `store.64
/// [x0] = x1` or `ret = f()`: a line that shows a copy.
fn writes_a_place(line: &Line) -> bool {
    match line {
        Line::Statements(statements) => statements.iter().any(statement_writes_a_place),
        Line::Raw(_) => false,
    }
}

/// [`writes_a_place`] of one statement.
fn statement_writes_a_place(statement: &Statement) -> bool {
    match statement {
        Statement::Assign { .. } | Statement::Store { .. } => true,
        Statement::Call { result, .. } => *result == CallResult::Named,
        Statement::Conditional { body, .. } => body.iter().any(statement_writes_a_place),
        Statement::CallRegisters(_)
        | Statement::Goto(_)
        | Statement::Branch { .. }
        | Statement::Return
        | Statement::ReturnIf(_) => false,
    }
}

/// Whether `line` reads as the decoder prints `insn`. The text is made only
/// for a line that can: the decoder prints no ` = `, no `goto` and no `if (`.
fn reads_as_the_decoder(insn: &Insn, line: &Line) -> bool {
    let is_own_form = |statement: &Statement| match statement {
        Statement::Assign { .. }
        | Statement::Store { .. }
        | Statement::Goto(_)
        | Statement::Branch { .. }
        | Statement::ReturnIf(_)
        | Statement::Conditional { .. } => true,
        Statement::Call { .. } | Statement::CallRegisters(_) | Statement::Return => false,
    };
    match line {
        Line::Statements(statements) if statements.iter().any(is_own_form) => false,
        line @ (Line::Statements(_) | Line::Raw(_)) => line.to_string() == insn.to_string(),
    }
}

/// The register that `statement` writes and no other place, as `sp` of `sp
/// = sp + 0x10`.
fn assigned_register(statement: &Statement) -> Option<&Register> {
    match statement {
        Statement::Assign { places, .. } => match places.as_slice() {
            [place] => place.register(),
            _ => None,
        },
        Statement::Store { .. }
        | Statement::Call { .. }
        | Statement::CallRegisters(_)
        | Statement::Goto(_)
        | Statement::Branch { .. }
        | Statement::Return
        | Statement::ReturnIf(_)
        | Statement::Conditional { .. } => None,
    }
}

/// What a memory operand becomes: a place on the stack, another address,
/// or the value that it holds.
#[derive(Clone)]
enum Located {
    Place(StackPlace),
    Address(Expr),
    /// The value that a load reads there, as the argument that a place
    /// holds.
    Value(Expr),
}

/// `statement` with each memory operand that `locate` places, in the
/// order the statement prints them. An operand that `locate` places
/// shows no part of its address.
fn map_memory<Locate: FnMut(&Expr) -> Option<Located>>(
    statement: Statement,
    locate: &mut Locate,
) -> Statement {
    match statement {
        Statement::Assign { places, value } => {
            let places = places
                .into_iter()
                .map(|place| match place {
                    TreePlace::Memory(address) => match locate(&address) {
                        Some(Located::Place(place)) => TreePlace::Stack(place),
                        Some(Located::Address(address)) => TreePlace::Memory(address),
                        // A place written takes no value that a load reads.
                        Some(Located::Value(_)) => TreePlace::Memory(address),
                        None => TreePlace::Memory(map_memory_expr(address, locate)),
                    },
                    name => name,
                })
                .collect();
            Statement::Assign { places, value: map_memory_expr(value, locate) }
        }
        Statement::Store { width, target, values } => {
            let target = match target {
                StoreTarget::Memory(address) => match locate(&address) {
                    Some(Located::Place(name)) => StoreTarget::Place(name),
                    Some(Located::Address(address)) => StoreTarget::Memory(address),
                    Some(Located::Value(_)) => StoreTarget::Memory(address),
                    None => StoreTarget::Memory(map_memory_expr(address, locate)),
                },
                place @ StoreTarget::Place(_) => place,
            };
            let values = values.into_iter().map(|value| map_memory_expr(value, locate)).collect();
            Statement::Store { width, target, values }
        }
        Statement::Call { callee, arguments, result } => {
            let callee = map_memory_expr(callee, locate);
            let arguments =
                arguments.into_iter().map(|argument| map_memory_expr(argument, locate)).collect();
            Statement::Call { callee, arguments, result }
        }
        Statement::CallRegisters(target) => {
            Statement::CallRegisters(map_memory_expr(target, locate))
        }
        Statement::Goto(target) => Statement::Goto(map_memory_expr(target, locate)),
        Statement::Branch { cond, target } => {
            let cond = map_memory_expr(cond, locate);
            Statement::Branch { cond, target: map_memory_expr(target, locate) }
        }
        Statement::Return => Statement::Return,
        Statement::ReturnIf(cond) => Statement::ReturnIf(map_memory_expr(cond, locate)),
        Statement::Conditional { code, body } => Statement::Conditional {
            code,
            body: body.into_iter().map(|inner| map_memory(inner, locate)).collect(),
        },
    }
}

/// [`map_memory`] on a value.
fn map_memory_expr<Locate: FnMut(&Expr) -> Option<Located>>(
    expr: Expr,
    locate: &mut Locate,
) -> Expr {
    match expr {
        Expr::Load { width, signed, address } => match locate(&address) {
            Some(Located::Place(place)) => Expr::LoadPlace { width, signed, place },
            Some(Located::Value(value)) => value,
            Some(Located::Address(address)) => {
                Expr::Load { width, signed, address: Box::new(address) }
            }
            None => Expr::Load { width, signed, address: mapped(*address, locate) },
        },
        Expr::Memory(address) => match locate(&address) {
            Some(Located::Place(place)) => place.value(),
            Some(Located::Value(value)) => value,
            Some(Located::Address(address)) => Expr::Memory(Box::new(address)),
            None => Expr::Memory(mapped(*address, locate)),
        },
        Expr::AddressOfMemory(address) => match locate(&address) {
            Some(Located::Place(place)) => Expr::AddressOf(Symbol::Stack(place)),
            // Only a load reads a value; the address stays.
            Some(Located::Value(_)) => Expr::AddressOfMemory(address),
            Some(Located::Address(address)) => Expr::AddressOfMemory(Box::new(address)),
            None => Expr::AddressOfMemory(mapped(*address, locate)),
        },
        Expr::Unary(op, value) => Expr::Unary(op, mapped(*value, locate)),
        Expr::Binary(op, left, right) => {
            let left = mapped(*left, locate);
            Expr::Binary(op, left, mapped(*right, locate))
        }
        Expr::Extend { value, from, signed, shift } => {
            Expr::Extend { value: mapped(*value, locate), from, signed, shift }
        }
        Expr::Select { code, then, otherwise } => {
            let then = mapped(*then, locate);
            Expr::Select { code, then, otherwise: mapped(*otherwise, locate) }
        }
        Expr::Choose { test, then, otherwise } => {
            let test = mapped(*test, locate);
            let then = mapped(*then, locate);
            Expr::Choose { test, then, otherwise: mapped(*otherwise, locate) }
        }
        Expr::Apply(callee, arguments) => {
            let callee = mapped(*callee, locate);
            let arguments =
                arguments.into_iter().map(|argument| map_memory_expr(argument, locate)).collect();
            Expr::Apply(callee, arguments)
        }
        Expr::Group(value) => Expr::Group(mapped(*value, locate)),
        Expr::AtWidth { width, value } => Expr::AtWidth { width, value: mapped(*value, locate) },
        leaf @ (Expr::Const(_)
        | Expr::Name(_)
        | Expr::Register(_)
        | Expr::Role(..)
        | Expr::Stack(_)
        | Expr::AddressOf(_)
        | Expr::Absolute(_)
        | Expr::Slot(_)
        | Expr::Relative(_)
        | Expr::LoadPlace { .. }
        | Expr::Flags(..)
        | Expr::Immediate(_)
        | Expr::Float(_)
        | Expr::Pair { .. }
        | Expr::Lane { .. }
        | Expr::Aligned { .. }
        | Expr::Object(_)
        | Expr::LoadList(_)
        | Expr::SizedMemory { .. }
        | Expr::Raw(_)) => leaf,
    }
}

/// [`map_memory_expr`] on a boxed value.
fn mapped<Locate: FnMut(&Expr) -> Option<Located>>(value: Expr, locate: &mut Locate) -> Box<Expr> {
    Box::new(map_memory_expr(value, locate))
}

/// The one statement of a line with a load or a store of one value at a
/// place on the stack as a plain read or write of the place, as `v0 =
/// var_1c` for `v0 = load.32 var_1c`, where the register holds no more
/// bits than the access. A load of one place that a store stores reads as
/// the place, as `store.32 var_14 = arg3`.
fn plain_slot_statement<Wider: Fn(&Expr, u32) -> bool>(
    statement: &Statement,
    wider: Wider,
) -> Option<Statement> {
    let unsigned = crate::tree::Signedness::Unsigned;
    match statement {
        Statement::Store { width, target, values } => match values.as_slice() {
            [Expr::LoadPlace { signed, place, .. }] if *signed == unsigned => {
                Some(Statement::Store {
                    width: *width,
                    target: target.clone(),
                    values: vec![place.value()],
                })
            }
            _ => None,
        }
        .or_else(|| plain_store(statement, &wider)),
        Statement::Assign { .. }
        | Statement::Call { .. }
        | Statement::CallRegisters(_)
        | Statement::Goto(_)
        | Statement::Branch { .. }
        | Statement::Return
        | Statement::ReturnIf(_)
        | Statement::Conditional { .. } => plain_store(statement, &wider),
    }
}

/// [`plain_slot_statement`] where no load reads as its place.
fn plain_store<Wider: Fn(&Expr, u32) -> bool>(
    statement: &Statement,
    wider: &Wider,
) -> Option<Statement> {
    match statement {
        Statement::Assign {
            places,
            value: Expr::LoadPlace { width, signed: crate::tree::Signedness::Unsigned, place },
        } if places.len() == 1
            && !is_list(&places[0])
            && !places[0]
                .register()
                .is_some_and(|register| wider(&Expr::Register(register.clone()), width.bits())) =>
        {
            Some(Statement::Assign { places: places.clone(), value: place.value() })
        }
        Statement::Store { width, target: StoreTarget::Place(place), values } => {
            let [value] = values.as_slice() else { return None };
            let text = value.to_string();
            (!text.contains([',', ';']) && !wider(value, width.bits())).then(|| Statement::Assign {
                places: vec![TreePlace::Stack(*place)],
                // The text of a constant names no width, as `var_34 = 1` of
                // a byte, but the tree keeps it, which the check reads.
                value: match constant_value(value) {
                    Some(_) => Expr::AtWidth { width: *width, value: Box::new(value.clone()) },
                    None => value.clone(),
                },
            })
        }
        Statement::Assign { .. }
        | Statement::Store { .. }
        | Statement::Call { .. }
        | Statement::CallRegisters(_)
        | Statement::Goto(_)
        | Statement::Branch { .. }
        | Statement::Return
        | Statement::ReturnIf(_)
        | Statement::Conditional { .. } => None,
    }
}

/// Whether `place` is a list of registers, as `{d16, d17}`, which a load
/// fills from more than one place.
fn is_list(place: &TreePlace) -> bool {
    matches!(place, TreePlace::Name(name) if name.starts_with('{') && name.contains(','))
}

/// The displacement of a memory operand as a signed number: 32-bit x86
/// lifts `[ebp - 8]` with `0xfffffff8`.
fn displacement(offset: Option<i64>) -> i64 {
    signed(offset.unwrap_or(0) as u64)
}

/// A constant of the IL as a signed number. A 32-bit architecture can hold
/// a negative one in the low word alone, as `0xffffffb8`.
fn signed(value: u64) -> i64 {
    if (0xffff_0000..=0xffff_ffff).contains(&value) {
        value as i64 - 0x1_0000_0000
    } else {
        value as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::make::*;
    use hereticus_il::Cond;
    use hereticus_il::arch::aarch64::Aarch64;
    use hereticus_il::arch::arm32::Arm32;
    use hereticus_il::arch::mips::Mips32;
    use hereticus_image::Links;
    use hereticus_recovery::arch::decode_all;

    /// The index of the labels finds the function that a search of every
    /// function finds, with and without the labels of the pairs.
    #[test]
    fn a_name_finds_the_function_a_search_finds() {
        bolero::check!().with_type::<(Vec<(u8, u8)>, Vec<(u8, u8)>)>().for_each(
            |(picks, pairs)| {
                let names = ["", "", "main", "init", "sub_20", "sub_40"];
                let mut functions: Vec<hereticus_image::Function> = picks
                    .iter()
                    .map(|&(name, at)| hereticus_image::Function {
                        name: names[usize::from(name) % names.len()].to_owned(),
                        address: u64::from(at) * 0x10,
                        code: Vec::new(),
                    })
                    .collect();
                // A binary holds one function at each address.
                functions.sort_by_key(|function| function.address);
                functions.dedup_by_key(|function| function.address);
                let earlier: Vec<hereticus_image::Function> = pairs
                    .iter()
                    .map(|&(name, at)| hereticus_image::Function {
                        name: names[usize::from(name) % names.len()].to_owned(),
                        address: u64::from(at) * 0x10,
                        code: Vec::new(),
                    })
                    .collect();
                let paired = crate::PairedLabels::of_pairs(earlier.iter().zip(&functions));
                let calls = hereticus_image::CallFacts {
                    by_label: labels_of(&functions),
                    ..hereticus_image::CallFacts::default()
                };
                let (links, space) = (Links::default(), hereticus_memory::AddressSpace::default());
                for paired in [None, Some(&paired)] {
                    let context = |calls| Context {
                        links: &links,
                        space: &space,
                        functions: &functions,
                        paired,
                        abi: hereticus_arch::Abi::Unix,
                        calls,
                    };
                    let wanted = names
                        .iter()
                        .map(|name| (*name).to_owned())
                        .chain(functions.iter().map(hereticus_image::Function::label))
                        .chain(earlier.iter().map(hereticus_image::Function::label));
                    for name in wanted {
                        let found = function_named(context(Some(&calls)), &name);
                        let searched = function_named_by_search(context(None), &name);
                        assert_eq!(
                            found.map(|function| function.address),
                            searched.map(|function| function.address),
                            "{name}"
                        );
                    }
                }
            },
        );
    }

    fn aarch64(words: &[u32]) -> Vec<String> {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
        hil_statements_in(&Aarch64, &code, &insns, None).into_iter().map(|line| line.text).collect()
    }

    fn mips(words: &[u32]) -> Vec<String> {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0x1000);
        hil_statements_in(&Mips32::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect()
    }

    /// A call that folds into a later line names its callee by address,
    /// as its distance counts from the call and not from that line.
    #[test]
    fn a_call_by_distance_folds_as_its_address() {
        let shown = aarch64(&[
            0xaa01_03f3, // 0x1000 mov x19, x1
            0x9400_0040, // 0x1004 bl $+0x100
            0x9100_0400, // 0x1008 add x0, x0, 1
            0xf900_0260, // 0x100c str x0, [x19]
            0xd65f_03c0, // 0x1010 ret
        ]);
        assert!(shown.iter().any(|line| line.contains("@0x1104() + 1")), "{shown:?}");
    }

    /// The delay slot of a call runs before it, so a value set there folds
    /// past the call only where the call keeps what it reads, as `s4` and
    /// not `v1`, as in `constructor` of Lua for MIPS.
    #[test]
    fn a_value_in_the_slot_of_a_call_folds_past_it_only_when_kept() {
        let shown = mips(&[
            0x0320_f809, // jalr t9
            0x0263_9824, // and s3, s3, v1
            0xac93_0000, // sw s3, 0(a0)
            0x03e0_0008, // jr ra
            0x0000_0000, // nop
        ]);
        assert_eq!(shown, ["s3 = s3 & v1", "ret = t9()", "store.32 [arg1] = s3", "return"]);
        let kept = mips(&[
            0x0320_f809, // jalr t9
            0x0274_9824, // and s3, s3, s4
            0xac93_0000, // sw s3, 0(a0)
            0x03e0_0008, // jr ra
            0x0000_0000, // nop
        ]);
        assert_eq!(kept, ["ret = t9()", "store.32 [arg1] = s3 & s4", "return"]);
    }

    /// A value set in the delay slot of a call from the result of an
    /// earlier call reads the register and not `ret`, as it folds past the
    /// call, where `ret` names what that call gives back, as in `f_setvbuf`
    /// of Lua for MIPS.
    #[test]
    fn a_slot_value_that_folds_past_a_call_does_not_name_ret() {
        let shown = mips(&[
            0x0320_f809, // jalr t9
            0x0000_0000, // nop
            0x0040_8025, // or s0, v0, zero
            0x0320_f809, // jalr t9
            0x0010_8080, // sll s0, s0, 2
            0xae30_0000, // sw s0, 0(s1)
            0x03e0_0008, // jr ra
            0x0000_0000, // nop
        ]);
        assert_eq!(
            shown,
            ["ret = t9()", "s0 = ret", "ret = t9()", "store.32 [s1] = s0 << 2", "return"]
        );
    }

    /// Code that reads a register after a call, before it writes it, reads
    /// what was there before, as the compiler knows that the callee keeps
    /// it, as `t0` after `bal luaH_getnum` in `luaH_getn` of Lua for MIPS.
    #[test]
    fn a_register_read_after_a_call_lives_across_it() {
        let shown = mips(&[
            0x0320_f809, // 0x1000 jalr t9
            0x0000_0000, // 0x1004 nop
            0x0100_4825, // 0x1008 or t1, t0, zero
            0x0009_4042, // 0x100c srl t0, t1, 1
            0x1440_fffb, // 0x1010 bnez v0, $-0x10
            0x0100_2825, // 0x1014 or a1, t0, zero
            0x03e0_0008, // 0x1018 jr ra
            0x0000_0000, // 0x101c nop
        ]);
        assert_eq!(
            shown,
            ["ret = t9()", "t0 = t0 u>> 1", "a1 = t0", "if (ret != 0) goto $-0x10", "return"]
        );
    }

    /// The high IL of n64 `words`, big endian.
    fn n64(words: &[u32]) -> Vec<String> {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG_N64, &code, 0x1000);
        hil_statements_in(&Mips32::BIG_N64, &code, &insns, None)
            .into_iter()
            .map(|statement| statement.text)
            .collect()
    }

    /// A buffer that opens the frame has the address of the stack pointer,
    /// so a store of `sp` alone writes a local, as in `db_gethook` of Lua
    /// for MIPS64.
    #[test]
    fn a_store_of_the_stack_pointer_writes_the_address_of_a_local() {
        let shown = n64(&[
            0x67bd_ffe0, // daddiu sp, sp, -0x20
            0xffbd_0010, // sd sp, 0x10(sp)
            0xdfa2_0010, // ld v0, 0x10(sp)
            0xa040_0000, // sb zero, 0(v0)
            0x03e0_0008, // jr ra
            0x67bd_0020, // daddiu sp, sp, 0x20
        ]);
        assert!(shown.iter().any(|line| line.contains("= &var_20")), "{shown:?}");
    }

    /// `(1 << 32) - 1` is no `-1` in a register of 64 bits.
    #[test]
    fn a_constant_of_33_bits_less_one_keeps_its_value() {
        let shown = n64(&[
            0x2402_0001, // addiu v0, zero, 1
            0x0002_103c, // dsll32 v0, v0, 0
            0x6442_ffff, // daddiu v0, v0, -1
            0x0082_102b, // sltu v0, a0, v0
            0x03e0_0008, // jr ra
            0x0000_0000,
        ]);
        assert!(shown.iter().any(|line| line.contains("0xffffffff")), "{shown:?}");
    }

    /// A call folds into no branch whose delay slot loads what later code
    /// reads: the call can change the memory first.
    #[test]
    fn a_call_stays_before_a_delay_slot_that_loads_an_argument() {
        let words = |slot: u32| {
            [
                0x67bd_fff0, // daddiu sp, sp, -0x10
                0xffbf_0008, // sd ra, 8(sp)
                0x0411_0040, // bal
                0x0000_0000,
                0x1040_0002, // beqz v0, to the next call
                slot,
                0x0000_0000,
                0x0411_0050, // bal
                0x0000_2025, // or a0, zero, zero
                0xdfbf_0008, // ld ra, 8(sp)
                0x03e0_0008, // jr ra
                0x67bd_0010, // daddiu sp, sp, 0x10
            ]
        };
        let folds = |slot| n64(&words(slot)).iter().any(|line| line.starts_with("if (@"));
        assert!(folds(0), "{:?}", n64(&words(0)));
        assert!(folds(0x2405_0001), "li a1, 1 reads no memory");
        // ld a1, 0(gp), which the second call can read.
        assert!(!folds(0xdf85_0000), "{:?}", n64(&words(0xdf85_0000)));
    }

    /// An n64 function takes eight arguments in registers, and a word it
    /// works out shows its sign extension once.
    #[test]
    fn n64_code_shows_its_arguments_and_its_words() {
        let shown = n64(&[
            0x008b_1021, // addu v0, a0, a7
            0x0045_1021, // addu v0, v0, a1
            0x03e0_0008, // jr ra
            0x0000_0000,
        ]);
        assert_eq!(shown, ["v0 = sext32((arg1 + arg8) + arg2)", "return"]);
        let shown = n64(&[
            0x0085_001a, // div zero, a0, a1
            0x0000_1012, // mflo v0
            0x03e0_0008, // jr ra
            0x0000_0000,
        ]);
        assert!(shown.iter().any(|line| line.contains("sext32(arg1 / arg2)")), "{shown:?}");
    }

    /// A test of `lo` folds into no branch whose delay slot multiplies, as
    /// the slot shows before the branch and writes `lo`, as in
    /// `luaM_growaux_` of Lua for MIPS64.
    #[test]
    fn a_test_of_lo_folds_into_no_branch_whose_slot_multiplies() {
        let words = |slot| {
            [
                0x0085_001a, // 0x1000 div zero, a0, a1
                0x0000_1812, // 0x1004 mflo v1
                0x0066_102b, // 0x1008 sltu v0, v1, a2
                0x1040_0003, // 0x100c beqz v0, $+0x10
                slot,        // 0x1010
                0x03e0_0008, // 0x1014 jr ra
                0x0000_1012, // 0x1018 mflo v0
                0x03e0_0008, // 0x101c jr ra
                0x2402_0001, // 0x1020 li v0, 1
            ]
        };
        let tests_lo = |slot| {
            let shown = mips(&words(slot));
            shown.iter().any(|line| line.starts_with("if (") && line.contains("lo"))
        };
        assert!(tests_lo(0), "{:?}", mips(&words(0)));
        // mult a0, a2
        assert!(!tests_lo(0x0086_0018), "{:?}", mips(&words(0x0086_0018)));
    }

    /// A call folds into no branch whose delay slot stores, as the slot
    /// shows before the branch, and the call reads memory, as
    /// `sw zero, 0(s3)` in the slot of the branch on `fclose` in
    /// `io_fclose` of Lua for MIPS.
    #[test]
    fn a_call_folds_into_no_branch_whose_slot_stores() {
        let shown = mips(&[
            0x0320_f809, // 0x1000 jalr t9
            0x0000_0000, // 0x1004 nop
            0x0040_9825, // 0x1008 or s3, v0, zero
            0x8c44_0000, // 0x100c lw a0, 0(v0)
            0x8f99_8310, // 0x1010 lw t9, -0x7cf0(gp)
            0x0320_f809, // 0x1014 jalr t9
            0x0000_0000, // 0x1018 nop
            0x1040_0004, // 0x101c beqz v0, $+0x14
            0xae60_0000, // 0x1020 sw zero, 0(s3)
            0x03e0_0008, // 0x1024 jr ra
            0x2402_0001, // 0x1028 addiu v0, zero, 1
            0x0000_0000, // 0x102c nop
            0x03e0_0008, // 0x1030 jr ra
            0x2402_0002, // 0x1034 addiu v0, zero, 2
        ]);
        assert_eq!(
            shown,
            [
                "ret = t9()",
                "s3 = ret",
                "ret = (load.32 [gp - 0x7cf0])(load.32 [ret])",
                "store.32 [s3] = zero",
                "if (ret == 0) goto $+0x14",
                "v0 = 1",
                "return",
                "v0 = 2",
                "return"
            ]
        );
    }

    /// An argument register that code reads after the call, also past a
    /// branch, keeps what it held, as `a1` in `inflateResetKeep` of zlib
    /// for MIPS16e.
    #[test]
    fn an_argument_read_after_the_call_past_a_branch_stays() {
        let shown = mips(&[
            0x0080_2825, // 0x1000 or a1, a0, zero
            0x0320_f809, // 0x1004 jalr t9
            0x0000_0000, // 0x1008 nop
            0x1440_0004, // 0x100c bnez v0, $+0x14
            0x0000_0000, // 0x1010 nop
            0x8ca2_0000, // 0x1014 lw v0, 0(a1)
            0x03e0_0008, // 0x1018 jr ra
            0x0000_0000, // 0x101c nop
            0x03e0_0008, // 0x1020 jr ra
            0x0000_0000, // 0x1024 nop
        ]);
        assert_eq!(
            shown,
            [
                "ret = t9(arg1, arg1)",
                "if (ret != 0) goto $+0x14",
                "v0 = load.32 [arg1]",
                "return",
                "return"
            ]
        );
    }

    /// The caller reads the result after the delay slot of a return, so
    /// a load of the result that the slot also stores stays in `v0`, as in
    /// `lua_setlevel` of Lua for MIPS16.
    #[test]
    fn a_result_that_the_slot_of_a_return_reads_stays() {
        let shown = mips(&[
            0x8c82_0034, // lw v0, 0x34(a0)
            0x03e0_0008, // jr ra
            0xaca2_0034, // sw v0, 0x34(a1)
        ]);
        assert_eq!(shown, ["v0 = load.32 [arg1 + 0x34]", "store.32 [arg2 + 0x34] = v0", "return"]);
        // A copy of an argument in the slot, as `XMLText::ToText` for MIPS.
        let copied = mips(&[
            0x03e0_0008, // jr ra
            0x0080_1025, // or v0, a0, zero
        ]);
        assert_eq!(copied, ["v0 = arg1", "return"]);
    }

    /// A return reads the result, and a jump out of the function reads
    /// the arguments, though neither names them: a copy of an argument
    /// into one of them stays.
    #[test]
    fn a_copy_that_a_return_or_a_jump_out_reads_stays() {
        let returned = aarch64(&[
            0xaa01_03e0, // mov x0, x1
            0xd65f_03c0, // ret
        ]);
        assert_eq!(returned, ["x0 = arg2", "return"]);
        let jumped = aarch64(&[
            0xaa01_03e0, // mov x0, x1
            0x1400_0040, // b $+0x100
        ]);
        assert_eq!(jumped, ["x0 = arg2", "goto $+0x100"]);
    }

    /// The settings of the arguments fold into the call, and a return
    /// that reads the result names it.
    #[test]
    fn a_call_shows_its_arguments_and_its_result() {
        let shown = aarch64(&[
            0x5280_0020, // mov w0, #1
            0x5280_00a1, // mov w1, #5
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown, ["ret = $+0x100(1, 5)", "return"]);
    }

    /// A store reads `w0` before the call, so the call may read no
    /// argument: it shows none. A callee of no known count can still read
    /// `w0`, so its setting stays.
    #[test]
    fn a_register_that_other_code_reads_is_no_argument() {
        let shown = aarch64(&[
            0x5280_0020, // mov w0, #1
            0xb900_0020, // str w0, [x1]
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown, ["w0 = 1", "store.32 [arg2] = w0", "ret = $+0x100()", "return"]);
    }

    /// A test does not stop a register from being an argument, but the
    /// other path of the branch reads it, so its setting stays.
    #[test]
    fn a_setting_that_another_path_reads_stays() {
        let shown = aarch64(&[
            0x5280_0020, // mov w0, #1
            0x3400_0041, // cbz w1, $+0x8
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
        ]);
        assert_eq!(
            shown,
            ["w0 = 1", "if (arg2.32 == 0) goto $+0x8", "ret = $+0x100(w0)", "return"]
        );
    }

    /// The save and restore of the frame and the making of the frame
    /// pointer do not show, and an argument shows by its role.
    #[test]
    fn the_upkeep_of_the_frame_does_not_show() {
        let shown = aarch64(&[
            0xa9bf_7bfd, // stp x29, x30, [sp, #-0x10]!
            0x9100_03fd, // mov x29, sp
            0xb940_1000, // ldr w0, [x0, #0x10]
            0xa8c1_7bfd, // ldp x29, x30, [sp], #0x10
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown, ["w0 = load.32 [arg1 + 0x10]", "return"]);
    }

    /// A place on the stack shows by its distance below the stack pointer
    /// of the entry, and its address as `&` and its name.
    #[test]
    fn a_place_on_the_stack_shows_by_name() {
        let shown = aarch64(&[
            0xd100_83ff, // sub sp, sp, #0x20
            0xb900_0fe0, // str w0, [sp, #0xc]
            0x9100_23e1, // add x1, sp, #0x8
            0x9400_0040, // bl $+0x100
            0x9100_83ff, // add sp, sp, #0x20
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown, ["var_14 = arg1.32", "ret = $+0x100(arg1, &var_18)", "return"]);
    }

    /// A `push` and a `sub` of the stack move it, so a place on it shows
    /// by name, and the `pop` that returns shows as the return.
    #[test]
    fn a_push_moves_the_stack_and_its_pop_returns() {
        let code: Vec<u8> = [
            0xe92d_4010_u32, // push {r4, lr}
            0xe24d_d008,     // sub sp, sp, #8
            0xe28d_1004,     // add r1, sp, #4
            0xeb00_0040,     // bl $+0x108
            0xe28d_d008,     // add sp, sp, #8
            0xe8bd_8010,     // pop {r4, pc}
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown.len(), 2, "{shown:?}");
        assert_eq!(shown[0], "ret = $+0x108(arg1, &var_c)");
    }

    /// A load of a literal through `pc` stays on its own line: `pc` reads as
    /// the address of its instruction, so in any other line the same text
    /// names another address.
    #[test]
    fn a_load_through_pc_folds_into_no_later_line() {
        let code: Vec<u8> = [
            0xe59f_3004_u32, // ldr r3, [pc, #4]
            0xe283_0001,     // add r0, r3, #1
            0xe12f_ff1e,     // bx lr
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["r3 = load.32 [pc + 0x4]", "r0 = r3 + 1", "return"]);
    }

    /// A load of two registers stays, and each argument it sets shows as
    /// its own register. `x2` is no setting of the code, so it shows as the
    /// argument it holds.
    #[test]
    fn an_argument_that_a_load_of_two_sets_shows_as_its_register() {
        let shown = aarch64(&[
            0xa940_8403, // ldp x3, x1, [x0, #0x8]
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
        ]);
        assert_eq!(
            shown,
            ["x3, x1 = load.64 [arg1 + 0x8]", "ret = $+0x100(arg1, x1, arg3, x3)", "return"]
        );
    }

    /// A MIPS16e `save` and `restore` make and drop the frame, so they show
    /// no line, and a place in the frame shows by name.
    #[test]
    fn a_mips16e_save_and_restore_keep_the_frame() {
        use hereticus_il::arch::mips16::Mips16;
        // save 0x20, s0, ra; addiu a1, sp, 4; restore 0x20, s0, ra; jrc ra
        let halfwords: [u16; 4] = [0x64e4, 0x0501, 0x6464, 0xe8a0];
        let code: Vec<u8> = halfwords.iter().flat_map(|half| half.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips16::BIG, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Mips16::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["a1 = &var_1c", "return"]);
    }

    /// An argument that a MIPS16e `save` stores into the frame of the
    /// caller stays there over a call, so a load of it shows the argument,
    /// as `lua_setfield` of Lua shows `strlen(arg3)`. Where the function
    /// takes the address of a place there, as `va_start` does, a call can
    /// write it, and the load shows the place.
    #[test]
    fn an_argument_that_save_stores_stays_over_a_call() {
        use hereticus_il::arch::mips16::Mips16;
        let shown = |taken: &[u16]| -> Vec<String> {
            // save a0, a1, 0x20, ra; [taken]; jalr v0; nop; lw a0, 0x24(sp);
            // jalr v0; nop; restore 0x20, ra; jrc ra
            let halfwords: Vec<u16> = [&[0xf008, 0x64c4], taken]
                .concat()
                .into_iter()
                .chain([0xea40, 0x6500, 0x9409, 0xea40, 0x6500, 0x6444, 0xe8a0])
                .collect();
            let code: Vec<u8> = halfwords.iter().flat_map(|half| half.to_be_bytes()).collect();
            let (insns, _) = decode_all(&Mips16::BIG, &code, 0x1000);
            hil_statements_in(&Mips16::BIG, &code, &insns, None)
                .into_iter()
                .map(|line| line.text)
                .collect()
        };
        let private = shown(&[]);
        assert!(private.iter().any(|line| line.contains("(arg2)")), "{private:?}");
        // addiu a1, sp, 0x24
        let taken = shown(&[0x0509]);
        assert!(!taken.iter().any(|line| line.contains("(arg2)")), "{taken:?}");
        assert!(taken.iter().any(|line| line.contains("arg_4")), "{taken:?}");
    }

    /// A load of an argument into the result before a MIPS16e `restore`
    /// stays, as the `restore` does not write `v0` and the return reads it,
    /// as in `luaL_optlstring` of Lua.
    #[test]
    fn a_result_loaded_before_a_mips16e_restore_stays() {
        use hereticus_il::arch::mips16::Mips16;
        // save a0, a1, 0x20, ra; lw v0, 0x24(sp); restore 0x20, ra; jrc ra
        let halfwords: [u16; 5] = [0xf008, 0x64c4, 0x9209, 0x6444, 0xe8a0];
        let code: Vec<u8> = halfwords.iter().flat_map(|half| half.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips16::BIG, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Mips16::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["v0 = arg2", "return"]);
    }

    /// A value that a branch tests and the other path of the branch reads
    /// is kept for that path, not passed to the call.
    #[test]
    fn a_tested_value_another_path_reads_is_no_argument() {
        let shown = aarch64(&[
            0x2a00_03e5, // mov w5, w0
            0x7100_04bf, // cmp w5, #1
            0x5400_00a1, // b.ne $+0x14
            0x2a01_03e0, // mov w0, w1
            0x5280_0021, // mov w1, #1
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
            0x7100_0cbf, // cmp w5, #3
            0x2a05_03e0, // mov w0, w5
            0xd65f_03c0, // ret
        ]);
        assert!(shown.iter().any(|line| line.ends_with("$+0x100(arg2.32, 1)")), "{shown:?}");
    }

    /// A relation is 1 or 0, so a branch on whether it is zero tests the
    /// relation, or its opposite.
    #[test]
    fn a_branch_on_a_relation_tests_the_relation() {
        for (branch, test) in [
            (0x1500_0001, "if (arg1 u< 0x65) goto $+0x8"), // bnez t0
            (0x1100_0001, "if (arg1 u>= 0x65) goto $+0x8"), // beqz t0
        ] {
            let shown = mips(&[
                0x2c88_0065, // sltiu t0, a0, 0x65
                branch,
                0x0000_0000, // nop
                0x03e0_0008, // jr ra
                0x0000_0000, // nop
            ]);
            assert_eq!(shown, [test, "return"]);
        }
    }

    /// A return on a condition changes nothing on the path past it: `r4`
    /// still holds the first argument, so each read of it shows `arg1`,
    /// and the restore before the jump out is frame upkeep.
    #[test]
    fn a_return_on_a_condition_keeps_what_the_code_after_it_holds() {
        let words: [u32; 7] = [
            0xe92d_4010, // push {r4, lr}
            0xe1a0_4000, // mov r4, r0
            0xe350_000b, // cmp r0, #0xb
            0xb8bd_8010, // poplt {r4, pc}
            0xe1a0_1004, // mov r1, r4
            0xe8bd_4010, // pop {r4, lr}
            0xea00_0040, // b $+0x108
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(
            shown,
            ["flags = compare(arg1, 0xb)", "if (lt) return", "r1 = arg1", "goto $+0x108"]
        );
    }

    /// A T32 `push` names its list alone, and moves the stack all the same.
    #[test]
    fn a_t32_push_moves_the_stack() {
        use hereticus_il::arch::thumb::Thumb2;
        // push {r4, lr}; sub sp, #8; add r1, sp, #4; add sp, #8; pop {r4, pc}
        let halfwords: [u16; 5] = [0xb510, 0xb082, 0xa901, 0xb002, 0xbd10];
        let code: Vec<u8> = halfwords.iter().flat_map(|half| half.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Thumb2, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Thumb2, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["r1 = &var_c", "return"]);
    }

    /// A word of data that a jump through a register seems to reach leaves
    /// what the code after it holds as the jump left it.
    #[test]
    fn a_word_of_data_leads_nowhere() {
        use hereticus_il::arch::arm32::Arm32;
        let words: [u32; 5] = [
            0xe92d_4010, // push {r4, lr}
            0xe12f_ff13, // bx r3
            0x0000_493c, // a word of a table
            0xe28d_1004, // add r1, sp, #4, which only the jump reaches
            0xe8bd_8010, // pop {r4, pc}
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (mut insns, _) = decode_all(&Arm32, &code, 0x1000);
        insns[2] = hereticus_il::arch::data_word(insns[2].address, insns[2].bytes());
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"r1 = &var_4".to_string()), "{shown:?}");
    }

    /// A return on a condition between the setting of an argument and the
    /// call reads the result, as `popeq {r4, pc}` reads `r0` in
    /// `luaF_close` of Lua for A32, so the setting stays.
    #[test]
    fn an_argument_that_a_return_before_the_call_reads_stays() {
        use hereticus_il::arch::arm32::Arm32;
        let words: [u32; 8] = [
            0xe92d_4010, // push {r4, lr}
            0xe1a0_4000, // mov r4, r0
            0xeb00_003e, // bl $+0x100
            0xe1a0_0004, // mov r0, r4
            0xe354_0000, // cmp r4, #0
            0x08bd_8010, // popeq {r4, pc}
            0xeb00_003e, // bl $+0x100
            0xe8bd_8010, // pop {r4, pc}
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(
            shown,
            [
                "$+0x100()",
                "r0 = arg1",
                "flags = compare(arg1, 0)",
                "if (eq) return",
                "ret = $+0x100(arg1)",
                "return"
            ]
        );
    }

    /// A call gives back a double in `r0` and `r1`, so a read of `r1` after
    /// it keeps no setting of `r1` before it, as in `math_abs` of Lua for
    /// A32.
    #[test]
    fn a_read_of_the_high_result_keeps_no_argument() {
        use hereticus_il::arch::arm32::Arm32;
        let words: [u32; 5] = [
            0xe92d_4010, // push {r4, lr}
            0xe3a0_1001, // mov r1, #1
            0xeb00_003e, // bl $+0x100
            0xe584_1000, // str r1, [r4]
            0xe8bd_8010, // pop {r4, pc}
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["ret = $+0x100(arg1, 1)", "store.32 [r4] = r1", "return"]);
    }

    /// x86-64 `push` and `pop` move the stack, and they save and restore
    /// `rbx`.
    #[test]
    fn a_push_and_a_pop_of_x86_keep_the_frame() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x53, // push rbx
            0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
            0x48, 0x8d, 0x74, 0x24, 0x08, // lea rsi, [rsp + 8]
            0xe8, 0x00, 0x01, 0x00, 0x00, // call $+0x105
            0x48, 0x83, 0xc4, 0x10, // add rsp, 0x10
            0x5b, // pop rbx
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS64, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown.len(), 2, "{shown:?}");
        assert!(shown[0].ends_with("(arg1, &var_10)"), "{shown:?}");
    }

    #[test]
    fn a_swap_leaves_no_register_with_its_old_argument() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x48, 0x87, 0xfe, // xchg rsi, rdi
            0x48, 0x89, 0x3e, // mov qword ptr [rsi], rdi
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS64, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["rsi, rdi = xchg(arg2, arg1)", "store.64 [rsi] = rdi", "return"]);
    }

    /// A copy of an argument into the count register stays where a count
    /// loop reads it, as `ctr = r4` before the first loop of
    /// `inflate_table` of zlib for PowerPC: the loop counts it down, so the
    /// `bdnz` shows `ctr` and not the argument. The `b` into the loop
    /// leaves the count alone, though the bits where `bc` holds its test
    /// are zero.
    #[test]
    fn a_count_that_a_loop_counts_down_stays() {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = [
            0x7c69_03a6_u32, // mtctr r3
            0x4800_0008,     // b $+0x8
            0x6000_0000,     // nop
            0x38a5_0001,     // addi r5, r5, 1
            0x4200_fffc,     // bdnz $-0x4
            0x7ca3_2b78,     // mr r3, r5
            0x4e80_0020,     // blr
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&PowerPc::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown[0], "ctr = arg1", "{shown:?}");
    }

    /// A value that a push loads from the frame folds into the call only
    /// where no store before the call writes that place, as `mov [esp +
    /// 0xc], eax` after `push dword [esp + 4]` in `XMLPrinter::Print` of
    /// tinyxml2.
    #[test]
    fn a_pushed_load_stays_where_a_store_writes_its_place() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x83, 0xec, 0x10, // sub esp, 0x10
            0xc7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // mov dword [esp + 8], 5
            0xff, 0x74, 0x24, 0x08, // push dword [esp + 8]
            0xc7, 0x44, 0x24, 0x0c, 0x07, 0x00, 0x00, 0x00, // mov dword [esp + 0xc], 7
            0xe8, 0x00, 0x01, 0x00, 0x00, // call $+0x105
            0x83, 0xc4, 0x14, // add esp, 0x14
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.iter().all(|line| !line.ends_with("(var_8)")), "{shown:?}");
        assert!(shown.contains(&"store.32 var_14 = var_8".to_string()), "{shown:?}");
    }

    /// A callee that pops the pointer to the structure it gives back, with
    /// `ret 4` of 32-bit x86, moves the stack pointer of its caller, so the
    /// places of the frame keep their names past the call, as in
    /// `u32_dedup` of smallvec.
    #[test]
    fn a_call_moves_the_stack_past_what_the_callee_pops() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x83, 0xec, 0x10, // 0x1000 sub esp, 0x10
            0x8d, 0x04, 0x24, // 0x1003 lea eax, [esp]
            0x50, // 0x1006 push eax
            0xe8, 0x0a, 0x00, 0x00, 0x00, // 0x1007 call 0x1016
            0x8b, 0x44, 0x24, 0x04, // 0x100c mov eax, [esp + 4]
            0x83, 0xc4, 0x10, // 0x1010 add esp, 0x10
            0xc3, // 0x1013 ret
            0x90, 0x90, // 0x1014 padding
            0xc2, 0x04, 0x00, // 0x1016 ret 4: the callee
        ];
        let callee = hereticus_image::Function {
            name: "make".into(),
            address: 0x1016,
            code: code[0x16..].to_vec(),
        };
        let functions = [callee];
        let (links, space) = (Links::default(), hereticus_memory::AddressSpace::default());
        let context = Context {
            links: &links,
            space: &space,
            functions: &functions,
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let (insns, _) = decode_all(&X86::BITS32, &code[..0x14], 0x1000);
        let shown: Vec<String> =
            hil_statements_in(&X86::BITS32, &code[..0x14], &insns, Some(context))
                .into_iter()
                .map(|line| line.text)
                .collect();
        assert!(shown.contains(&"eax = var_c".to_string()), "{shown:?}");
    }

    /// A word that no decoder reads, as `popcntd` of 64-bit PowerPC, writes
    /// no stack pointer, so the places of the frame keep their names past
    /// it.
    #[test]
    fn an_unread_word_keeps_the_frame() {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = [
            0xf821_ffe1_u32, // stdu r1, -0x20(r1)
            0x7d29_03f4,     // popcntd r9, r9, which the decoder does not read
            0xf861_0008,     // std r3, 0x8(r1)
            0x3821_0020,     // addi r1, r1, 0x20
            0x4e80_0020,     // blr
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let (insns, _) = decode_all(&PowerPc::BIG64, &code, 0x1000);
        assert_eq!(insns[1].kind, InsnKind::Unknown, "the test needs an unread word");
        let shown: Vec<String> = hil_statements_in(&PowerPc::BIG64, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        // `r3` can hold anything past the word, but its place is known.
        assert!(shown.contains(&"var_18 = r3".to_string()), "{shown:?}");
    }

    /// A move of the stack pointer right before a return on the same
    /// condition leaves the stack pointer as it was on the path past the
    /// return, as `addeq sp, sp, #8` before `popeq {r4, r5, fp, pc}` in
    /// `LoadString` of Lua by Clang for A32.
    #[test]
    fn a_stack_move_before_a_return_on_a_condition_keeps_the_frame() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe92d_4010_u32, // push {r4, lr}
            0xe24d_d008,     // sub sp, sp, #8
            0xe350_0000,     // cmp r0, #0
            0x028d_d008,     // addeq sp, sp, #8
            0x08bd_8010,     // popeq {r4, pc}
            0xe58d_1004,     // str r1, [sp, #4]
            0xe28d_d008,     // add sp, sp, #8
            0xe8bd_8010,     // pop {r4, pc}
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"var_c = arg2".to_string()), "{shown:?}");
    }

    /// A read of the frame pointer, which the prologue made in a line the
    /// high IL hides, names the place it points to, as GCC stores `fp` of
    /// A32 in `str_gsub` of Lua.
    #[test]
    fn a_read_of_the_frame_pointer_names_its_place() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe92d_4810_u32, // push {r4, fp, lr}
            0xe28d_b008,     // add fp, sp, #8
            0xe580_b000,     // str fp, [r0]
            0xe8bd_8810,     // pop {r4, fp, pc}
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"store.32 [arg1] = &var_4".to_string()), "{shown:?}");
    }

    /// A compare into `cr2` stays where the branch after it reads `cr0`,
    /// as in `gz_open` of zlib for PowerPC, where a branch on `cr2` after a
    /// call reads it.
    #[test]
    fn a_compare_pairs_only_with_a_branch_on_its_field() {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = [
            0x2c03_0000_u32, // 0x00 cmpwi r3, 0
            0x2d04_0005,     // 0x04 cmpwi cr2, r4, 5
            0x4180_0014,     // 0x08 blt $+0x14
            0x4800_0101,     // 0x0c bl $+0x100
            0x2c03_0001,     // 0x10 cmpwi r3, 1
            0x408a_0008,     // 0x14 bne cr2, $+0x8
            0x3860_0001,     // 0x18 li r3, 1
            0x4e80_0020,     // 0x1c blr
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&PowerPc::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.iter().any(|line| line.starts_with("cr2 = compare(")), "{shown:?}");
    }

    #[test]
    fn a_line_reads_as_the_decoder_where_the_texts_are_equal() {
        use hereticus_il::arch::arm32::Arm32;
        let words = [
            0xe3a0_0001_u32, // mov r0, 1
            0xe58d_0004,     // str r0, [sp, 4]
            0x13a0_0001,     // movne r0, 1
            0x0a00_0002,     // beq $+0x10
            0xea00_0001,     // b $+0xc
            0xe12f_ff33,     // blx r3
            0xef00_0000,     // svc 0
            0xf57f_f05f,     // dmb sy
            0x112f_ff1e,     // bxne lr
            0xe12f_ff1e,     // bx lr
            0xffff_ffff,     // no instruction
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let printed = instruction_trees(&Arm32, &code, &insns, None);
        let reads: Vec<bool> = insns
            .iter()
            .zip(&printed)
            .map(|(insn, line)| {
                let reads = reads_as_the_decoder(insn, line);
                assert_eq!(reads, line.to_string() == insn.to_string(), "{line}");
                reads
            })
            .collect();
        assert!(reads.contains(&true) && reads.contains(&false), "{printed:?}");
    }

    /// A page in a register that the convention preserves stays where code
    /// reads the register again after a call, as `s4` in `ll_loadfunc` of
    /// Lua for MIPS.
    #[test]
    fn a_page_read_again_after_a_call_stays() {
        let words = [
            0x3c14_0001_u32, // lui s4, 1
            0x2686_0010,     // addiu a2, s4, 0x10
            0x0320_f809,     // jalr t9
            0x0000_0000,     // nop
            0x2687_0020,     // addiu a3, s4, 0x20
            0x03e0_0008,     // jr ra
            0x0000_0000,     // nop
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0x1000);
        let printed = instruction_trees(&Mips32::BIG, &code, &insns, None);
        let convention =
            Mips32::BIG.calling_convention(hereticus_arch::Abi::Unix).expect("MIPS has an ABI");
        let lifts = insns.iter().map(hereticus_il::arch::lift_named).collect();
        let body =
            Body::new(&Mips32::BIG, convention, &insns, &printed, lifts, &KnownFlow::default());
        // `s4` is a register of A32 too, so the code says which one it is.
        let s4 = build::register(&insns[0], "s4");
        let mut lines = printed.clone();
        lines[0] = one(build::assign(&s4, addr("page")));
        lines[1] = one(set("a2", hex(0x1_0010)));
        lines[4] = one(set("a3", hex(0x1_0020)));
        assert_eq!(body.page_feeders(&lines), [0], "each read names the whole address");
        lines[4] = one(set("a3", add(s4, hex(0x20))));
        assert!(body.page_feeders(&lines).is_empty(), "the read after the call names s4");
    }

    /// The `nop` that pads after the `jmp rax` of a tail call never runs,
    /// so the code after it keeps its place on the stack, as in
    /// `XMLDocument::Print` of tinyxml2 for x86-64.
    #[test]
    fn padding_after_a_tail_call_keeps_the_stack_known() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x53, // 0x00 push rbx
            0x48, 0x83, 0xec, 0x10, // 0x01 sub rsp, 0x10
            0x48, 0x85, 0xf6, // 0x05 test rsi, rsi
            0x74, 0x08, // 0x08 je 0x12
            0x48, 0x83, 0xc4, 0x10, // 0x0a add rsp, 0x10
            0x5b, // 0x0e pop rbx
            0xff, 0xe0, // 0x0f jmp rax
            0x90, // 0x11 nop
            0x48, 0x89, 0x7c, 0x24, 0x08, // 0x12 mov [rsp + 8], rdi
            0x48, 0x83, 0xc4, 0x10, // 0x17 add rsp, 0x10
            0x5b, // 0x1b pop rbx
            0xc3, // 0x1c ret
        ];
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS64, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"var_10 = arg1".to_string()), "{shown:?}");
        // Padding can do nothing in other ways, as `lea esi, [esi]` that
        // 32-bit x86 pads with: here `lea rsi, [rsi]`.
        let mut code = code.to_vec();
        code.splice(0x11..0x12, [0x48, 0x8d, 0x36]);
        code[0x09] += 2;
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS64, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"var_10 = arg1".to_string()), "{shown:?}");
    }

    /// GCC knows that a function of the same file keeps an argument
    /// register, as `need_value` keeps `r9` in `exp2reg` of Lua for
    /// x86-64, and reads it after the call. The load into it stays a line
    /// of its own, which the compare and the second call read.
    #[test]
    fn an_argument_register_read_after_a_call_keeps_its_load() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x44, 0x8b, 0x4e, 0x14, // 0x1000 mov r9d, [rsi + 0x14]
            0x44, 0x39, 0xcf, // 0x1004 cmp edi, r9d
            0x74, 0x0d, // 0x1007 je 0x1016
            0xe8, 0x09, 0x00, 0x00, 0x00, // 0x1009 call 0x1017
            0x44, 0x89, 0xce, // 0x100e mov esi, r9d
            0xe8, 0x01, 0x00, 0x00, 0x00, // 0x1011 call 0x1017
            0xc3, // 0x1016 ret
            0x89, 0xf8, // 0x1017 mov eax, edi: the callee
            0x01, 0xf0, // 0x1019 add eax, esi
            0xc3, // 0x101b ret
        ];
        let callee = hereticus_image::Function {
            name: "local".into(),
            address: 0x1017,
            code: code[0x17..].to_vec(),
        };
        let functions = [callee];
        let (links, space) = (Links::default(), hereticus_memory::AddressSpace::default());
        let context = Context {
            links: &links,
            space: &space,
            functions: &functions,
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let (insns, _) = decode_all(&X86::BITS64, &code[..0x17], 0x1000);
        let shown: Vec<String> =
            hil_statements_in(&X86::BITS64, &code[..0x17], &insns, Some(context))
                .into_iter()
                .map(|line| line.text)
                .collect();
        assert_eq!(shown[0], "r9d = load.32 [arg2 + 0x14]", "{shown:?}");
    }

    /// A 64-bit read of a register that holds the low half of an argument,
    /// as `rax` after `mov eax, esi`, shows the half, and keeps the width
    /// of the read on the tree, so that the check shifts all 64 bits.
    #[test]
    fn a_wide_read_of_the_low_half_of_an_argument_keeps_its_width() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x89, 0xf0, // mov eax, esi
            0x48, 0xc1, 0xe0, 0x04, // shl rax, 4
            0x48, 0x89, 0x07, // mov [rdi], rax
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        let trees = hil_trees_in(&X86::BITS64, &code, &insns, None);
        let shown: Vec<String> = trees.iter().map(|(_, line)| line.to_string()).collect();
        assert_eq!(shown[0], "rax = arg2.32 << 4", "{shown:?}");
        let Line::Statements(statements) = &trees[0].1 else { panic!("a statement") };
        let [Statement::Assign { value: Expr::Binary(_, shifted, _), .. }] = statements.as_slice()
        else {
            panic!("a shift: {statements:?}")
        };
        let half = Box::new(n("arg2.32"));
        assert_eq!(**shifted, Expr::AtWidth { width: Width::Bits64, value: half });
    }

    /// A 32-bit load that folds into a read of a 64-bit register, as `r9`
    /// of PowerPC after `lwz`, keeps the width of the register on the tree,
    /// so that the check shifts all 64 bits.
    #[test]
    fn a_narrow_load_folded_into_a_whole_register_keeps_its_width() {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = [
            0x8123_0050_u32, // lwz r9, 0x50(r3)
            0x7929_0fa4,     // sldi r9, r9, 1
            0xf923_0068,     // std r9, 0x68(r3)
            0x4e80_0020,     // blr
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let (insns, _) = decode_all(&PowerPc::BIG64, &code, 0x1000);
        let trees = hil_trees_in(&PowerPc::BIG64, &code, &insns, None);
        let shown: Vec<String> = trees.iter().map(|(_, line)| line.to_string()).collect();
        assert_eq!(shown[0], "store.64 [arg1 + 0x68] = (load.32 [arg1 + 0x50]) << 1", "{shown:?}");
        let Line::Statements(statements) = &trees[0].1 else { panic!("a statement") };
        let [Statement::Store { values, .. }] = statements.as_slice() else {
            panic!("a store: {statements:?}")
        };
        let [Expr::Binary(_, shifted, _)] = values.as_slice() else {
            panic!("a shift: {values:?}")
        };
        assert!(matches!(**shifted, Expr::AtWidth { width: Width::Bits64, .. }), "{shifted:?}");
    }

    /// `ch` holds bits 8 to 15 of `rcx`, so a read of it after `mov ecx,
    /// esi` reads `arg2 u>> 8` at 8 bits, as in `_tr_tally` of zlib for
    /// x86-64, where `arg2.8` named the low byte.
    #[test]
    fn a_read_of_a_high_byte_shifts_the_role() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x89, 0xf1, // mov ecx, esi
            0x88, 0x2f, // mov byte ptr [rdi], ch
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS64, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["store.8 [arg1] = arg2 u>> 8", "return"]);
    }

    /// A value that a `cbz` tests and the path past it reads again stays,
    /// as `r3` of `luaO_fb2int` of Lua, which `subs r3, #1` reads.
    #[test]
    fn a_value_tested_by_cbz_and_read_past_it_stays() {
        use hereticus_il::arch::thumb::Thumb2;
        let halfwords: [u16; 9] =
            [0xf3c0, 0x03c4, 0xb123, 0xf000, 0x0007, 0x3b01, 0x3008, 0x4098, 0x4770];
        let code: Vec<u8> = halfwords.iter().flat_map(|half| half.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Thumb2, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Thumb2, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(
            shown,
            [
                "r3 = ubfx(arg1, 0x3, 0x5)",
                "if (r3 == 0) goto $+0xc",
                "r3 = r3 - 1",
                "r0 = (arg1 & 7) + 8",
                "r0 = r0 << r3",
                "return",
            ]
        );
    }

    /// A read of the stack pointer after the code moves it names the place
    /// it points to, as the high IL hides the move, as `&var_30` of
    /// `add r3, sp, r3, lsl 2` in `XMLUtil::ConvertUTF32ToUTF8` of
    /// TinyXML-2 for A32.
    #[test]
    fn a_read_of_the_moved_stack_pointer_names_a_place() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe92d_4010_u32, // push {r4, lr}
            0xe24d_d010,     // sub sp, sp, #0x10
            0xe08d_3100,     // add r3, sp, r0, lsl #2
            0xe593_0004,     // ldr r0, [r3, #4]
            0xe28d_d010,     // add sp, sp, #0x10
            0xe8bd_8010,     // pop {r4, pc}
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["r0 = load.32 [(&var_18 + (arg1 lsl 2)) + 0x4]", "return"]);
    }

    /// The sum of the stack pointer and a register that holds a constant
    /// names a place on the stack, as `add r1, sp, r2` after `mov r2, #4`
    /// in `DumpString` of Lua for A32.
    #[test]
    fn the_stack_pointer_and_a_constant_in_a_register_name_a_place() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe92d_4030_u32, // push {r4, r5, lr}
            0xe24d_d00c,     // sub sp, sp, #0xc
            0xe3a0_2004,     // mov r2, #4
            0xe08d_1002,     // add r1, sp, r2
            0xeb00_0040,     // bl $+0x108
            0xe28d_d00c,     // add sp, sp, #0xc
            0xe8bd_8030,     // pop {r4, r5, pc}
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["r2 = 4", "ret = $+0x108(arg1, &var_14)", "return"]);
    }

    /// An argument register that code after the call reads again keeps
    /// what it held, as GCC does where it knows that a local callee keeps
    /// it, as `a3` of `lua_insert` of Lua for MIPS16.
    #[test]
    fn an_argument_read_again_after_the_call_stays() {
        let shown = aarch64(&[
            0xaa00_03e3, // mov x3, x0
            0x9400_0040, // bl $+0x100
            0xf940_0460, // ldr x0, [x3, #8]
            0xd65f_03c0, // ret
        ]);
        assert_eq!(
            shown,
            ["$+0x100(arg1, arg2, arg3, arg1)", "x0 = load.64 [arg1 + 0x8]", "return"]
        );
    }

    /// An argument that a setting of a narrow register folds into, as the
    /// `esi` of `lea esi, [rdi - 1]`, keeps the width of that register, and
    /// prints as the value alone.
    #[test]
    fn an_argument_set_in_a_narrow_register_keeps_its_width() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x48, 0x8b, 0x07, // mov rax, qword ptr [rdi]
            0x8d, 0x77, 0xff, // lea esi, [rdi - 1]
            0xff, 0xd0, // call rax
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        let trees = hil_trees_in(&X86::BITS64, &code, &insns, None);
        let shown: Vec<String> = trees.iter().map(|(_, line)| line.to_string()).collect();
        assert_eq!(shown[0], "ret = (load.64 [arg1])(arg1, &[arg1 - 0x1])", "{shown:?}");
        let Line::Statements(statements) = &trees[0].1 else { panic!("a statement") };
        let [Statement::Call { arguments, .. }] = statements.as_slice() else {
            panic!("a call: {statements:?}")
        };
        assert!(
            matches!(&arguments[1], Expr::AtWidth { width: Width::Bits32, .. }),
            "{arguments:?}"
        );
    }

    /// Where two paths meet, a register that holds an argument on one and
    /// its low bits on the other holds the low bits.
    #[test]
    fn a_join_of_an_argument_and_its_low_bits_keeps_the_low_bits() {
        let low = Held::ArgumentLow(2, 32);
        assert_eq!(Held::Argument(2).join(&low), Some(low));
        assert_eq!(low.join(&Held::Argument(2)), Some(low));
        assert_eq!(low.join(&Held::ArgumentLow(2, 16)), Some(Held::ArgumentLow(2, 16)));
        assert_eq!(Held::Argument(1).join(&low), None);
        assert_eq!(Held::Result.join(&Held::ResultLow(8)), Some(Held::ResultLow(8)));
        assert_eq!(Held::Result.join(&Held::Argument(1)), None);
        assert_eq!(low.argument(), Some(2));
        assert_eq!(Held::Result.argument(), None);
    }

    /// A value folded into a read of a register narrower than a pointer, as
    /// `w0`, keeps the width of the register on the tree; a constant takes
    /// the width of what it computes with.
    #[test]
    fn a_fold_into_a_narrow_register_keeps_its_width() {
        let Line::Statements(statements) =
            one(branch(cmp(Relation::Greater, n("w0"), dec(0)), rel(0x8)))
        else {
            panic!("a statement")
        };
        let load = load(64, n("x1"));
        let w0 = Written::Register(reg("w0"));
        let folded =
            fold_tree(statements.clone(), &w0, Some(Width::Bits32), &load, &load).expect("a fold");
        assert_eq!(folded.to_string(), "if (load.64 [x1] > 0) goto $+0x8");
        let Line::Statements(folded) = folded else { panic!("a statement") };
        let [Statement::Branch { cond: Expr::Binary(_, left, _), .. }] = folded.as_slice() else {
            panic!("a branch on a relation: {folded:?}")
        };
        assert_eq!(**left, Expr::AtWidth { width: Width::Bits32, value: Box::new(load) });
        let constant = neg(hex(0x3f34));
        let folded =
            fold_tree(statements, &w0, Some(Width::Bits32), &constant, &constant).expect("a fold");
        assert_eq!(folded.to_string(), "if (-0x3f34 > 0) goto $+0x8");
        let Line::Statements(folded) = folded else { panic!("a statement") };
        let [Statement::Branch { cond: Expr::Binary(_, left, _), .. }] = folded.as_slice() else {
            panic!("a branch on a relation: {folded:?}")
        };
        assert_eq!(**left, constant);
    }

    /// PowerPC links its frame with `stwu` and saves `lr` through `r0`:
    /// none of it shows.
    #[test]
    fn the_link_register_of_powerpc_saves_through_r0() {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = [
            0x9421_ffe0_u32, // stwu r1, -0x20(r1)
            0x7c08_02a6,     // mflr r0
            0x9001_0024,     // stw r0, 0x24(r1)
            0x3881_0008,     // addi r4, r1, 8
            0x4800_0101,     // bl $+0x100
            0x8001_0024,     // lwz r0, 0x24(r1)
            0x3821_0020,     // addi r1, r1, 0x20
            0x7c08_03a6,     // mtlr r0
            0x4e80_0020,     // blr
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&PowerPc::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown.len(), 2, "{shown:?}");
        assert!(shown[0].ends_with("(arg1, &var_18)"), "{shown:?}");
    }

    /// `bgtlr` returns where the compare before it gives greater, and the
    /// caller reads `r3`, so the setting of `r3` stays.
    #[test]
    fn a_conditional_return_of_powerpc_reads_the_result() {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = [
            0x3864_0008_u32, // addi r3, r4, 8
            0x2c03_0000,     // cmpwi r3, 0
            0x4d81_0020,     // bgtlr
            0x3860_0000,     // li r3, 0
            0x4e80_0020,     // blr
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&PowerPc::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["r3 = arg2 + 8", "if (r3 > 0) return", "r3 = 0", "return"]);
    }

    /// `XMLNode::InsertEndChild` of tinyxml2 returns 0 on a condition, and
    /// passes the same 0 to the call after: the setting of `r0` stays.
    #[test]
    fn a_conditional_return_of_a32_reads_the_result() {
        let code: Vec<u8> = [
            0xe92d_4830_u32, // push {r4, r5, fp, lr}
            0xe3a0_0000,     // mov r0, #0
            0xe152_0001,     // cmp r2, r1
            0x18bd_8830,     // popne {r4, r5, fp, pc}
            0xeb00_0010,     // bl $+0x48
            0xe3a0_0001,     // mov r0, #1
            0xe8bd_8830,     // pop {r4, r5, fp, pc}
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown[..3], ["r0 = 0", "flags = compare(arg3, arg2)", "if (ne) return"]);
    }

    /// `invertjump` of Lua reads `x9`, and then branches on a compare of
    /// its low half: the load of `x9` stays.
    #[test]
    fn a_value_that_a_branch_names_at_another_width_stays() {
        let shown = aarch64(&[
            0xf940_0008, // ldr x8, [x0]
            0xb980_0829, // ldrsw x9, [x1, #8]
            0x7100_053f, // cmp w9, #1
            0x8b09_0908, // add x8, x8, x9, lsl #2
            0x5400_004b, // b.lt $+0x8
            0xf900_0008, // str x8, [x0]
            0xd65f_03c0, // ret
        ]);
        let set = shown.iter().position(|line| line == "x9 = sload.32 [arg2 + 0x8]");
        let test = shown.iter().position(|line| line.starts_with("if (w9 < 1)"));
        assert!(set.is_some() && set < test, "{shown:?}");
    }

    /// A branch after a jump tests the compare before the branch that goes
    /// to it, and not the compare before the jump, as `beq` after `b` in
    /// `gz_write` of zlib and `lua_objlen` of Lua for PowerPC.
    #[test]
    fn a_branch_after_a_jump_tests_the_compare_of_its_source() {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = [
            0x2c03_0000_u32, // 0x1000 cmpwi r3, 0
            0x4182_000c,     // 0x1004 beq $+0xc
            0x2c04_0001,     // 0x1008 cmpwi r4, 1
            0x4800_0010,     // 0x100c b $+0x10
            0x4182_0008,     // 0x1010 beq $+0x8
            0x3860_0001,     // 0x1014 li r3, 1
            0x4e80_0020,     // 0x1018 blr
            0x3860_0002,     // 0x101c li r3, 2
            0x4e80_0020,     // 0x1020 blr
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&PowerPc::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"if (arg1 == 0) goto $+0x8".to_string()), "{shown:?}");
    }

    /// `rldimi` keeps the bits of its destination outside the mask, so it
    /// reads the destination also where its source is the same register, as
    /// `rldimi r4, r4, 0x20, 0` in `luaX_setinput` of Lua for PowerPC.
    #[test]
    fn an_insert_into_its_own_source_reads_it_twice() {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = [
            0x7884_000e_u32, // rldimi r4, r4, 0x20, 0
            0xf883_0000,     // std r4, 0(r3)
            0x4e80_0020,     // blr
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let (insns, _) = decode_all(&PowerPc::BIG64, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&PowerPc::BIG64, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["store.64 [arg1] = rldimi(arg2, arg2, 0x20, 0)", "return"]);
    }

    /// A branch on `cr2` names what the compare on `cr2` wrote, and not a
    /// later compare on `cr0`, as `ble cr2` in `luaL_openlib` of Lua for
    /// PowerPC.
    #[test]
    fn a_branch_names_no_compare_of_another_field() {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = [
            0x2d04_0000_u32, // cmpwi cr2, r4, 0
            0x2c03_0000,     // cmpwi r3, 0
            0x4089_000c,     // ble cr2, $+0xc
            0x3860_0001,     // li r3, 1
            0x4e80_0020,     // blr
            0x3860_0002,     // li r3, 2
            0x4e80_0020,     // blr
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&PowerPc::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        // Nothing reads the flags of `cr0`, so their compare does not show,
        // and the branch names the compare on `cr2`.
        assert_eq!(shown, ["if (arg2 <= 0) goto $+0xc", "r3 = 1", "return", "r3 = 2", "return"]);
    }

    /// The high IL of big-endian PowerPC `words`.
    fn powerpc(words: &[u32]) -> Vec<String> {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
        hil_statements_in(&PowerPc::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect()
    }

    /// `luaB_unpack` of Lua branches on `cr2` a second time after a compare
    /// on `cr0`, where the register that `cr2` compared has a new value.
    #[test]
    fn a_compare_shows_where_a_later_line_reads_its_field() {
        let compare = "cr2 = compare(arg1, arg2)";
        let shown = powerpc(&[
            0x7d03_2000, // cmpw cr2, r3, r4
            0x4188_0018, // blt cr2, $+0x18
            0x8065_0000, // lwz r3, 0(r5)
            0x2c03_0000, // cmpwi r3, 0
            0x4182_000c, // beq $+0xc
            0x4089_0008, // ble cr2, $+0x8
            0x9065_0004, // stw r3, 4(r5)
            0x4e80_0020, // blr
        ]);
        assert_eq!(shown[0], compare, "{shown:?}");
        let shown = powerpc(&[
            0x7d03_2000, // cmpw cr2, r3, r4
            0x4188_0010, // blt cr2, $+0x10
            0x2c05_0000, // cmpwi r5, 0
            0x4182_0008, // beq $+0x8
            0x7c66_3a9e, // isel r3, r6, r7, 4*cr2+eq
            0x4e80_0020, // blr
        ]);
        assert_eq!(shown[0], compare, "{shown:?}");
    }

    /// An `isel` on `cr0` reads nothing of `cr2`.
    #[test]
    fn a_compare_hides_where_a_later_line_reads_another_field() {
        let shown = powerpc(&[
            0x7d03_2000, // cmpw cr2, r3, r4
            0x4188_000c, // blt cr2, $+0xc
            0x2c05_0000, // cmpwi r5, 0
            0x7c66_389e, // isel r3, r6, r7, eq
            0x4e80_0020, // blr
        ]);
        assert!(shown.iter().any(|line| line.contains("cr0.eq ?")), "{shown:?}");
        assert!(!shown.iter().any(|line| line.starts_with("cr2 =")), "{shown:?}");
    }

    /// PowerPC calls through `ctr`, which the IL prints as `bctrl`: the call
    /// shows what the code put in `ctr`, here the seventh argument, `r9`.
    #[test]
    fn a_call_through_ctr_shows_the_register() {
        use hereticus_il::arch::powerpc::PowerPc;
        let code: Vec<u8> = [
            0x7d29_03a6_u32, // mtctr r9
            0x4e80_0421,     // bctrl
            0x4e80_0020,     // blr
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        let (insns, _) = decode_all(&PowerPc::BIG, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&PowerPc::BIG, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["ret = (arg7)()", "return"]);
    }

    /// A call through a register that the code just loaded shows the load
    /// as its callee.
    #[test]
    fn a_call_through_a_loaded_register_shows_the_load() {
        let shown = aarch64(&[
            0xf940_0408, // ldr x8, [x0, #0x8]
            0xd63f_0100, // blr x8
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown, ["ret = (load.64 [arg1 + 0x8])()", "return"]);
    }

    /// A setting that reads a value set before it folds, and the value
    /// stays.
    #[test]
    fn a_value_that_a_folded_setting_reads_stays() {
        let shown = aarch64(&[
            0x5280_3701, // mov w1, #0x1b8
            0x1100_0c21, // add w1, w1, #3
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown, ["w1 = 0x1b8", "ret = $+0x100(arg1, w1 + 3)", "return"]);
    }

    /// A copy of what a call gave back is no `ret` after the next call.
    #[test]
    fn a_copy_of_a_result_is_no_result_after_the_next_call() {
        let shown = aarch64(&[
            0x9400_0040, // bl $+0x100
            0xaa00_03f3, // mov x19, x0
            0x9400_0040, // bl $+0x100
            0xaa13_03e0, // mov x0, x19
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown[1], "x19 = ret");
        assert_eq!(shown[3], "ret = $+0x100(x19)", "{shown:?}");
    }

    /// `blraa` reads its target and a modifier, so the callee stays the
    /// register it names.
    #[test]
    fn a_call_with_a_modifier_keeps_its_register() {
        let shown = aarch64(&[
            0xf940_0008, // ldr x8, [x0]
            0xf2ed_8451, // movk x17, #0x6c22, lsl #48
            0xd73f_0911, // blraa x8, x17
            0xd65f_03c0, // ret
        ]);
        assert!(shown.iter().any(|line| line.starts_with("x8 = ")), "{shown:?}");
        assert!(!shown.iter().any(|line| line.contains("(0x")), "{shown:?}");
    }

    /// What a call gave back passes on to the next call, though the code
    /// copies it first.
    #[test]
    fn a_result_passes_on_to_the_next_call() {
        let shown = aarch64(&[
            0x9400_0040, // bl $+0x100
            0xaa00_03f6, // mov x22, x0
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown, ["ret = $+0x100()", "x22 = ret", "ret = $+0x100(ret)", "return"]);
    }

    /// The setting of a register that a later call goes through again
    /// stays.
    #[test]
    fn a_target_that_a_later_call_reads_stays() {
        let shown = aarch64(&[
            0xf940_0015, // ldr x21, [x0]
            0xd63f_02a0, // blr x21
            0xd63f_02a0, // blr x21
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown[0], "x21 = load.64 [arg1]", "{shown:?}");
    }

    /// A call changes the argument registers, so the target of the call
    /// before it is no longer read and folds away.
    #[test]
    fn a_call_ends_the_life_of_an_argument_register() {
        let shown = aarch64(&[
            0xf940_0002, // ldr x2, [x0]
            0xd63f_0040, // blr x2
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown[0], "ret = (load.64 [arg1])()", "{shown:?}");
    }

    /// A callee of the binary reads as many arguments as its code reads
    /// before it writes them, whatever the caller sets.
    #[test]
    fn a_callee_of_the_binary_takes_the_arguments_its_code_reads() {
        let words: [u32; 6] = [
            0x5280_0020, // 0x1000 mov w0, #1
            0x5280_0041, // 0x1004 mov w1, #2
            0x5280_0062, // 0x1008 mov w2, #3
            0x9400_0002, // 0x100c bl 0x1014
            0xd65f_03c0, // 0x1010 ret
            0x8b01_0000, // 0x1014 add x0, x0, x1, the callee
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let callee = hereticus_image::Function {
            name: "add".into(),
            address: 0x1014,
            code: code[0x14..].to_vec(),
        };
        let functions = [callee];
        let (links, space) = (Links::default(), hereticus_memory::AddressSpace::default());
        let context = Context {
            links: &links,
            space: &space,
            functions: &functions,
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let (insns, _) = decode_all(&Aarch64, &code[..0x14], 0x1000);
        let shown: Vec<String> = hil_statements_in(&Aarch64, &code[..0x14], &insns, Some(context))
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["w2 = 3", "ret = add(1, 2)", "return"]);
        let convention = Aarch64
            .calling_convention(hereticus_arch::Abi::Unix)
            .expect("AArch64 has a convention");
        assert_eq!(
            arity_of_code(&Aarch64, convention, &code[0x14..], 0x1014),
            Some(Arity::Exact(2).into())
        );
    }

    /// A value folded into a read of a role at a width, as `ret.32`, keeps
    /// that width on the tree, and prints as the value alone.
    #[test]
    fn a_fold_into_a_read_at_a_width_keeps_the_width() {
        let Line::Statements(statements) =
            one(branch(cmp(Relation::Greater, n("ret.32"), dec(0)), rel(0x8)))
        else {
            panic!("a statement")
        };
        let call = Expr::Apply(Box::new(Expr::Name("f".to_string())), Vec::new());
        let folded = fold_tree(statements, &Written::Result, None, &call, &call).expect("a fold");
        assert_eq!(folded.to_string(), "if (f() > 0) goto $+0x8");
        let Line::Statements(folded) = folded else { panic!("a statement") };
        let [Statement::Branch { cond: Expr::Binary(_, left, _), .. }] = folded.as_slice() else {
            panic!("a branch on a relation: {folded:?}")
        };
        assert_eq!(**left, Expr::AtWidth { width: Width::Bits32, value: Box::new(call) });
        assert_eq!(at_read_width(&n("ret"), Expr::Name("x".into())), Expr::Name("x".into()));
    }

    /// A call of a function of the C library that never returns, as
    /// `longjmp`, ends its path, as a function of the binary with no way
    /// out does.
    #[test]
    fn a_call_of_longjmp_ends_its_path() {
        let words: [u32; 3] = [
            0x9400_0002, // 0x1000 bl 0x1008
            0xd65f_03c0, // 0x1004 ret
            0xd65f_03c0, // 0x1008 the callee
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Aarch64, &code[..8], 0x1000);
        let ending = |name: &str| {
            let callee = hereticus_image::Function {
                name: name.into(),
                address: 0x1008,
                code: code[8..].to_vec(),
            };
            let functions = [callee];
            let (links, space) = (Links::default(), hereticus_memory::AddressSpace::default());
            let context = Context {
                links: &links,
                space: &space,
                functions: &functions,
                paired: None,
                abi: hereticus_arch::Abi::Unix,
                calls: None,
            };
            ending_calls(&Aarch64, &insns, Some(context))
        };
        assert_eq!(ending("longjmp"), HashSet::from([0x1000]));
        assert!(ending("strlen").is_empty());
    }

    /// A function that stores each argument register from the second on,
    /// as `va_start` needs, takes a format and more.
    #[test]
    fn a_callee_that_stores_its_last_arguments_is_variadic() {
        let convention = Aarch64
            .calling_convention(hereticus_arch::Abi::Unix)
            .expect("AArch64 has a convention");
        let words: [u32; 6] = [
            0xa9bf_8be1, // stp x1, x2, [sp, #-0x8]!, as the top of a frame
            0xa9bf_93e3, // stp x3, x4, [sp, #-0x8]!
            0xa9bf_9be5, // stp x5, x6, [sp, #-0x8]!
            0xf81f_8fe7, // str x7, [sp, #-0x8]!
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(
            arity_of_code(&Aarch64, convention, &code, 0x1000),
            Some(Arity::AtLeast(1).into())
        );
        // A function that stores the one argument it names takes one.
        let one: Vec<u8> = [0xf81f_0fe0_u32, 0xd65f_03c0] // str x0, [sp, #-0x10]!; ret
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        assert_eq!(arity_of_code(&Aarch64, convention, &one, 0x1000), Some(Arity::Exact(1).into()));
    }

    /// The address of a function that the code keeps on the stack over a
    /// call names the call through the register it loads it back into.
    #[test]
    fn a_callee_kept_on_the_stack_names_its_call() {
        let words: [u32; 8] = [
            0xf000_001a, // 0x1000 adrp x26, 0x4000
            0xf940_075a, // 0x1004 ldr x26, [x26, #8]: strcmp
            0xd100_43ff, // 0x1008 sub sp, sp, #0x10
            0xf900_07fa, // 0x100c str x26, [sp, #8]
            0x9400_0040, // 0x1010 bl $+0x100
            0xf940_07e8, // 0x1014 ldr x8, [sp, #8]
            0xd63f_0100, // 0x1018 blr x8
            0xd65f_03c0, // 0x101c ret
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let links = Links::of_parts(
            vec![(0x4000, vec![0; 0x18])],
            std::collections::BTreeMap::from([(0x4008, "strcmp".to_string())]),
        );
        let space = hereticus_memory::AddressSpace::default();
        let context = Context {
            links: &links,
            space: &space,
            functions: &[],
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Aarch64, &code, &insns, Some(context))
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.iter().any(|line| line.starts_with("ret = strcmp(ret, x1)")), "{shown:?}");
    }

    /// A string that holds a `;` folds into the call that reads it, as
    /// any other value does.
    #[test]
    fn a_string_with_a_semicolon_folds_into_its_call() {
        let words: [u32; 6] = [
            0xf000_0002, // 0x1000 adrp x2, 0x4000
            0x9100_0042, // 0x1004 add x2, x2, #0
            0xaa13_03e0, // 0x1008 mov x0, x19
            0xaa14_03e1, // 0x100c mov x1, x20
            0x9400_0040, // 0x1010 bl $+0x100
            0xd65f_03c0, // 0x1014 ret
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        // A text starts after a NUL.
        let mut data = vec![0; 0x10];
        data.extend(b"./?.lua;./?/init.lua\0");
        let links = Links::of_parts(vec![(0x3ff0, data)], std::collections::BTreeMap::new());
        let space = hereticus_memory::AddressSpace::default();
        let context = Context {
            links: &links,
            space: &space,
            functions: &[],
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Aarch64, &code, &insns, Some(context))
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(
            shown.iter().any(|line| line.contains(r#", &"./?.lua;./?/init.lua")"#)),
            "{shown:?}"
        );
    }

    #[test]
    fn a_load_from_a_named_slot_loads_a_function() {
        assert_eq!(loaded_function(&one(set("x26", load(64, slot("strcmp"))))), Some("strcmp"));
        assert_eq!(loaded_function(&one(set("x0", load(64, abs(0x50990))))), None, "an address");
        assert_eq!(loaded_function(&one(set("x0", load(64, add(n("x1"), hex(0x8)))))), None);
        assert_eq!(loaded_function(&one(store(64, slot("strcmp"), vec![n("x0")]))), None);
        assert_eq!(loaded_function(&one(set("x0", add(load(64, slot("strcmp")), dec(1))))), None);
        let conditional = one(when(ConditionCode::Eq, vec![set("r3", load(32, slot("free")))]));
        assert_eq!(loaded_function(&conditional), Some("free"));
    }

    /// A load that overwrites its index moves its base first. What the base
    /// held before folds into the move alone, also under a condition.
    #[test]
    fn a_value_folds_into_no_read_after_its_register_changes() {
        use hereticus_il::arch::arm32::Arm32;
        let shown = |words: &[u32]| {
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let (insns, _) = decode_all(&Arm32, &code, 0x1000);
            hil_statements_in(&Arm32, &code, &insns, None)
                .into_iter()
                .map(|line| line.text)
                .collect::<Vec<String>>()
        };
        let lines = shown(&[
            0xe1a0_5000, // mov r5, r0
            0xe7b5_1001, // ldr r1, [r5, r1]!
            0xe585_1004, // str r1, [r5, #4]
            0xe12f_ff1e, // bx lr
        ]);
        assert_eq!(lines[0], "r5 = arg1 + arg2; r1 = load.32 [r5]", "{lines:?}");
        let lines = shown(&[
            0xe352_0000, // cmp r2, #0
            0x17b0_1001, // ldrne r1, [r0, r1]!
            0xe580_1004, // str r1, [r0, #4]
            0xe12f_ff1e, // bx lr
        ]);
        let moved = "r0 = arg1 + arg2; r1 = load.32 [r0]";
        assert!(lines.iter().any(|line| line.ends_with(moved)), "{lines:?}");
    }

    /// A value that a compare reads folds into the branch that shows the
    /// compare.
    #[test]
    fn a_compared_value_folds_into_its_branch() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe590_3014_u32, // ldr r3, [r0, #0x14]
            0xe353_0000,     // cmp r3, #0
            0x1a00_0000,     // bne $+0x8
            0xe12f_ff1e,     // bx lr
            0xe350_0000,     // cmp r0, #0
            0x0a00_0000,     // beq $+0x8
            0xe12f_ff1e,     // bx lr
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown[0], "if ((load.32 [arg1 + 0x14]) != 0) goto $+0x8", "{shown:?}");
        assert_eq!(shown[2], "if (arg1 == 0) goto $+0x8", "the return reads no `r0` there");
    }

    #[test]
    fn an_operation_on_two_constants_is_worked_out() {
        let worked = |statement| simplified_statements(vec![statement])[0].to_string();
        let mask = group(bin(BinaryOp::Or, hex(0x7fff_0000), hex(0xfff1)));
        let test = group(cmp(Relation::UnsignedLess, n("arg3"), mask));
        assert_eq!(
            worked(branch(cmp(Relation::Equal, test, dec(0)), rel(0x8))),
            "if ((arg3 u< 0x7ffffff1) == 0) goto $+0x8"
        );
        let sum = group(add(neg(hex(0x10000)), hex(0x760f)));
        assert_eq!(worked(set("a3", add(n("arg4"), sum))), "a3 = arg4 - 0x89f1");
        let other = load(32, add(addr("other"), hex(0x44)));
        assert_eq!(worked(set("v0", other)), "v0 = load.32 [other + 0x44]");
        let bss = load(32, group(add(addr(".bss"), hex(0x20))));
        assert_eq!(worked(set("v0", bss)), "v0 = load.32 [.bss + 0x20]");
        assert_eq!(worked(set("v0", load(32, add(dec(0), hex(0x20))))), "v0 = load.32 [0x20]");
        let far = load(32, add(abs(0x44_0000), neg(hex(0x38c0))));
        assert_eq!(worked(set("s1", far)), "s1 = load.32 [@0x43c740]", "an address and a distance");
        let bits = group(bin(BinaryOp::Or, group(shift(Shift::Left, dec(1), dec(4))), dec(3)));
        assert_eq!(worked(set("w0", bits)), "w0 = 0x13");
        assert_eq!(worked(set("x0", group(add(n("x1"), dec(2))))), "x0 = (x1 + 2)");
        assert!(names_register("v0 = v0 + 4", "v0"));
        assert!(!names_register("x = 0xa2", "a2"));
    }

    /// A copy of a result that a later statement reads as `ret` keeps the
    /// call that names `ret`.
    #[test]
    fn a_result_that_a_copy_keeps_stays_named() {
        let shown = aarch64(&[
            0x9400_0040, // bl $+0x100
            0xaa00_03e2, // mov x2, x0
            0xb900_0022, // str w2, [x1]
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown[..2], ["ret = $+0x100()", "x2 = ret"], "{shown:?}");
    }

    /// A load of an argument from the place the code stored it shows no
    /// line: each read of the register shows the argument.
    #[test]
    fn a_load_of_a_stored_argument_shows_no_line() {
        let shown = aarch64(&[
            0xf81f_0fe1, // str x1, [sp, #-0x10]!
            0xf940_03e2, // ldr x2, [sp]
            0xb940_0440, // ldr w0, [x2, #4]
            0x9100_43ff, // add sp, sp, #0x10
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown, ["var_10 = arg2", "w0 = load.32 [arg2 + 0x4]", "return"]);
    }

    /// A copy that runs on a condition leaves the register holding one of
    /// two values, so no read of it shows the argument.
    #[test]
    fn a_conditional_copy_names_no_role() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe350_0000_u32, // cmp r0, #0
            0x01a0_4001,     // moveq r4, r1
            0xe594_0000,     // ldr r0, [r4]
            0xe12f_ff1e,     // bx lr
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"if (eq) r4 = arg2".to_string()), "{shown:?}");
        assert!(shown.contains(&"r0 = load.32 [r4]".to_string()), "{shown:?}");
    }

    /// A value does not fold into a call that runs on a condition where the
    /// path past the call reads it.
    #[test]
    fn a_value_does_not_fold_past_a_conditional_call() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe591_3000_u32, // ldr r3, [r1]
            0xe350_0000,     // cmp r0, #0
            0x1b00_0040,     // blne $+0x108
            0xe583_5000,     // str r5, [r3]
            0xe12f_ff1e,     // bx lr
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"r3 = load.32 [arg2]".to_string()), "{shown:?}");
    }

    /// A call that runs on a condition shows the arguments it reads, as
    /// one that always runs does.
    #[test]
    fn a_conditional_call_shows_its_arguments() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe594_0044_u32, // ldr r0, [r4, #0x44]
            0xe350_0000,     // cmp r0, #0
            0x1b00_0040,     // blne $+0x108
            0xe3a0_0000,     // mov r0, #0
            0xe12f_ff1e,     // bx lr
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(
            shown,
            [
                "r0 = load.32 [r4 + 0x44]",
                "flags = compare(r0, 0)",
                "if (ne) $+0x108(r0)",
                "r0 = 0",
                "return"
            ]
        );
    }

    /// A setting on the condition of a call folds into it, unless the flags
    /// change between the two.
    #[test]
    fn a_setting_on_the_condition_of_a_call_folds_into_it() {
        use hereticus_il::arch::arm32::Arm32;
        let shown = |words: &[u32]| -> Vec<String> {
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let (insns, _) = decode_all(&Arm32, &code, 0x1000);
            hil_statements_in(&Arm32, &code, &insns, None)
                .into_iter()
                .map(|line| line.text)
                .collect()
        };
        let same = shown(&[
            0xe1a0_4000, // mov r4, r0
            0xe351_0000, // cmp r1, #0
            0x21a0_0004, // movhs r0, r4
            0x2b00_0040, // blhs $+0x108
            0xe3a0_0000, // mov r0, #0
            0xe12f_ff1e, // bx lr
        ]);
        assert!(same.contains(&"if (hs) $+0x108(arg1)".to_string()), "{same:?}");
        let other = shown(&[
            0xe1a0_4000, // mov r4, r0
            0xe351_0000, // cmp r1, #0
            0x21a0_0004, // movhs r0, r4
            0x1b00_0040, // blne $+0x108
            0xe3a0_0000, // mov r0, #0
            0xe12f_ff1e, // bx lr
        ]);
        assert!(other.contains(&"if (hs) r0 = arg1".to_string()), "{other:?}");
        let flags = shown(&[
            0xe1a0_4000, // mov r4, r0
            0xe351_0000, // cmp r1, #0
            0x21a0_0004, // movhs r0, r4
            0xe352_0000, // cmp r2, #0
            0x2b00_0040, // blhs $+0x108
            0xe3a0_0000, // mov r0, #0
            0xe12f_ff1e, // bx lr
        ]);
        assert!(flags.contains(&"if (hs) r0 = arg1".to_string()), "{flags:?}");
    }

    /// The result of a call that runs on a condition does not fold into a
    /// later line: where the call does not run, the register keeps its value.
    #[test]
    fn the_result_of_a_conditional_call_does_not_fold() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe351_0000_u32, // cmp r1, #0
            0x1b00_0040,     // blne $+0x108
            0xe584_0000,     // str r0, [r4]
            0xe12f_ff1e,     // bx lr
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"store.32 [r4] = r0".to_string()), "{shown:?}");
    }

    /// A register set between the pushes of a call to the address of a
    /// place on the stack shows its setting, where a later read shows the
    /// register by its name.
    #[test]
    fn a_stack_address_set_between_pushes_shows_where_a_merge_reads_it() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x83, 0xec, 0x20, // sub esp, 0x20
            0x8d, 0x44, 0x24, 0x18, // lea eax, [esp + 0x18]
            0x51, // push ecx
            0x55, // push ebp
            0x89, 0xc5, // mov ebp, eax
            0x50, // push eax
            0xe8, 0x40, 0x00, 0x00, 0x00, // call $+0x45, a function past the code
            0x83, 0xc4, 0x0c, // add esp, 0xc
            0x85, 0xc9, // test ecx, ecx
            0x74, 0x05, // je $+7
            0xbd, 0x04, 0x00, 0x00, 0x00, // mov ebp, 4
            0x89, 0xe8, // mov eax, ebp
            0x83, 0xc4, 0x20, // add esp, 0x20
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS32, &code, &insns, None)
            .into_iter()
            .map(|line| format!("{:#x} {}", line.address, line.text))
            .collect();
        assert!(shown.iter().any(|line| line.starts_with("0x1009 ")), "{shown:#?}");
    }

    /// A push that makes room in the frame, as Clang's `push eax`, passes
    /// no argument in the register. A push that passes it on to a call
    /// does.
    #[test]
    fn a_push_that_makes_room_takes_no_argument_in_its_register() {
        use hereticus_il::arch::x86::X86;
        let convention =
            X86::BITS32.calling_convention(hereticus_arch::Abi::Unix).expect("x86 has an ABI");
        let makes_room = [
            0x50, // push eax
            0x8b, 0x41, 0x04, // mov eax, [ecx + 4]
            0x59, // pop ecx
            0xc3, // ret
        ];
        let takes = arity_of_code(&X86::BITS32, convention, &makes_room, 0x2000);
        assert_eq!(takes.map(|takes| takes.in_registers), Some(LocalRegisters::Fastcc(1)));
        let passes = [
            0x50, // push eax
            0xe8, 0x10, 0x00, 0x00, 0x00, // call $+0x15, a function past the code
            0x83, 0xc4, 0x04, // add esp, 4
            0xc3, // ret
        ];
        let takes = arity_of_code(&X86::BITS32, convention, &passes, 0x2000);
        assert_eq!(takes.map(|takes| takes.in_registers), Some(LocalRegisters::Regparm(1)));
    }

    /// A value folds past no write of a register that an earlier fold put
    /// in it.
    #[test]
    fn a_value_does_not_fold_past_a_write_of_what_it_names() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x8b, 0x10, // mov edx, [eax]
            0x8b, 0x52, 0x18, // mov edx, [edx + 0x18]
            0x8b, 0x40, 0x04, // mov eax, [eax + 4]
            0x89, 0x02, // mov [edx], eax
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"edx = load.32 [(load.32 [eax]) + 0x18]".to_string()), "{shown:?}");
    }

    /// A callee in memory takes no value that reads a register written
    /// before the call.
    #[test]
    fn a_callee_in_memory_takes_no_value_past_a_write_of_what_it_reads() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x8b, 0x07, // mov eax, [edi]
            0x8b, 0x7f, 0x20, // mov edi, [edi + 0x20]
            0x55, // push ebp
            0xff, 0x10, // call [eax]
            0x83, 0xc4, 0x04, // add esp, 4
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"eax = load.32 [edi]".to_string()), "{shown:?}");
    }

    /// A place on the stack that a later call passes without a store of
    /// its own holds the value of the store before the first call.
    #[test]
    fn a_place_a_later_call_passes_again_is_passed_unset() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x89, 0x34, 0x24, // mov [esp], esi
            0xe8, 0x20, 0x00, 0x00, 0x00, // call $+0x25
            0x89, 0x44, 0x24, 0x04, // mov [esp + 4], eax
            0xe8, 0x20, 0x00, 0x00, 0x00, // call $+0x25
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let printed = instruction_trees(&X86::BITS32, &code, &insns, None);
        let convention =
            X86::BITS32.calling_convention(hereticus_arch::Abi::Unix).expect("x86 has an ABI");
        let lifts = insns.iter().map(hereticus_il::arch::lift_named).collect();
        let body =
            Body::new(&X86::BITS32, convention, &insns, &printed, lifts, &KnownFlow::default());
        let folds = folds(&X86::BITS32, &insns);
        let mut sites: Vec<CallSite> = (0..insns.len())
            .filter_map(|index| body.call_site(index, &printed, &printed, &folds))
            .collect();
        assert_eq!(sites.len(), 2);
        // The callees say that each reads two arguments.
        for site in &mut sites {
            site.count = 2;
        }
        let at_call = body.stack_at(sites[0].index).expect("a known stack pointer");
        assert_eq!(
            sites.iter().map(|site| body.stack_at(site.index)).collect::<Vec<_>>(),
            [Some(at_call), Some(at_call)]
        );
        // The first call does not set its second place, and the second call
        // does not set its first.
        assert_eq!(body.passed_unset(&sites), HashSet::from([at_call, at_call + 4]));
    }

    /// A value that an earlier fold put a load in folds past no store.
    #[test]
    fn a_value_holding_a_folded_load_folds_past_no_store() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe594_3008_u32, // ldr r3, [r4, #8]
            0xe283_3010,     // add r3, r3, #16
            0xe585_2000,     // str r2, [r5]
            0xe584_3008,     // str r3, [r4, #8]
            0xe12f_ff1e,     // bx lr
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"r3 = (load.32 [r4 + 0x8]) + 0x10".to_string()), "{shown:?}");
    }

    /// A push of a register that no call keeps is no save: on 32-bit x86
    /// it passes an argument.
    #[test]
    fn a_push_of_a_register_no_call_keeps_is_an_argument() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x50, // push eax, as it came in
            0xe8, 0x1b, 0x00, 0x00, 0x00, // call $+0x20, a function past the code
            0x83, 0xc4, 0x04, // add esp, 4
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["ret = $+0x20(eax)", "return"]);
    }

    /// A load of a saved register into another register reads it: it is no
    /// restore.
    #[test]
    fn a_load_of_a_saved_value_into_another_register_shows() {
        let shown = aarch64(&[
            0xf81f_0ff3, // str x19, [sp, #-0x10]!
            0xf940_03e0, // ldr x0, [sp]
            0xf841_07f3, // ldr x19, [sp], #0x10
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown, ["x0 = var_10", "return"]);
    }

    /// A wide store changes the narrow places inside it.
    #[test]
    fn a_wide_store_changes_the_places_inside_it() {
        let shown = aarch64(&[
            0xd100_43ff, // sub sp, sp, #0x10
            0xb900_0fe0, // str w0, [sp, #0xc]
            0xf900_07e1, // str x1, [sp, #0x8]
            0xb940_0fe2, // ldr w2, [sp, #0xc]
            0xb940_0440, // ldr w0, [x2, #4]
            0x9100_43ff, // add sp, sp, #0x10
            0xd65f_03c0, // ret
        ]);
        assert!(!shown.iter().any(|line| line.contains("[arg1 + 0x4]")), "{shown:?}");
    }

    /// A store to a place above the stack pointer that the code loads from
    /// again keeps its line, though the call may take it as an argument.
    #[test]
    fn a_store_to_a_local_that_is_read_again_stays() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x83, 0xec, 0x08, // sub esp, 8
            0xc7, 0x44, 0x24, 0x04, 0x07, 0x00, 0x00, 0x00, // mov dword [esp + 4], 7
            0xc7, 0x04, 0x24, 0x05, 0x00, 0x00, 0x00, // mov dword [esp], 5
            0xe8, 0x1b, 0x00, 0x00, 0x00, // call $+0x20, a function past the code
            0x8b, 0x44, 0x24, 0x04, // mov eax, [esp + 4]
            0x83, 0xc4, 0x08, // add esp, 8
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.contains(&"var_4 = 7".to_string()), "{shown:?}");
        assert!(shown.iter().any(|line| line.contains("(5, var_4)")), "{shown:?}");
    }

    /// x86-64 code of Windows takes its first argument in `rcx`, where
    /// System V passes the fourth.
    #[test]
    fn x86_64_of_windows_names_its_arguments_by_its_abi() {
        use hereticus_il::arch::x86::X86;
        let code = [0x8b, 0x41, 0x10, 0xc3]; // mov eax, [rcx + 0x10]; ret
        let (insns, _) = decode_all(&X86::BITS64, &code, 0x1000);
        let (links, space) = (Links::default(), hereticus_memory::AddressSpace::default());
        let context = |abi| Context {
            links: &links,
            space: &space,
            functions: &[],
            paired: None,
            abi,
            calls: None,
        };
        let shown = |abi| -> Vec<String> {
            hil_statements_in(&X86::BITS64, &code, &insns, Some(context(abi)))
                .into_iter()
                .map(|line| line.text)
                .collect()
        };
        assert_eq!(shown(hereticus_arch::Abi::Windows)[0], "eax = load.32 [arg1 + 0x10]");
        assert_eq!(shown(hereticus_arch::Abi::Unix)[0], "eax = load.32 [arg4 + 0x10]");
    }

    /// GCC passes the first arguments of a local function in `eax`, `edx`
    /// and `ecx` on 32-bit x86: the callee reads them before it writes
    /// them, so the call shows them first.
    #[test]
    fn a_local_function_of_x86_takes_registers() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0xb8, 0x05, 0x00, 0x00, 0x00, // 0x1000 mov eax, 5
            0xba, 0x07, 0x00, 0x00, 0x00, // 0x1005 mov edx, 7
            0x6a, 0x09, // 0x100a push 9
            0xe8, 0x04, 0x00, 0x00, 0x00, // 0x100c call 0x1015
            0x83, 0xc4, 0x04, // 0x1011 add esp, 4
            0xc3, // 0x1014 ret
            0x01, 0xd0, // 0x1015 add eax, edx: the callee
            0x03, 0x44, 0x24, 0x04, // 0x1017 add eax, [esp + 4]
            0xc3, // 0x101b ret
        ];
        let callee = hereticus_image::Function {
            name: "local".into(),
            address: 0x1015,
            code: code[0x15..].to_vec(),
        };
        let functions = [callee];
        let (links, space) = (Links::default(), hereticus_memory::AddressSpace::default());
        let context = Context {
            links: &links,
            space: &space,
            functions: &functions,
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        };
        let (insns, _) = decode_all(&X86::BITS32, &code[..0x15], 0x1000);
        let shown: Vec<String> =
            hil_statements_in(&X86::BITS32, &code[..0x15], &insns, Some(context))
                .into_iter()
                .map(|line| line.text)
                .collect();
        assert_eq!(shown, ["ret = local(5, 7, 9)", "return"]);
        // `xor eax, eax` sets `eax` and reads nothing of it.
        let zeroing = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
        let convention =
            X86::BITS32.calling_convention(hereticus_arch::Abi::Unix).expect("x86 has an ABI");
        let takes = arity_of_code(&X86::BITS32, convention, &zeroing, 0x2000);
        assert_eq!(
            takes,
            Some(Takes { arity: Arity::Exact(0), in_registers: LocalRegisters::None })
        );
        // A return and a jump out read the result register, which is no
        // argument: an import thunk takes none in registers.
        let thunk = [0xff, 0x25, 0x94, 0x20, 0x00, 0x10]; // jmp [0x10002094]
        let takes = arity_of_code(&X86::BITS32, convention, &thunk, 0x2000);
        assert_eq!(
            takes,
            Some(Takes { arity: Arity::AtLeast(0), in_registers: LocalRegisters::None })
        );
        let takes = arity_of_code(&X86::BITS32, convention, &[0xc3], 0x2000);
        assert_eq!(
            takes,
            Some(Takes { arity: Arity::Exact(0), in_registers: LocalRegisters::None })
        );
    }

    /// The arguments set for the call at `index` of `code`, decoded by
    /// `arch` at 0x1000.
    fn arguments_set_at(arch: &dyn Arch, code: &[u8], index: usize) -> usize {
        let (insns, _) = decode_all(arch, code, 0x1000);
        let next = successors(&insns, |insn| arch.delay_slots(insn));
        let entries = entries_of(&next);
        let lifts: Vec<Option<Lifted>> = insns
            .iter()
            .map(|insn| hereticus_il::arch::lift_named(insn).map(|n| n.lifted))
            .collect();
        let convention = arch.calling_convention(hereticus_arch::Abi::Unix).expect("an ABI");
        Calls { insns: &insns, next: &next, entries: &entries, lifts: &lifts }
            .arguments_set(index, arch, convention)
    }

    /// A call through an argument register passes no argument there or
    /// after it, as zlib's `inflateEnd` calls `zfree` through `r2`.
    #[test]
    fn a_call_through_an_argument_register_passes_none_from_there() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe591_3038_u32, // ldr r3, [r1, #0x38]
            0xe353_0000,     // cmp r3, #0
            0x0a00_0004,     // beq $+0x18
            0xe1a0_1003,     // mov r1, r3
            0xe594_2024,     // ldr r2, [r4, #0x24]
            0xe594_0028,     // ldr r0, [r4, #0x28]
            0xe12f_ff32,     // blx r2
            0xe12f_ff1e,     // bx lr
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&Arm32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert!(shown.iter().any(|line| line.ends_with("(load.32 [r4 + 0x28], r3)")), "{shown:?}");
    }

    /// A register that the code sets and then reads for itself before the
    /// call is no argument, and a delay slot of the call before runs before
    /// that call.
    #[test]
    fn a_call_sets_the_registers_it_passes() {
        let words =
            |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        let set = words(&[
            0x5280_0020, // mov w0, #1
            0x5280_0041, // mov w1, #2
            0x9400_0040, // bl $+0x100
        ]);
        assert_eq!(arguments_set_at(&Aarch64, &set, 2), 2);
        let read = words(&[
            0x5280_00a1, // mov w1, #5
            0x1100_0423, // add w3, w1, #1
            0xb900_03e3, // str w3, [sp]
            0x9400_0040, // bl $+0x100
        ]);
        assert_eq!(arguments_set_at(&Aarch64, &read, 3), 0);
        let code: Vec<u8> = [
            0x0c00_0400_u32, // jal 0x1000
            0x0200_2025,     // move a0, s0: the slot of the first call
            0x0c00_0400,     // jal 0x1000
            0x0000_0000,     // nop
        ]
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();
        assert_eq!(arguments_set_at(&Mips32::BIG, &code, 2), 0);
        assert_eq!(arguments_set_at(&Mips32::BIG, &code, 0), 1);
    }

    /// The result register of AArch64 is its first argument register: a
    /// function that only returns reads no argument.
    #[test]
    fn a_return_reads_no_argument_of_the_callee() {
        let convention =
            Aarch64.calling_convention(hereticus_arch::Abi::Unix).expect("AArch64 has an ABI");
        let ret = 0xd65f_03c0_u32.to_le_bytes(); // ret
        let takes = arity_of_code(&Aarch64, convention, &ret, 0x2000);
        assert_eq!(takes, Some(Arity::Exact(0).into()));
    }

    /// An operation on a place in memory reads the place: it moves no value
    /// between a register and the place, as a load or a store does.
    #[test]
    fn an_operation_on_a_place_moves_no_value_into_it() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x83, 0xec, 0x08, // sub esp, 8
            0x89, 0x04, 0x24, // mov [esp], eax
            0x01, 0x04, 0x24, // add [esp], eax
            0x8b, 0x0c, 0x24, // mov ecx, [esp]
            0x8b, 0x01, // mov eax, [ecx]
            0x83, 0xc4, 0x08, // add esp, 8
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let printed = instruction_trees(&X86::BITS32, &code, &insns, None);
        let convention =
            X86::BITS32.calling_convention(hereticus_arch::Abi::Unix).expect("x86 has an ABI");
        let lifts = insns.iter().map(hereticus_il::arch::lift_named).collect();
        let body =
            Body::new(&X86::BITS32, convention, &insns, &printed, lifts, &KnownFlow::default());
        // After the add, the place holds no copy of what `eax` held.
        assert_ne!(body.holding[3].get(&Place::Slot(-8)), body.holding[1].reg(Reg::General(0)));
    }

    /// A copy back into a register of what it held at the entry restores
    /// it only where the caller gets the register back.
    #[test]
    fn a_copy_back_restores_only_a_kept_register() {
        use hereticus_il::arch::x86::X86;
        let upkeep = |code: &[u8]| {
            let (insns, _) = decode_all(&X86::BITS32, code, 0x1000);
            let printed = instruction_trees(&X86::BITS32, code, &insns, None);
            let convention =
                X86::BITS32.calling_convention(hereticus_arch::Abi::Unix).expect("x86 has an ABI");
            let lifts = insns.iter().map(hereticus_il::arch::lift_named).collect();
            Body::new(&X86::BITS32, convention, &insns, &printed, lifts, &KnownFlow::default())
                .frame_upkeep()
        };
        let kept = [
            0x89, 0xdd, // mov ebp, ebx
            0x89, 0xeb, // mov ebx, ebp
            0xc3, // ret
        ];
        assert!(upkeep(&kept)[1]);
        let not_kept = [
            0x89, 0xcd, // mov ebp, ecx
            0x89, 0xe9, // mov ecx, ebp
            0xc7, 0x41, 0x20, 0xff, 0xff, 0xff, 0xff, // mov dword [ecx + 0x20], -1
            0xc3, // ret
        ];
        assert!(!upkeep(&not_kept)[1]);
    }

    /// Code with no return and no jump out never returns, as a call of
    /// `panic` and the padding after it.
    #[test]
    fn code_with_no_way_out_never_returns() {
        use hereticus_il::arch::x86::X86;
        let decoded = |code: &[u8]| decode_all(&X86::BITS32, code, 0x1000).0;
        let code = 0x1000..0x1100;
        let panics = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xcc]; // call $+0x100; int3
        assert!(never_returns(&decoded(&panics), code.clone()));
        let loops = [0x90, 0xeb, 0xfd]; // nop; jmp $-1
        assert!(never_returns(&decoded(&loops), code.clone()));
        assert!(!never_returns(&decoded(&[0xc3]), code.clone())); // ret
        let tail_call = [0xe9, 0xfb, 0x00, 0x00, 0x00]; // jmp $+0x100
        assert!(!never_returns(&decoded(&tail_call), code.clone()));
        assert!(!never_returns(&decoded(&[0xff, 0xe0]), code)); // jmp eax
    }

    /// A call of a function that never returns ends its path.
    #[test]
    fn a_call_that_never_returns_ends_its_path() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0xe8, 0x10, 0x00, 0x00, 0x00, // call $+0x15
            0x90, // nop
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let printed = instruction_trees(&X86::BITS32, &code, &insns, None);
        let convention =
            X86::BITS32.calling_convention(hereticus_arch::Abi::Unix).expect("x86 has an ABI");
        let lift = || insns.iter().map(hereticus_il::arch::lift_named).collect();
        let known = KnownFlow { ending_calls: HashSet::from([0x1000]), ..KnownFlow::default() };
        let body = Body::new(&X86::BITS32, convention, &insns, &printed, lift(), &known);
        assert!(body.next[0].is_empty());
        let body =
            Body::new(&X86::BITS32, convention, &insns, &printed, lift(), &KnownFlow::default());
        assert_eq!(body.next[0], [1]);
    }

    /// The code after a call that never returns is no target of a jump
    /// through a register, as code that no edge reaches is.
    #[test]
    fn a_jump_through_a_register_does_not_reach_past_an_ending_call() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x85, 0xc0, // test eax, eax
            0x74, 0x07, // je $+9
            0xe8, 0x10, 0x00, 0x00, 0x00, // call $+0x15
            0x31, 0xc0, // xor eax, eax
            0xff, 0xe0, // jmp eax
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let printed = instruction_trees(&X86::BITS32, &code, &insns, None);
        let convention =
            X86::BITS32.calling_convention(hereticus_arch::Abi::Unix).expect("x86 has an ABI");
        let lifts = insns.iter().map(hereticus_il::arch::lift_named).collect();
        let known = KnownFlow { ending_calls: HashSet::from([0x1004]), ..KnownFlow::default() };
        let body = Body::new(&X86::BITS32, convention, &insns, &printed, lifts, &known);
        assert_eq!(body.next[4], [5]);
    }

    /// The frame pointer comes from the stack pointer where it holds what
    /// it held at the entry. After it took another value, the same
    /// instruction is code.
    #[test]
    fn a_frame_pointer_is_made_only_from_its_entry_value() {
        use hereticus_il::arch::x86::X86;
        let upkeep = |code: &[u8]| {
            let (insns, _) = decode_all(&X86::BITS32, code, 0x1000);
            let printed = instruction_trees(&X86::BITS32, code, &insns, None);
            let convention =
                X86::BITS32.calling_convention(hereticus_arch::Abi::Unix).expect("x86 has an ABI");
            let lifts = insns.iter().map(hereticus_il::arch::lift_named).collect();
            Body::new(&X86::BITS32, convention, &insns, &printed, lifts, &KnownFlow::default())
                .frame_upkeep()
        };
        let frame = [
            0x55, // push ebp
            0x89, 0xe5, // mov ebp, esp
            0x5d, // pop ebp
            0xc3, // ret
        ];
        assert!(upkeep(&frame)[1]);
        let code = [
            0xbd, 0x01, 0x00, 0x00, 0x00, // mov ebp, 1
            0x8d, 0x6c, 0x24, 0x14, // lea ebp, [esp + 0x14]
            0x89, 0x4d, 0x00, // mov [ebp], ecx
            0xc3, // ret
        ];
        assert!(!upkeep(&code)[1]);
        // A frame pointer points at or below the entry. Above it lie the
        // arguments, as `lea ebp, [esp + 0xc]` takes the address of the
        // second, as a function with a list of arguments does.
        let arguments = [
            0x55, // push ebp
            0x8d, 0x6c, 0x24, 0x0c, // lea ebp, [esp + 0xc]
            0x89, 0xe8, // mov eax, ebp
            0x5d, // pop ebp
            0xc3, // ret
        ];
        assert!(!upkeep(&arguments)[1]);
    }

    /// The prologue makes the frame pointer before any call. After a call,
    /// `rbp` made from the stack pointer is code, as Clang's end of a
    /// buffer on the stack, which a compare reads.
    #[test]
    fn a_frame_pointer_is_made_only_before_a_call() {
        use hereticus_il::arch::x86::X86;
        let upkeep = |code: &[u8]| {
            let (insns, _) = decode_all(&X86::BITS64, code, 0x1000);
            let printed = instruction_trees(&X86::BITS64, code, &insns, None);
            let convention =
                X86::BITS64.calling_convention(hereticus_arch::Abi::Unix).expect("x86 has an ABI");
            let lifts = insns.iter().map(hereticus_il::arch::lift_named).collect();
            Body::new(&X86::BITS64, convention, &insns, &printed, lifts, &KnownFlow::default())
                .frame_upkeep()
        };
        let frame = [
            0x55, // push rbp
            0x48, 0x8d, 0x6c, 0x24, 0x08, // lea rbp, [rsp + 0x8]
            0xe8, 0x00, 0x01, 0x00, 0x00, // call $+0x105
            0x5d, // pop rbp
            0xc3, // ret
        ];
        assert!(upkeep(&frame)[1]);
        let code = [
            0x55, // push rbp
            0xe8, 0x00, 0x01, 0x00, 0x00, // call $+0x105
            0x48, 0x8d, 0x6c, 0x24, 0x08, // lea rbp, [rsp + 0x8]
            0x48, 0x39, 0xe8, // cmp rax, rbp
            0x5d, // pop rbp
            0xc3, // ret
        ];
        assert!(!upkeep(&code)[2]);
    }

    /// An A32 store of a list to the stack pointer with no writeback moves
    /// the stack pointer nowhere; a `push` moves it.
    #[test]
    fn a_store_of_a_list_with_no_writeback_moves_no_stack_pointer() {
        use hereticus_il::arch::arm32::Arm32;
        let code: Vec<u8> = [
            0xe92d_4010_u32, // push {r4, lr}
            0xe88d_0006,     // stm sp, {r1, r2}
            0xe59d_0000,     // ldr r0, [sp]
            0xe8bd_8010,     // pop {r4, pc}
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        let printed = instruction_trees(&Arm32, &code, &insns, None);
        let convention =
            Arm32.calling_convention(hereticus_arch::Abi::Unix).expect("A32 has an ABI");
        let lifts = insns.iter().map(hereticus_il::arch::lift_named).collect();
        let body = Body::new(&Arm32, convention, &insns, &printed, lifts, &KnownFlow::default());
        let stack = convention.stack;
        assert_eq!(body.holding[1].reg(stack), Some(&Held::Stack(-8)));
        assert_eq!(body.holding[2].reg(stack), Some(&Held::Stack(-8)));
    }

    /// Each line of `code` with its places on the stack and its registers
    /// named, as [`Body::rename`] gives them.
    fn renamed_lines(arch: &dyn Arch, code: &[u8]) -> Vec<String> {
        let (insns, _) = decode_all(arch, code, 0x1000);
        let trees = crate::instruction_trees(arch, code, &insns, None);
        let convention = arch.calling_convention(hereticus_arch::Abi::Unix).expect("an ABI");
        let lifts = crate::lifts_in(arch, code, &insns, None);
        let body = Body::new(arch, convention, &insns, &trees, lifts, &KnownFlow::default());
        let renamed = trees.iter().enumerate();
        renamed.map(|(index, tree)| body.rename(index, tree).to_string()).collect()
    }

    #[test]
    fn the_tree_names_the_places_on_the_stack() {
        use hereticus_il::arch::x86::X86;
        let x86 = [
            0x56, // push esi
            0xff, 0x74, 0x24, 0x10, // push dword [esp + 0x10]
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0x89, 0x4c, 0x24, 0x04, // mov [esp + 4], ecx
            0x8d, 0x54, 0x24, 0x0c, // lea edx, [esp + 0xc]
            0x88, 0x44, 0x0c, 0x03, // mov [esp + ecx + 3], al
            0x0f, 0xb6, 0x44, 0x24, 0x02, // movzx eax, byte [esp + 2]
            0x83, 0x44, 0x24, 0x04, 0x01, // add dword [esp + 4], 1
            0x83, 0xc4, 0x08, // add esp, 8
            0xc3, // ret
        ];
        assert_eq!(
            renamed_lines(&X86::BITS32, &x86),
            [
                "var_4 = esi",
                "store.32 var_8 = arg3",
                "eax = arg_0",
                "var_4 = ecx",
                "edx = &arg1",
                "store.8 [&var_5 + ecx] = al",
                "eax = load.8 var_6",
                "var_4 = load.32 var_4 + 1",
                "esp = &var_8 + 8",
                "return",
            ]
        );
        let aarch64: Vec<u8> = [
            0xa9bf_7bfd_u32, // stp x29, x30, [sp, #-16]!
            0x9100_03fd,     // mov x29, sp
            0xf900_07e0,     // str x0, [sp, #8]
            0xb940_0fe1,     // ldr w1, [sp, #12]
            0x3940_0be2,     // ldrb w2, [sp, #2]
            0xa8c1_7bfd,     // ldp x29, x30, [sp], #16
            0xd65f_03c0,     // ret
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        assert_eq!(
            renamed_lines(&Aarch64, &aarch64),
            [
                "store.64 var_10 = x29, x30",
                "x29 = &var_10",
                "var_8 = arg1",
                "w1 = var_4",
                "w2 = load.8 var_e",
                "x29, x30 = load.64 var_10",
                "return",
            ]
        );
    }

    #[test]
    fn a_value_replaces_the_one_read_of_a_register_in_a_tree() {
        let callee = group(load(64, add(n("rax"), hex(0x48))));
        let value = operand_expr(load(64, n("rdi")));
        assert_eq!(value.to_string(), "(load.64 [rdi])");
        let replaced =
            replace_tree_read_once(&callee, &reg("rax"), &value).map(|tree| tree.to_string());
        assert_eq!(replaced.as_deref(), Some("(load.64 [(load.64 [rdi]) + 0x48])"));
        assert_eq!(replace_tree_read_once(&add(n("x0"), n("x0")), &reg("x0"), &value), None);
        assert_eq!(replace_tree_read_once(&n("x1"), &reg("x0"), &value), None);
        assert_eq!(operand_expr(n("x0")), n("x0"));
    }

    #[test]
    fn the_tests_of_a_line_read_its_tree() {
        assert!(line_does_nothing(&one(set("esi", addr_mem(n("esi"))))));
        assert!(!line_does_nothing(&one(set("esi", addr_mem(add(n("esi"), hex(0x4)))))));
        assert!(!line_does_nothing(&one(set("esi", addr_mem(n("edi"))))));
        assert!(line_names_its_test(&one(branch(cmp(Relation::Equal, n("r1"), dec(2)), rel(0x8)))));
        assert!(!line_names_its_test(&one(branch(flags(Cond::Equal), rel(0x8)))));
        assert!(!line_names_its_test(&one(ret())));
        let masked = group(and(n("w0"), hex(0x8000_0000)));
        assert!(line_names_its_test(&one(branch(cmp(Relation::Equal, masked, dec(0)), rel(0x10)))));
        assert!(!line_names_its_test(&raw_line("cbz w0, $+0x10")));
        assert!(!line_does_nothing(&raw_line("esi = &[esi]")), "a raw line is no statement");
        let a0 = Written::Register(reg("a0"));
        assert!(line_reads(&one(store(32, n("a0"), vec![n("v0")])), &a0));
        assert!(line_reads(&one(set_mem(n("a0"), dec(1))), &a0), "the address it writes at");
        assert!(line_reads(&one(when(ConditionCode::Ne, vec![goto(n("a0"))])), &a0));
        assert!(!line_reads(&one(set("a0", dec(1))), &a0), "a write is no read");
        assert!(line_reads(&one(set("v0", add(n("ret.32"), dec(1)))), &Written::Result));
        assert!(!line_reads(&one(set("v0", n("arg1"))), &Written::Result));
        assert!(line_reads(&raw_line("sync a0"), &a0), "an instruction with no lift");
        assert_eq!(page_of(&one(set("at", addr("page")))), Some(&reg("at")));
        assert_eq!(page_of(&one(set("at", addr("label")))), None);
    }

    /// A word of a string names no register, as `at` of `"tail call at"`.
    #[test]
    fn a_register_named_in_a_string_is_no_read() {
        let (at, x0) = (reg("at"), Written::Register(reg("x0")));
        assert!(!reads_whole_address(&one(set("a1", text("tail call at"))), &at));
        assert!(reads_whole_address(&one(set("a1", add(n("at"), hex(0x10)))), &at));
        assert!(!reads_whole_address(&one(set("at", dec(1))), &at), "the register it writes");
        assert!(reads_whole_address(&one(store(32, n("at"), vec![n("w1")])), &at));
        assert!(expr_names(&add(n("x0"), dec(1)), &x0));
        assert!(expr_names(&n("{x1, x0}"), &x0), "a list of registers");
        assert!(!expr_names(&n("w0"), &x0), "another name of the register");
        assert!(!expr_names(&add(n("x01"), dec(1)), &x0));
    }

    /// `[&@name]` is the slot of `name`, as the parser reads `[@name]`.
    #[test]
    fn the_place_at_the_address_of_a_slot_is_the_slot() {
        let slot_load = place_of_address(load(32, addr("@malloc")));
        assert_eq!(slot_load, load(32, slot("malloc")));
        let table = place_of_address(load(32, add(addr("table"), hex(0x44))));
        assert_eq!(table.to_string(), "load.32 [table + 0x44]");
    }

    /// `[var_4c]` loads at the value that `var_4c` holds, so the address
    /// of a place on the stack keeps its `&`.
    #[test]
    fn the_address_of_a_stack_place_keeps_its_ampersand() {
        let shown = |address| place_of_address(load(32, address)).to_string();
        assert_eq!(shown(addr("var_4c")), "load.32 [&var_4c]");
        assert_eq!(shown(add(addr("arg_8"), hex(4))), "load.32 [&arg_8 + 0x4]");
        assert_eq!(shown(addr("arg3")), "load.32 [&arg3]");
        assert_eq!(shown(add(n("var_78"), hex(4))), "load.32 [var_78 + 0x4]");
        assert_eq!(shown(addr("var_table")), "load.32 [var_table]");
    }

    /// A copy of the low half of the result passes its low half.
    #[test]
    fn a_read_of_the_low_half_of_the_result_keeps_its_width() {
        let shown = |words: &[u32]| -> Vec<String> {
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
            hil_statements_in(&Aarch64, &code, &insns, None)
                .into_iter()
                .map(|line| line.text)
                .collect()
        };
        let passed = shown(&[
            0x9400_0040, // bl $+0x100
            0x2a00_03e1, // mov w1, w0
            0xaa13_03e0, // mov x0, x19
            0x9400_0040, // bl $+0x100
            0xd65f_03c0, // ret
        ]);
        assert!(passed.iter().any(|line| line.ends_with("(x19, ret.32)")), "{passed:?}");
    }

    #[test]
    fn a_line_that_writes_a_place_shows_a_copy() {
        assert!(writes_a_place(&one(set("x19", n("arg1")))));
        assert!(writes_a_place(&one(store(64, n("x0"), vec![n("x1")]))));
        assert!(writes_a_place(&one(ret_call(n("strlen"), vec![n("x0")]))));
        assert!(!writes_a_place(&one(call(n("strlen"), vec![n("x0")]))));
        assert!(!writes_a_place(&one(branch(cmp(Relation::Equal, n("x0"), dec(0)), rel(0x8)))));
        assert!(!writes_a_place(&one(ret())));
    }

    #[test]
    fn a_load_or_store_of_one_place_on_the_tree_reads_as_the_place() {
        let plain = |statement: Statement, wider: bool| {
            plain_slot_statement(&statement, |_, _| wider).map(|plain| plain.to_string())
        };
        assert_eq!(
            plain(set("eax", load_place(32, "var_8")), false).as_deref(),
            Some("eax = var_8")
        );
        assert_eq!(
            plain(set("eax", load_place(8, "var_8")), true),
            None,
            "a wider register keeps the width"
        );
        assert_eq!(
            plain(store_place(32, "var_14", vec![n("eax")]), false).as_deref(),
            Some("var_14 = eax")
        );
        assert_eq!(plain(store_place(32, "var_14", vec![n("eax")]), true), None);
        assert_eq!(
            plain(store_place(32, "var_14", vec![load_place(32, "var_8")]), false).as_deref(),
            Some("store.32 var_14 = var_8")
        );
        assert_eq!(plain(store(32, n("eax"), vec![n("ecx")]), false), None);
        assert_eq!(plain(set("eax", load(32, n("ecx"))), false), None);
    }

    /// A jump through a table goes to its cases alone, and not to the
    /// padding that no other edge reaches.
    #[test]
    fn a_jump_through_a_table_goes_to_its_cases() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0xff, 0xe0, // jmp eax
            0x90, // nop
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xc3, // ret
            0xb8, 0x02, 0x00, 0x00, 0x00, // mov eax, 2
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let printed = instruction_trees(&X86::BITS32, &code, &insns, None);
        let convention =
            X86::BITS32.calling_convention(hereticus_arch::Abi::Unix).expect("x86 has an ABI");
        let lift = || insns.iter().map(hereticus_il::arch::lift_named).collect();
        let table = JumpTable {
            jump: 0x1000,
            words: 0x2000..0x200c,
            targets: vec![0x1009, 0x1003, 0x1009],
        };
        let known = KnownFlow { tables: vec![table], ..KnownFlow::default() };
        let body = Body::new(&X86::BITS32, convention, &insns, &printed, lift(), &known);
        assert_eq!(body.next[0], [2, 4]);
        let guessed =
            Body::new(&X86::BITS32, convention, &insns, &printed, lift(), &KnownFlow::default());
        // A guess skips the `nop` that pads after the jump.
        assert_eq!(guessed.next[0], [2, 4]);
    }

    /// The code after a call reads its result where it reads the result
    /// register before it writes it, on some path, or returns.
    #[test]
    fn a_result_is_read_where_a_path_reads_it_first() {
        let read_after = |words: &[u32]| {
            let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let (insns, _) = decode_all(&Aarch64, &code, 0x1000);
            let next = successors(&insns, |_| 0);
            let lifts: Vec<Option<Lifted>> = insns
                .iter()
                .map(|insn| hereticus_il::arch::lift_named(insn).map(|named| named.lifted))
                .collect();
            result_read_after(&insns, &next, &lifts, 0, Reg::General(0), NextCall::TakesResult)
        };
        let call = 0x9400_0040; // bl $+0x100
        assert!(!read_after(&[call, 0x5280_0020, 0x9400_0040]), "w0 = 1 writes it first");
        assert!(read_after(&[call, 0x1100_0401]), "add w1, w0, #1 reads it");
        assert!(read_after(&[call, 0xd65f_03c0]), "a return gives it back");
        assert!(read_after(&[call, 0x9400_0040]), "the next call can take it as x0");
        // cbz w1 to a read of w0 on one path, and a write on the other.
        assert!(read_after(&[call, 0x3400_0041, 0x5280_0020, 0x1100_0401]));
    }

    /// A call to a function that never returns gives nothing back.
    #[test]
    fn a_call_that_never_returns_gives_nothing() {
        let call = |callee: &str| Call {
            index: 0,
            last: 0,
            callee: Expr::Name(callee.to_string()),
            arguments: vec![Expr::Const(Constant::decimal(1))],
            hidden: Vec::new(),
            gives: true,
            reads: RegSet::EMPTY,
            condition: None,
            passed: Vec::new(),
            shown: Vec::new(),
        };
        assert_eq!(call("exit").line().to_string(), "exit(1)");
        assert_eq!(call("strlen").line().to_string(), "ret = strlen(1)");
    }

    /// The setting of `a0` in the delay slot runs before the call, so it
    /// folds into it.
    #[test]
    fn a_setting_in_the_delay_slot_of_a_call_folds_into_it() {
        let shown = mips(&[
            0x2405_0005, // addiu a1, zero, 5
            0x0c00_0800, // jal 0x2000
            0x0200_2025, // or a0, s0, zero
            0x03e0_0008, // jr ra
            0x0000_0000, // nop
        ]);
        assert_eq!(shown, ["ret = $+0xffc(s0, 5)", "return"]);
    }

    /// `jalr` reads its target before the delay slot runs, so a setting
    /// of the same register in the slot is no setting of the target, and
    /// it stays.
    #[test]
    fn a_setting_of_the_target_in_the_delay_slot_stays() {
        let shown = mips(&[
            0x3c01_0000, // lui at, 0x0
            0x2421_0000, // addiu at, at, 0x0
            0x0020_f809, // jalr at
            0x00a6_0821, // addu at, a1, a2
            0x03e0_0008, // jr ra
            0x0000_0000, // nop
        ]);
        assert!(shown.contains(&"at = arg2 + arg3".to_string()), "{shown:?}");
    }

    /// A loop back to the first instruction leaves what the registers
    /// hold at the entry unknown, so no register shows by its role.
    #[test]
    fn a_loop_to_the_entry_names_no_role() {
        let shown = aarch64(&[
            0xb940_1000, // ldr w0, [x0, #0x10]
            0x35ff_ffe0, // cbnz w0, $-0x4
            0xd65f_03c0, // ret
        ]);
        assert_eq!(shown[0], "w0 = load.32 [x0 + 0x10]");
    }

    /// The high IL of the function `code` at 0x1000, in a binary that also
    /// holds each of `callees` by its name and address.
    fn among(arch: &dyn Arch, code: &[u8], callees: &[(&str, u64, &[u8])]) -> Vec<String> {
        with_context(callees, |context| {
            let (insns, _) = decode_all(arch, code, 0x1000);
            hil_statements_in(arch, code, &insns, Some(context))
                .into_iter()
                .map(|line| line.text)
                .collect()
        })
    }

    /// What `read` gives for a binary that holds the functions `held`.
    fn with_context<T, Read: FnOnce(Context<'_>) -> T>(
        held: &[(&str, u64, &[u8])],
        read: Read,
    ) -> T {
        let functions: Vec<hereticus_image::Function> = held
            .iter()
            .map(|&(name, address, code)| hereticus_image::Function {
                name: name.into(),
                address,
                code: code.to_vec(),
            })
            .collect();
        let (links, space) = (Links::default(), hereticus_memory::AddressSpace::default());
        read(Context {
            links: &links,
            space: &space,
            functions: &functions,
            paired: None,
            abi: hereticus_arch::Abi::Unix,
            calls: None,
        })
    }

    fn bytes_of(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    /// `invertjump` of Lua at -Os loads `x9` and compares `w9`, and the
    /// branch names `w9` after the add that reads `x9`.
    #[test]
    fn a_register_stays_where_a_later_line_uses_its_other_name() {
        let shown = aarch64(&[
            0xb980_0829, // ldrsw x9, [x1, 8]
            0x7100_053f, // cmp w9, 1
            0x8b09_0908, // add x8, x8, x9, lsl 2
            0x5400_004b, // b.lt $+0x8
            0xf900_0008, // str x8, [x0]
            0xd65f_03c0, // ret
        ]);
        assert_eq!(
            shown,
            [
                "x9 = sload.32 [arg2 + 0x8]",
                "if (w9 < 1) goto $+0x8",
                "store.64 [arg1] = x8 + (x9 lsl 2)",
                "return",
            ]
        );
    }

    /// A return on a condition names it, with the field of the flags where
    /// that is not the first, and what a return that counts tests.
    #[test]
    fn a_return_on_a_condition_of_powerpc_names_what_it_tests() {
        let returns = |word| powerpc(&[word, 0x4e80_0020])[0].clone();
        for (word, line) in [
            (0x4d82_0020, "if (flags.Equal) return"),
            (0x4c82_0020, "if (flags.NotEqual) return"),
            (0x4d81_0020, "if (flags.SignedGreater) return"),
            (0x4d9e_0020, "if (cr7.Equal) return"),
            (0x4c9c_0020, "if (cr7.SignedGreaterOrEqual) return"),
            (0x4e00_0020, "if (--ctr != 0) return"),
            (0x4e40_0020, "if (--ctr == 0) return"),
            (0x4d02_0020, "if (--ctr != 0 && eq) return"),
            (0x4e80_0020, "return"),
        ] {
            assert_eq!(returns(word), line, "{word:#x}");
        }
    }

    /// A line after the branch that names the result keeps the call on its
    /// own line, as the value folds only where one line reads it.
    #[test]
    fn a_call_stays_where_a_later_line_names_its_result() {
        let shown = aarch64(&[
            0xa9bf_7bfd, // stp x29, x30, [sp, -0x10]!
            0x9400_0400, // bl $+0x1000
            0x2a00_03e1, // mov w1, w0
            0x7100_001f, // cmp w0, 0
            0x5400_004b, // b.lt $+0x8
            0xb900_0261, // str w1, [x19]
            0xa8c1_7bfd, // ldp x29, x30, [sp], 0x10
            0xd65f_03c0, // ret
        ]);
        assert!(shown.contains(&"ret = $+0x1000()".to_string()), "{shown:?}");
    }

    /// `lua_objlen` compares again before it jumps back to a branch on the
    /// same compare, so the branch names it.
    #[test]
    fn a_branch_that_the_same_compare_reaches_from_below_names_it() {
        let code = |below| {
            [
                0x7100_143f, // 0x00 cmp w1, 5
                0x5400_006c, // 0x04 b.gt $+0xc
                0xb940_0001, // 0x08 ldr w1, [x0]
                0x1400_0002, // 0x0c b $+0x8
                0xd65f_03c0, // 0x10 ret
                below,       // 0x14 cmp w1, n
                0x54ff_ff61, // 0x18 b.ne $-0x14
                0xd65f_03c0, // 0x1c ret
            ]
        };
        assert_eq!(aarch64(&code(0x7100_143f))[1], "if (w1 > 5) goto $+0xc");
        assert_eq!(aarch64(&code(0x7100_183f))[1], "if (flags.SignedGreater) goto $+0xc");
    }

    /// `getjump` of Lua gives back `r3` at a return on a condition, before
    /// the add that reads it.
    #[test]
    fn a_return_on_a_condition_reads_the_result() {
        let shown = powerpc(&[
            0x2c04_0000, // cmpwi r4, 0
            0x3865_0001, // addi r3, r5, 1
            0x4d82_0020, // beqlr
            0x7c63_2214, // add r3, r3, r4
            0x4e80_0020, // blr
        ]);
        assert_eq!(shown, ["r3 = arg3 + 1", "if (arg2 == 0) return", "r3 = r3 + arg2", "return",]);
    }

    /// A call changes `v1`, so one that folds into a branch would undo the
    /// write of `v1` in its slot, as in `costatus` of Lua.
    #[test]
    fn a_call_does_not_fold_past_a_slot_that_writes_the_high_result() {
        let shown = mips(&[
            0x0c00_0800, // jal 0x2000
            0x0000_0000, // nop
            0x1040_0003, // beqz v0, $+0x10
            0x2403_0002, // li v1, 2
            0x2403_0003, // li v1, 3
            0x2442_0001, // addiu v0, v0, 1
            0x0060_1025, // move v0, v1
            0x03e0_0008, // jr ra
            0x0000_0000, // nop
        ]);
        assert_eq!(
            shown,
            [
                "ret = $+0x1000()",
                "v1 = 2",
                "if (ret == 0) goto $+0x10",
                "v1 = 3",
                "v0 = ret + 1",
                "v0 = v1",
                "return"
            ]
        );
    }

    /// GCC keeps a value in `w1` over a call of a function that does not
    /// write it, as `leaveblock` of Lua does over `removevars`.
    #[test]
    fn a_callee_that_does_not_write_the_high_result_keeps_it() {
        let caller = bytes_of(&[
            0xa9be_7bfd, // 0x1000 stp x29, x30, [sp, -0x20]!
            0x3940_3001, // 0x1004 ldrb w1, [x0, 0xc]
            0x9400_03fe, // 0x1008 bl 0x2000
            0x2a01_03e0, // 0x100c mov w0, w1
            0xa8c2_7bfd, // 0x1010 ldp x29, x30, [sp], 0x20
            0xd65f_03c0, // 0x1014 ret
        ]);
        let keeps = bytes_of(&[0xf900_001f, 0xd65f_03c0]); // str xzr, [x0]; ret
        let writes = bytes_of(&[0xd280_0001, 0xd65f_03c0]); // mov x1, 0; ret
        let calls_out = bytes_of(&[0x1400_0400]); // b 0x3000
        let (insns, _) = decode_all(&Aarch64, &caller, 0x1000);
        let kept = |held: &[(&str, u64, &[u8])]| {
            with_context(held, |context| calls_keeping_result_high(&Aarch64, &insns, Some(context)))
        };
        let call = HashSet::from([0x1008]);
        assert_eq!(kept(&[("callee", 0x2000, &keeps)]), call);
        assert_eq!(kept(&[("callee", 0x2000, &writes)]), HashSet::new());
        // What a callee calls counts too, and code that is not there can
        // write any register.
        assert_eq!(kept(&[("callee", 0x2000, &calls_out)]), HashSet::new());
        let through = [("callee", 0x2000, &calls_out[..]), ("last", 0x3000, &keeps[..])];
        assert_eq!(kept(&through), call);
        let through = [("callee", 0x2000, &calls_out[..]), ("last", 0x3000, &writes[..])];
        assert_eq!(kept(&through), HashSet::new());

        assert_eq!(
            among(&Aarch64, &caller, &[("callee", 0x2000, &keeps)]),
            ["w1 = load.8 [arg1 + 0xc]", "callee(arg1)", "w0 = w1", "return",]
        );
    }

    /// `memchr` of Rust spreads the low byte of its argument over a
    /// register: the multiply reads 8 bits of `arg1`.
    #[test]
    fn a_narrow_load_of_an_argument_reads_its_low_bits() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x0f, 0xb6, 0x54, 0x24, 0x04, // movzx edx, byte [esp + 4]
            0x69, 0xc2, 0x01, 0x01, 0x01, 0x01, // imul eax, edx, 0x1010101
            0xc3, // ret
        ];
        assert_eq!(among(&X86::BITS32, &code, &[]), ["eax = arg1.8 * 0x1010101", "return",]);
        // A load that copies the sign gives another value.
        let mut signed = code;
        signed[1] = 0xbe; // movsx edx, byte [esp + 4]
        assert_eq!(
            among(&X86::BITS32, &signed, &[]),
            ["eax = (sload.8 arg1) * 0x1010101", "return"]
        );
    }

    /// `arg1` names what the place of the argument holds, so a register
    /// that holds the value from before a store keeps its own name.
    #[test]
    fn a_store_to_the_place_of_an_argument_ends_its_role() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x8b, 0x44, 0x24, 0x04, // mov eax, [esp + 4]
            0x8b, 0x4c, 0x24, 0x08, // mov ecx, [esp + 8]
            0xc7, 0x44, 0x24, 0x04, 0x05, 0x00, 0x00, 0x00, // mov dword [esp + 4], 5
            0x89, 0x01, // mov [ecx], eax
            0xc3, // ret
        ];
        assert_eq!(
            among(&X86::BITS32, &code, &[]),
            ["eax = arg1", "arg1 = 5", "store.32 [arg2] = eax", "return",]
        );
    }

    /// `freeexp` of Lua takes `eax` only to pass it on in a jump to
    /// `freereg`, so it takes its arguments in `eax` and `edx`.
    #[test]
    fn a_jump_to_a_local_function_reads_the_registers_that_function_takes() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x8b, 0x54, 0x24, 0x08, // 0x1000 mov edx, [esp + 8]
            0x8b, 0x44, 0x24, 0x04, // 0x1004 mov eax, [esp + 4]
            0xe8, 0xf3, 0x0f, 0x00, 0x00, // 0x1008 call 0x2000
            0xc3, // 0x100d ret
        ];
        let passes_on = [
            0x8b, 0x12, // 0x2000 mov edx, [edx]
            0xe9, 0xf9, 0x0f, 0x00, 0x00, // 0x2002 jmp 0x3000
        ];
        let reads_both = [0x89, 0x50, 0x04, 0xc3]; // mov [eax + 4], edx; ret
        let callees = [("freeexp", 0x2000, &passes_on[..]), ("freereg", 0x3000, &reads_both[..])];
        assert_eq!(among(&X86::BITS32, &code, &callees), ["ret = freeexp(arg1, arg2)", "return",]);
    }

    /// The branch at the join tests the flags of either compare, as in
    /// `deflate_fast` of zlib at -Os, so it names neither.
    #[test]
    fn a_branch_that_two_compares_reach_names_none() {
        let two = [
            0x3400_0082, // cbz w2, $+0x10
            0x6b01_001f, // cmp w0, w1
            0x1400_0002, // b $+0x8
            0xd65f_03c0, // ret
            0x6b03_005f, // cmp w2, w3
            0x5400_0041, // b.ne $+0x8
            0xd65f_03c0, // ret
            0xd65f_03c0, // ret
        ];
        // The jump goes to the compare: the branch follows it alone.
        assert_eq!(
            aarch64(&two),
            [
                "if (arg3.32 == 0) goto $+0x10",
                "flags = compare(arg1.32, arg2.32)",
                "goto $+0x8",
                "return",
                "if (arg3.32 != arg4.32) goto $+0x8",
                "return",
                "return",
            ]
        );
        let mut joined = two;
        joined[2] = 0x1400_0003; // b $+0xc
        assert_eq!(
            aarch64(&joined),
            [
                "if (arg3.32 == 0) goto $+0x10",
                "flags = compare(arg1.32, arg2.32)",
                "goto $+0xc",
                "return",
                "flags = compare(arg3.32, arg4.32)",
                "if (flags.NotEqual) goto $+0x8",
                "return",
                "return"
            ]
        );
    }

    /// 32-bit x86 passes each argument on the stack: a place above the
    /// stack pointer at the entry is an argument, and the pushes and stores
    /// before a call are its arguments.
    #[test]
    fn x86_passes_the_arguments_on_the_stack() {
        use hereticus_il::arch::x86::X86;
        let code = [
            0x55, // push ebp
            0x89, 0xe5, // mov ebp, esp
            0x8b, 0x45, 0x08, // mov eax, [ebp + 8]
            0x8d, 0x55, 0xf8, // lea edx, [ebp - 8]
            0x52, // push edx
            0x6a, 0x10, // push 0x10
            0x50, // push eax
            0xe8, 0x1b, 0x00, 0x00, 0x00, // call $+0x20, a function past the code
            0x83, 0xc4, 0x0c, // add esp, 0xc
            0x5d, // pop ebp
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["edx = &var_c", "ret = $+0x20(arg1, 0x10, &var_c)", "return"]);
        // A push of a place in memory passes what it holds, and moves the
        // stack as the others do.
        let code = [
            0x8b, 0x5c, 0x24, 0x04, // mov ebx, [esp + 4]
            0xff, 0x73, 0x0c, // push dword ptr [ebx + 0xc]
            0xe8, 0x1b, 0x00, 0x00, 0x00, // call $+0x20, a function past the code
            0x83, 0xc4, 0x04, // add esp, 4
            0x8b, 0x44, 0x24, 0x08, // mov eax, [esp + 8]
            0xc3, // ret
        ];
        let (insns, _) = decode_all(&X86::BITS32, &code, 0x1000);
        let shown: Vec<String> = hil_statements_in(&X86::BITS32, &code, &insns, None)
            .into_iter()
            .map(|line| line.text)
            .collect();
        assert_eq!(shown, ["$+0x20(load.32 [arg1 + 0xc])", "eax = arg2", "return"]);
        assert!(hil_statements_in(&Aarch64, &[], &[], None).is_empty());
    }

    #[test]
    fn a_role_renames_no_string_address_or_left_side() {
        let shown = |statement| {
            let mut role = |read: &Expr| (*read == n("a0")).then(|| n("arg1"));
            map_reads(statement, &mut role).to_string()
        };
        assert_eq!(shown(set("a0", add(n("a0"), dec(1)))), "a0 = arg1 + 1");
        assert_eq!(shown(set_all(&["x3", "a0"], load(64, n("a0")))), "x3, a0 = load.64 [arg1]");
        assert_eq!(shown(when(ConditionCode::Eq, vec![set("a0", n("a0"))])), "if (eq) a0 = arg1");
        assert_eq!(shown(set("v0", text(r#"a0 \"a0\" a0"#))), r#"v0 = &"a0 \"a0\" a0""#);
        assert_eq!(shown(store(32, n("a0"), vec![slot("a0")])), "store.32 [arg1] = @a0");
        assert_eq!(
            shown(branch(cmp(Relation::NotEqual, n("a0"), dec(0)), rel(0x8))),
            "if (arg1 != 0) goto $+0x8"
        );
        let raw = Expr::Raw("a0 + 1".to_string());
        assert_eq!(shown(set("v0", raw)), "v0 = a0 + 1", "a part held as text stays");
    }

    #[test]
    fn a_narrow_load_folded_into_a_place_keeps_the_width_of_the_store() {
        let bits = |value: &Expr| (*value == n("esi")).then_some(32);
        let folded = |line: Line, value: Expr| {
            let esi = Written::Register(reg("esi"));
            let folded = fold_into(&line, &esi, None, &value).expect("the line reads esi once");
            kept_store_width(&line, folded, bits).to_string()
        };
        assert_eq!(
            folded(one(set("var_14", n("esi"))), load(8, add(n("ebp"), hex(0x7)))),
            "store.32 var_14 = load.8 [ebp + 0x7]"
        );
        assert_eq!(
            folded(one(set("var_14", n("esi"))), load(32, add(n("ebp"), hex(0x7)))),
            "var_14 = load.32 [ebp + 0x7]"
        );
        assert_eq!(folded(one(set("var_14", n("esi"))), add(n("ebx"), dec(1))), "var_14 = ebx + 1");
        assert_eq!(folded(one(set("eax", n("esi"))), load(8, n("ebp"))), "eax = load.8 [ebp]");
        assert_eq!(
            folded(one(set("var_14", add(n("esi"), dec(1)))), load(8, n("ebp"))),
            "var_14 = (load.8 [ebp]) + 1"
        );
    }

    /// A register that a function saves beside the registers it keeps, to
    /// keep the stack aligned, is no argument it reads.
    #[test]
    fn a_register_saved_to_align_the_stack_is_no_argument() {
        let words: [u32; 3] = [
            0xe92d_4038, // push {r3, r4, r5, lr}
            0xe1a0_4000, // mov r4, r0
            0xe8bd_8038, // pop {r3, r4, r5, pc}
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let convention =
            Arm32.calling_convention(hereticus_arch::Abi::Unix).expect("A32 has an ABI");
        assert_eq!(arity_of_code(&Arm32, convention, &code, 0x1000), Some(Arity::Exact(1).into()));
        // A push of the arguments alone, as `va_start` makes, still reads them.
        let spills: [u32; 2] = [
            0xe92d_000e, // push {r1, r2, r3}
            0xe12f_ff1e, // bx lr
        ];
        let code: Vec<u8> = spills.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(
            arity_of_code(&Arm32, convention, &code, 0x1000),
            Some(Arity::AtLeast(1).into())
        );
    }

    /// A write on a condition that a branch on the same condition follows
    /// is no read of the register, as in `lua_settop` of Lua on A32.
    #[test]
    fn a_conditional_write_before_its_branch_reads_no_argument() {
        let words: [u32; 9] = [
            0xe351_0000, // cmp r1, #0
            0xe590_c008, // ldr ip, [r0, #8]
            0xb281_1001, // addlt r1, r1, #1
            0xb08c_2201, // addlt r2, ip, r1, lsl #4
            0xba00_0001, // blt 0x101c
            0xe590_200c, // ldr r2, [r0, #12]
            0xe082_2201, // add r2, r2, r1, lsl #4
            0xe580_2008, // str r2, [r0, #8]
            0xe12f_ff1e, // bx lr
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let convention =
            Arm32.calling_convention(hereticus_arch::Abi::Unix).expect("A32 has an ABI");
        assert_eq!(arity_of_code(&Arm32, convention, &code, 0x1000), Some(Arity::Exact(2).into()));
        // Where a compare between changes the flags, the branch tests other
        // flags, and the old value can reach the branch.
        let mut compared = words.to_vec();
        compared.insert(4, 0xb352_0000); // cmplt r2, #0
        let code: Vec<u8> = compared.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(arity_of_code(&Arm32, convention, &code, 0x1000), Some(Arity::Exact(3).into()));
    }

    #[test]
    fn a_load_or_store_of_one_place_reads_as_the_place() {
        let plain = |statement: Statement, wider: &dyn Fn(&Expr, u32) -> bool| {
            let plain = plain_slot_statement(&statement, wider);
            plain.unwrap_or(statement).to_string()
        };
        let never = |_: &Expr, _: u32| false;
        assert_eq!(plain(set("v0", load_place(32, "var_1c")), &never), "v0 = var_1c");
        assert_eq!(plain(store_place(32, "var_1c", vec![n("a0")]), &never), "var_1c = a0");
        assert_eq!(
            plain(store_place(64, "var_10", vec![n("x29"), n("x30")]), &never),
            "store.64 var_10 = x29, x30"
        );
        assert_eq!(plain(set("v0", load(32, n("a0"))), &never), "v0 = load.32 [a0]");
        assert_eq!(plain(store_place(8, "arg_10", vec![dec(0)]), &never), "arg_10 = 0");
        assert_eq!(
            plain(set("{d16, d17}", load_place(64, "var_40")), &never),
            "{d16, d17} = load.64 var_40",
            "a list of registers loads two places"
        );
        // A register wider than the access keeps the width.
        let wider = |value: &Expr, bits: u32| *value == n("eax") && bits < 32;
        assert_eq!(plain(set("eax", load_place(8, "var_39")), &wider), "eax = load.8 var_39");
        assert_eq!(plain(store_place(8, "var_39", vec![n("eax")]), &wider), "store.8 var_39 = eax");
        assert_eq!(plain(set("eax", load_place(32, "var_39")), &wider), "eax = var_39");
    }

    #[test]
    fn constants_read_with_their_sign() {
        assert_eq!(signed(0xffff_ffb8), -0x48);
        assert_eq!(signed(u64::MAX), -1);
        assert_eq!(signed(0x20), 0x20);
    }

    /// The statements of any code come in the order of the code, but for a
    /// delay slot before its call, and each shows an instruction of the
    /// code.
    #[test]
    fn any_code_gives_statements_of_its_own_instructions() {
        bolero::check!().with_type::<Vec<u32>>().for_each(|words| {
            for (arch, code) in [
                (
                    &Aarch64 as &dyn Arch,
                    words.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>(),
                ),
                (&Mips32::BIG as &dyn Arch, words.iter().flat_map(|w| w.to_be_bytes()).collect()),
            ] {
                let (insns, _) = decode_all(arch, &code, 0x1000);
                let addresses: HashSet<u64> = insns.iter().map(|insn| insn.address).collect();
                let shown = hil_statements_in(arch, &code, &insns, None);
                assert!(shown.len() <= insns.len());
                assert!(shown.iter().all(|line| addresses.contains(&line.address)));
            }
        });
    }
}
