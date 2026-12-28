//! The `ioctl` handlers of a Linux kernel, and the commands that each takes.
//!
//! No symbol is needed. A handler gets the command in an argument register and
//! compares it against constants, so the constants are the commands.
//!
//! A compiler spells such a compare in many ways: as `cmp r1, r3`, as
//! `r4 ^ 0x20000000` against `0x5206`, or as a jump through a table that
//! `cmd - 0x5401` indexes. [`Held`] tracks the command through the arithmetic
//! of the IL, so each of them gives the number back.
//!
//! A handler often gives a command that it does not know to another function,
//! as a terminal driver does to `tty_mode_ioctl`. The commands of that
//! function are commands of the handler too.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use hereticus_arch::{Arch, CallingConvention};
use hereticus_il::arch::{Insn, InsnKind};
use hereticus_il::flow::{held_on_every_path_of, successors};
use hereticus_il::{Cond, Reg, Width};
use hereticus_image::{Binary, Function, Isa};
pub use hereticus_kernel::ioctls::{Command, Direction, Encoding};
use hereticus_recovery::arch::{JumpTable, Memory, decode_all};
use hereticus_recovery::scan::symbol_address;
use rayon::prelude::*;

use crate::Context;
use crate::tree::{
    BinaryOp, ConditionCode, Expr, FlagsField, Line, Place, Register, Relation, SelectCond, Shift,
    Statement, UnaryOp,
};

/// A function that takes `ioctl` commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handler {
    pub address: u64,
    /// The commands, in the order of their numbers.
    pub commands: Vec<Command>,
}

/// The arguments that can hold the command, from 0: `unlocked_ioctl` and the
/// `ioctl` of a socket take it second, and those of a block device and of a
/// network device take it third.
const COMMAND_ARGUMENTS: [usize; 2] = [1, 2];

/// How many calls down from a handler its command is followed.
const MOST_CALLS: usize = 4;

/// The most bytes of code that are read as one function. In a raw image, data
/// can read as a function of some megabytes.
const MOST_CODE: usize = 0x2_0000;

/// Find the `ioctl` handlers of the kernel `binary`, in the order of their
/// addresses.
///
/// Only a function whose address is in the data can be one, because a kernel
/// calls a handler through a table of the driver.
pub fn ioctl_handlers(binary: &Binary) -> Vec<Handler> {
    let encoding = encoding_of(binary.isa);
    let entries: Vec<Entry> = addresses_in_data(binary)
        .into_iter()
        .flat_map(|function| COMMAND_ARGUMENTS.map(|argument| Entry { function, argument }))
        .collect();
    let traces = Traces::of(binary, &entries);
    let mut handlers: BTreeMap<u64, Vec<Command>> = BTreeMap::new();
    for entry in entries {
        let commands: Vec<Command> = traces
            .compared(entry)
            .into_iter()
            .map(|raw| Command { raw, encoding })
            .filter(|command| command.is_consistent() && command.kind() != 0)
            .collect();
        if !are_of_a_handler(&commands) || are_addresses(&commands, binary) {
            continue;
        }
        let held = handlers.entry(entry.function).or_default();
        if commands.len() > held.len() {
            *held = commands;
        }
    }
    handlers.into_iter().map(|(address, commands)| Handler { address, commands }).collect()
}

/// Whether `commands`, which one argument is compared against, show that the
/// argument is a command.
///
/// One command with a size is enough. A plain number, as `0x5604`, can also be
/// a flag, an option or a register of a chip, so two of one type are needed.
fn are_of_a_handler(commands: &[Command]) -> bool {
    /// Few commands have a larger argument.
    const MOST_SIZE: u32 = 0x400;
    /// The plain commands of terminals and of sockets, which many handlers
    /// take one of, as `FIONREAD`.
    const COMMON_TYPES: [u8; 2] = [b'T', 0x89];
    /// The types with plain commands that are no letter or digit: disks, SCSI,
    /// sockets, wireless, NBD, KVM and vhost.
    const OTHER_PLAIN_TYPES: [u8; 7] = [0x12, 0x22, 0x89, 0x8b, 0xab, 0xae, 0xaf];
    /// The requests of `ptrace` are plain numbers of this type.
    const PTRACE_TYPE: u8 = b'B';

    let is_sure = |command: &Command| match command.size() {
        0 => COMMON_TYPES.contains(&command.kind()),
        size => size <= MOST_SIZE && command.kind().is_ascii_alphanumeric(),
    };
    let mut plain: Vec<u8> = commands
        .iter()
        .filter(|command| command.size() == 0)
        .map(|command| command.kind())
        .filter(|kind| {
            (kind.is_ascii_alphanumeric() && *kind != PTRACE_TYPE)
                || OTHER_PLAIN_TYPES.contains(kind)
        })
        .collect();
    plain.sort_unstable();
    commands.iter().any(is_sure) || plain.windows(2).any(|pair| pair[0] == pair[1])
}

/// Whether each of `commands` is the address of an object of `binary`, as
/// where a function compares its argument against the attributes of a device.
fn are_addresses(commands: &[Command], binary: &Binary) -> bool {
    /// How far past the image its variables that start at zero can lie.
    const ZEROED: u64 = 0x100_0000;
    let regions = binary.links.regions();
    let is_address = |address: u64| {
        regions
            .iter()
            .any(|(start, bytes)| (*start..start + bytes.len() as u64 + ZEROED).contains(&address))
    };
    commands.iter().all(|command| {
        // The top 2 GB of a 64-bit x86 kernel hold its image.
        let high = command.raw.cast_signed() as u64;
        command.raw % 4 == 0 && (is_address(command.raw.into()) || is_address(high))
    })
}

fn encoding_of(isa: Isa) -> Encoding {
    match isa {
        Isa::Mips32
        | Isa::Mips32Be
        | Isa::Mips16
        | Isa::Mips16Be
        | Isa::Mips64
        | Isa::Mips64Be
        | Isa::MipsN32
        | Isa::MipsN32Be
        | Isa::PowerPc
        | Isa::PowerPcLe
        | Isa::PowerPc64
        | Isa::PowerPc64Le => Encoding::Wide,
        Isa::Arm32
        | Isa::Thumb2
        | Isa::Arm32Be8
        | Isa::Thumb2Be8
        | Isa::Arm32Be32
        | Isa::Thumb2Be32
        | Isa::Aarch64
        | Isa::X86
        | Isa::X86_64
        | Isa::RiscV32
        | Isa::RiscV64 => Encoding::Generic,
    }
}

/// The functions of `binary` whose addresses are words of the data.
fn addresses_in_data(binary: &Binary) -> BTreeSet<u64> {
    binary
        .links
        .words(binary.isa.address_width(), binary.isa.byte_order())
        .map(|(_, value)| symbol_address(binary.isa.arch(), value))
        .filter_map(|address| function_index(binary, address))
        .map(|index| jumps_to(binary, &binary.functions[index]))
        .collect()
}

/// The function that `function` only jumps to, as each entry of the tables
/// that clang makes for control-flow integrity does, or its own address.
fn jumps_to(binary: &Binary, function: &Function) -> u64 {
    const MOST_BYTES: usize = 8;
    /// `bti c`, the landing pad that can come before the jump.
    const LANDING_PAD: &str = "hint #0x22";
    let start = &function.code[..function.code.len().min(MOST_BYTES)];
    let (insns, _) = decode_all(binary.isa_of(function).arch(), start, function.address);
    let target = match insns.as_slice() {
        [Insn { kind: InsnKind::Jump { target }, .. }, ..] => *target,
        [pad, Insn { kind: InsnKind::Jump { target }, .. }, ..]
            if pad.to_string() == LANDING_PAD =>
        {
            *target
        }
        _ => None,
    };
    target.filter(|&target| function_index(binary, target).is_some()).unwrap_or(function.address)
}

fn function_index(binary: &Binary, address: u64) -> Option<usize> {
    binary.functions.binary_search_by_key(&address, |function| function.address).ok()
}

/// A function that has the command in one of its arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Entry {
    function: u64,
    /// The argument, from 0.
    argument: usize,
}

/// What one function does with the command.
#[derive(Debug, Default, PartialEq, Eq)]
struct Trace {
    /// The numbers that it compares the command against.
    compared: BTreeSet<u32>,
    /// The functions that it gives the command to.
    passed: BTreeSet<Entry>,
}

/// The function that each function of a kernel with `CONFIG_FUNCTION_TRACER`
/// calls first, as `__fentry__` or `_mcount`. It keeps the arguments, which
/// no other callee does.
fn entry_tracer(binary: &Binary) -> Option<u64> {
    /// One function in this many is read.
    const STEP: usize = 16;
    /// The bytes at the start of a function that hold the call.
    const PROLOGUE: usize = 28;
    /// The tracer is what more than one function in this many calls first.
    const LEAST_PART: usize = 4;
    let mut read = 0;
    let mut callers: HashMap<u64, usize> = HashMap::new();
    for function in binary.functions.iter().step_by(STEP) {
        let arch = binary.isa_of(function).arch();
        let start = &function.code[..function.code.len().min(PROLOGUE)];
        let (insns, _) = decode_all(arch, start, function.address);
        read += 1;
        let first = insns.iter().find_map(|insn| match insn.kind {
            InsnKind::Call { target } => Some(target),
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Return => None,
        });
        if let Some(Some(target)) = first {
            *callers.entry(target).or_default() += 1;
        }
    }
    let (target, count) = callers.into_iter().max_by_key(|&(target, count)| (count, target))?;
    (count > read / LEAST_PART).then_some(target)
}

/// The trace of each function that a command can reach.
struct Traces(HashMap<Entry, Trace>);

impl Traces {
    fn of(binary: &Binary, entries: &[Entry]) -> Self {
        let tracer = entry_tracer(binary);
        let mut traces: HashMap<Entry, Trace> = HashMap::new();
        let mut wanted: BTreeSet<Entry> = entries.iter().copied().collect();
        for _ in 0..=MOST_CALLS {
            let found: Vec<(Entry, Trace)> = by_function(&wanted)
                .into_par_iter()
                .flat_map_iter(|(address, arguments)| {
                    traces_of_function(binary, tracer, address, &arguments)
                })
                .collect();
            traces.extend(found);
            wanted = wanted
                .iter()
                .filter_map(|entry| traces.get(entry))
                .flat_map(|trace| &trace.passed)
                .copied()
                .filter(|entry| !traces.contains_key(entry))
                .collect();
        }
        Self(traces)
    }

    /// The numbers that `entry` and the functions it gives the command to
    /// compare the command against.
    fn compared(&self, entry: Entry) -> BTreeSet<u32> {
        let mut reached = BTreeSet::from([entry]);
        let mut level = vec![entry];
        for _ in 0..MOST_CALLS {
            level = level
                .iter()
                .filter_map(|entry| self.0.get(entry))
                .flat_map(|trace| &trace.passed)
                .copied()
                .filter(|&passed| reached.insert(passed))
                .collect();
        }
        reached
            .iter()
            .filter_map(|entry| self.0.get(entry))
            .flat_map(|trace| &trace.compared)
            .copied()
            .collect()
    }
}

/// The arguments of `entries`, by function, so that each function is lifted
/// one time.
fn by_function(entries: &BTreeSet<Entry>) -> Vec<(u64, Vec<usize>)> {
    let mut functions: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for entry in entries {
        functions.entry(entry.function).or_default().push(entry.argument);
    }
    functions.into_iter().collect()
}

fn traces_of_function(
    binary: &Binary,
    tracer: Option<u64>,
    address: u64,
    arguments: &[usize],
) -> Vec<(Entry, Trace)> {
    let Some(body) = Body::of(binary, tracer, address) else { return Vec::new() };
    arguments
        .iter()
        .map(|&argument| (Entry { function: address, argument }, body.trace(argument)))
        .collect()
}

/// A place that can hold something of the command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Slot {
    Register(Reg),
    Flags(FlagsField),
}

/// What a place holds. The command is an `unsigned int`, so 32 bits are
/// enough on each architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    Constant(u32),
    /// The command, after `(command ^ flipped) + added`.
    Command {
        flipped: u32,
        added: u32,
    },
    /// Whether the command is this number.
    IsCommand(u32),
}

impl Held {
    const COMMAND: Self = Self::Command { flipped: 0, added: 0 };

    /// The command that makes this hold `value`.
    fn command_for(self, value: u32) -> Option<u32> {
        match self {
            Self::Command { flipped, added } => Some(value.wrapping_sub(added) ^ flipped),
            Self::Constant(_) | Self::IsCommand(_) => None,
        }
    }

    fn plus(self, more: u32) -> Option<Self> {
        match self {
            Self::Constant(value) => Some(Self::Constant(value.wrapping_add(more))),
            Self::Command { flipped, added } => {
                Some(Self::Command { flipped, added: added.wrapping_add(more) })
            }
            Self::IsCommand(_) => None,
        }
    }

    fn flipped_by(self, bits: u32) -> Option<Self> {
        match self {
            Self::Constant(value) => Some(Self::Constant(value ^ bits)),
            Self::Command { flipped, added: 0 } => {
                Some(Self::Command { flipped: flipped ^ bits, added: 0 })
            }
            Self::Command { .. } | Self::IsCommand(_) => None,
        }
    }
}

/// What the places hold before an instruction.
type State = HashMap<Slot, Held>;

/// The code of one function.
struct Body<'a> {
    arch: &'a dyn Arch,
    convention: CallingConvention,
    insns: Vec<Insn>,
    /// The IL of each instruction, where it has a line.
    lines: Vec<Option<Line>>,
    next: Vec<Vec<usize>>,
    tables: Vec<JumpTable>,
    /// What [`entry_tracer`] gives.
    tracer: Option<u64>,
}

impl<'a> Body<'a> {
    fn of(binary: &'a Binary, tracer: Option<u64>, address: u64) -> Option<Self> {
        let index = function_index(binary, address)?;
        let function =
            Some(&binary.functions[index]).filter(|function| function.code.len() <= MOST_CODE)?;
        let arch: &dyn Arch = binary.isa_of(function).arch();
        let convention = arch.calling_convention(binary.abi)?;
        let (insns, _) = decode_all(arch, &function.code, address);
        if insns.is_empty() {
            return None;
        }
        let context = Context {
            links: &binary.links,
            space: &binary.addresses,
            functions: &binary.functions,
            paired: None,
            abi: binary.abi,
            calls: None,
        };
        let mut shown =
            crate::il_trees_in(arch, &function.code, &insns, Some(context)).into_iter().peekable();
        let lines = insns
            .iter()
            .map(|insn| shown.next_if(|(at, _)| *at == insn.address).map(|(_, line)| line))
            .collect();
        let regions = binary.links.regions();
        let code = address..address + function.code.len() as u64;
        let tables = arch.jump_tables(&Memory::new(&regions), code, &insns);
        let mut next = successors(&insns, |insn| arch.delay_slots(insn));
        let index_of = |at: u64| insns.binary_search_by_key(&at, |insn| insn.address).ok();
        for table in &tables {
            let Some(jump) = index_of(table.jump) else { continue };
            let last = (jump + arch.delay_slots(&insns[jump])).min(insns.len() - 1);
            next[last].extend(table.targets.iter().filter_map(|&target| index_of(target)));
        }
        Some(Self { arch, convention, insns, lines, next, tables, tracer })
    }

    /// The registers of the arguments. The kernel is built with `-mregparm=3`
    /// on 32-bit x86, so it does not pass the first three on the stack.
    fn argument_registers(&self) -> Vec<Reg> {
        const REGPARM: [Reg; 3] = [Reg::General(0), Reg::General(2), Reg::General(1)];
        match self.convention.stack_arguments {
            Some(_) => REGPARM.to_vec(),
            None => self.convention.arguments.iter().map(|argument| argument.reg).collect(),
        }
    }

    /// What the function does with the command in the argument `argument`.
    fn trace(&self, argument: usize) -> Trace {
        let registers = self.argument_registers();
        let Some(&home) = registers.get(argument) else { return Trace::default() };
        // The entry is a node of its own, which puts the command in its place.
        let next: Vec<Vec<usize>> = core::iter::once(vec![1])
            .chain(self.next.iter().map(|edges| edges.iter().map(|edge| edge + 1).collect()))
            .collect();
        let states =
            held_on_every_path_of(&next, |node, state: &mut State| match node.checked_sub(1) {
                None => drop(state.insert(Slot::Register(home), Held::COMMAND)),
                Some(index) => self.step(index, state),
            });
        let states = &states[1..];

        let mut trace = Trace::default();
        for (index, state) in states.iter().enumerate() {
            for statement in self.statements(index) {
                tested_in(statement, state, &mut trace.compared);
            }
            if let Some(callee) = self.leaves_to(index) {
                let state = self.after_delay_slots(index, state);
                let gives =
                    |register: &Reg| state.get(&Slot::Register(*register)) == Some(&Held::COMMAND);
                trace.passed.extend(registers.iter().enumerate().filter_map(
                    |(argument, register)| {
                        gives(register).then_some(Entry { function: callee, argument })
                    },
                ));
            }
        }
        for table in &self.tables {
            trace.compared.extend(self.cases(table, states));
        }
        trace
    }

    fn statements(&self, index: usize) -> &[Statement] {
        match &self.lines[index] {
            Some(Line::Statements(statements)) => statements,
            Some(Line::Raw(_)) | None => &[],
        }
    }

    /// Apply instruction `index` to `state`.
    fn step(&self, index: usize, state: &mut State) {
        for statement in self.statements(index) {
            apply(statement, state);
        }
        // A delay slot runs before the callee does, so the callee can change
        // what the slot wrote.
        let slots = self.arch.delay_slots(&self.insns[index]);
        let is_call = |at: usize| match self.insns[at].kind {
            InsnKind::Call { target } => target.is_none() || target != self.tracer,
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Return => false,
        };
        let ends_call = (is_call(index) && slots == 0)
            || index.checked_sub(1).is_some_and(|before| {
                is_call(before) && self.arch.delay_slots(&self.insns[before]) == 1
            });
        if ends_call {
            state.retain(|slot, _| match slot {
                Slot::Register(register) => self.convention.preserves(*register),
                Slot::Flags(_) => false,
            });
        }
        // The constants matter only while the command is there to compare. To
        // forget them early makes the paths agree sooner.
        if state.values().all(|held| matches!(held, Held::Constant(_))) {
            state.clear();
        }
    }

    /// The function that instruction `index` calls, or jumps to as its last
    /// act.
    fn leaves_to(&self, index: usize) -> Option<u64> {
        let first = self.insns.first()?.address;
        let last = self.insns.last()?.address;
        match self.insns[index].kind {
            InsnKind::Call { target } => target.filter(|_| target != self.tracer),
            InsnKind::Jump { target } | InsnKind::Branch { target } => {
                target.filter(|target| !(first..=last).contains(target))
            }
            InsnKind::Normal | InsnKind::Unknown | InsnKind::Return => None,
        }
    }

    /// `state` as the target of the call `index` gets it.
    fn after_delay_slots(&self, index: usize, state: &State) -> State {
        let slots = self.arch.delay_slots(&self.insns[index]);
        let mut state = state.clone();
        for slot in (index + 1..self.insns.len()).take(slots) {
            for statement in self.statements(slot) {
                apply(statement, &mut state);
            }
        }
        state
    }

    /// The commands that `table` has a case for.
    fn cases(&self, table: &JumpTable, states: &[State]) -> Vec<u32> {
        /// How far before the jump the check of the index can be.
        const REACH: usize = 32;
        let Ok(jump) = self.insns.binary_search_by_key(&table.jump, |insn| insn.address) else {
            return Vec::new();
        };
        let count = table.targets.len() as u32;
        let checked = (jump.saturating_sub(REACH)..=jump).rev().find_map(|index| {
            let held =
                self.statements(index).iter().find_map(|it| bounded(it, &states[index], count))?;
            Some((index, held))
        });
        let Some((check, held)) = checked else { return Vec::new() };
        // A number with no case goes where one past the end of the table does.
        let after = (jump + 1).min(self.insns.len() - 1);
        let defaults: Vec<u64> = self.insns[check..=after]
            .iter()
            .filter_map(|insn| match insn.kind {
                InsnKind::Jump { target } | InsnKind::Branch { target } => target,
                InsnKind::Normal | InsnKind::Unknown | InsnKind::Call { .. } | InsnKind::Return => {
                    None
                }
            })
            .chain([self.insns[after].address])
            .collect();
        (0..count)
            .zip(&table.targets)
            .filter(|(_, target)| !defaults.contains(target))
            .filter_map(|(value, _)| held.command_for(value))
            .collect()
    }
}

/// The constant in `expr`, or what it holds of the command, where that is
/// known.
fn value_of(expr: &Expr, state: &State) -> Option<Held> {
    match expr {
        Expr::Const(constant) | Expr::Absolute(constant) => {
            constant_of(constant.value).map(Held::Constant)
        }
        Expr::Register(register) => read(register, state),
        Expr::Flags(field, Cond::Equal | Cond::NotEqual) => {
            state.get(&Slot::Flags(*field)).copied()
        }
        Expr::Group(value) | Expr::Immediate(value) => value_of(value, state),
        Expr::Unary(op, value) => {
            let Held::Constant(value) = value_of(value, state)? else { return None };
            Some(Held::Constant(match op {
                UnaryOp::Negate => value.wrapping_neg(),
                UnaryOp::Not => !value,
                UnaryOp::LogicalNot => u32::from(value == 0),
            }))
        }
        Expr::Extend { value, from: Width::Bits32 | Width::Bits64, shift: None, .. } => {
            value_of(value, state)
        }
        Expr::Apply(function, arguments) => {
            let Expr::Name(name) = &**function else { return None };
            match (name.as_str(), &arguments[..]) {
                ("sxtw" | "uxtw" | "movsxd", [value]) => value_of(value, state),
                ("compare", [left, right]) => {
                    equality(value_of(left, state)?, value_of(right, state)?)
                }
                _ => None,
            }
        }
        Expr::Binary(op, left, right) => {
            operation(*op, value_of(left, state)?, value_of(right, state)?)
        }
        _ => None,
    }
}

/// The low 32 bits of `value`, unless the others hold more than a sign.
fn constant_of(value: u64) -> Option<u32> {
    let low = value as u32;
    let fits = value == u64::from(low) || value == low.cast_signed() as u64;
    fits.then_some(low)
}

fn read(register: &Register, state: &State) -> Option<Held> {
    let Some(reg) = register.reg() else { return Some(Held::Constant(0)) };
    let held = *state.get(&Slot::Register(reg))?;
    match (held, register.width()) {
        (_, Some(Width::Bits32 | Width::Bits64)) => Some(held),
        (Held::IsCommand(_), Some(_)) if !register.is_high_byte() => Some(held),
        _ => None,
    }
}

fn operation(op: BinaryOp, left: Held, right: Held) -> Option<Held> {
    use Held::Constant;
    match (op, left, right) {
        (BinaryOp::Add, held, Constant(value)) | (BinaryOp::Add, Constant(value), held) => {
            held.plus(value)
        }
        (BinaryOp::Subtract, held, Constant(value)) => held.plus(value.wrapping_neg()),
        (BinaryOp::Xor, held, Constant(value)) | (BinaryOp::Xor, Constant(value), held) => {
            held.flipped_by(value)
        }
        // `test eax, eax` of x86.
        (BinaryOp::And, left, right) if left == right => Some(left),
        (BinaryOp::And, Constant(left), Constant(right)) => Some(Constant(left & right)),
        (BinaryOp::Or, Constant(left), Constant(right)) => Some(Constant(left | right)),
        (BinaryOp::Shift(Shift::Left, _), Constant(value), Constant(bits)) => {
            Some(Constant(value.checked_shl(bits).unwrap_or(0)))
        }
        (BinaryOp::Compare(Relation::Equal | Relation::NotEqual), left, right) => {
            equality(left, right)
        }
        // `sltiu v0, v0, 1` of MIPS tests for zero.
        (BinaryOp::Compare(Relation::UnsignedLess), held, Constant(1)) => {
            equality(held, Constant(0))
        }
        (BinaryOp::Compare(Relation::UnsignedLess), Constant(0), held) => {
            equality(held, Constant(0))
        }
        _ => None,
    }
}

/// What a compare of `left` with `right` tells of the command.
fn equality(left: Held, right: Held) -> Option<Held> {
    match (left, right) {
        (Held::IsCommand(number), Held::Constant(0)) => Some(Held::IsCommand(number)),
        (held, Held::Constant(value)) | (Held::Constant(value), held) => {
            held.command_for(value).map(Held::IsCommand)
        }
        _ => None,
    }
}

/// Apply `statement` to `state`.
fn apply(statement: &Statement, state: &mut State) {
    match statement {
        Statement::Assign { places, value } => {
            let held = match &places[..] {
                [_] => value_of(value, state),
                _ => None,
            };
            for place in places {
                write(place, held, state);
            }
        }
        // The place keeps what it held where the condition does not hold.
        Statement::Conditional { body, .. } => {
            let mut after = state.clone();
            for statement in body {
                apply(statement, &mut after);
            }
            state.retain(|slot, held| after.get(slot) == Some(held));
            // A second compare, as `cmpne r1, r3`, joins the first one, which
            // the condition tests.
            for (slot, held) in after {
                if matches!(slot, Slot::Flags(_)) {
                    state.insert(slot, held);
                }
            }
        }
        Statement::Store { .. }
        | Statement::Call { .. }
        | Statement::CallRegisters(_)
        | Statement::Goto(_)
        | Statement::Branch { .. }
        | Statement::Return
        | Statement::ReturnIf(_) => {}
    }
}

fn write(place: &Place, held: Option<Held>, state: &mut State) {
    let slot = match place {
        Place::Register(register) => match register.reg() {
            Some(reg) => Slot::Register(reg),
            None => return,
        },
        Place::Name(name) => match FlagsField::named(name) {
            Some(field) => Slot::Flags(field),
            None => return,
        },
        Place::Stack(_) | Place::Memory(_) | Place::Part(_) => return,
    };
    let fills = match (place, held) {
        // `sete al` writes one byte, and the code reads that byte.
        (_, Some(Held::IsCommand(_))) => true,
        (Place::Register(register), _) => {
            matches!(register.width(), Some(Width::Bits32 | Width::Bits64))
        }
        _ => true,
    };
    match held.filter(|_| fills) {
        Some(held) => drop(state.insert(slot, held)),
        None => drop(state.remove(&slot)),
    }
}

/// Add the commands that `statement` tests for to `compared`.
fn tested_in(statement: &Statement, state: &State, compared: &mut BTreeSet<u32>) {
    match statement {
        Statement::Branch { cond, .. } | Statement::ReturnIf(cond) => {
            tested_by(cond, state, compared);
        }
        Statement::Assign { value, .. } => match value {
            Expr::Select {
                code:
                    SelectCond::Code(ConditionCode::Eq | ConditionCode::Ne)
                    | SelectCond::Flags(Cond::Equal | Cond::NotEqual),
                ..
            } => flags_test(state, compared),
            Expr::Choose { test, .. } => tested_by(test, state, compared),
            _ => {}
        },
        Statement::Conditional { code: ConditionCode::Eq | ConditionCode::Ne, .. } => {
            flags_test(state, compared);
        }
        Statement::Conditional { .. }
        | Statement::Store { .. }
        | Statement::Call { .. }
        | Statement::CallRegisters(_)
        | Statement::Goto(_)
        | Statement::Return => {}
    }
}

fn tested_by(cond: &Expr, state: &State, compared: &mut BTreeSet<u32>) {
    if let Some(Held::IsCommand(number)) = value_of(cond, state) {
        compared.insert(number);
    }
}

fn flags_test(state: &State, compared: &mut BTreeSet<u32>) {
    if let Some(Held::IsCommand(number)) = state.get(&Slot::Flags(FlagsField::FIRST)) {
        compared.insert(*number);
    }
}

/// What `statement` checks to be below `count`, where that holds something of
/// the command.
fn bounded(statement: &Statement, state: &State, count: u32) -> Option<Held> {
    let (left, right) = match statement {
        Statement::Assign { value, .. } | Statement::Branch { cond: value, .. } => match value {
            Expr::Binary(BinaryOp::Compare(_), left, right) => (&**left, &**right),
            Expr::Apply(function, arguments) => match (&**function, &arguments[..]) {
                (Expr::Name(name), [left, right]) if name == "compare" => (left, right),
                _ => return None,
            },
            _ => return None,
        },
        _ => return None,
    };
    let held = value_of(left, state).filter(|held| matches!(held, Held::Command { .. }))?;
    let Held::Constant(bound) = value_of(right, state)? else { return None };
    (bound == count || bound.wrapping_add(1) == count).then_some(held)
}

#[cfg(test)]
mod tests {
    use hereticus_image::links::ByteOrder;

    use super::*;

    const BASE: u64 = 0x8000_0000;

    /// A raw image of `code`, whose functions start at `starts`, and after it
    /// a word that holds the address of the first one.
    fn kernel(isa: Isa, base: u64, code: &[u32], starts: &[usize]) -> Binary {
        let bytes_of = |word: u32| match isa.byte_order() {
            ByteOrder::Little => word.to_le_bytes(),
            ByteOrder::Big => word.to_be_bytes(),
        };
        let code: Vec<u8> = code.iter().flat_map(|&word| bytes_of(word)).collect();
        let mut image = code.clone();
        image.resize(code.len().next_multiple_of(8), 0);
        let low = bytes_of(base as u32);
        let high = bytes_of((base >> 32) as u32);
        let pointer = match (isa.address_width().bytes(), isa.byte_order()) {
            (4, _) => low.to_vec(),
            (_, ByteOrder::Little) => [low, high].concat(),
            (_, ByteOrder::Big) => [high, low].concat(),
        };
        image.extend(pointer);
        let mut binary = Binary::parse_raw(&image, base, isa).expect("the code reads");
        let ends = starts.iter().skip(1).copied().chain([code.len()]);
        binary.functions = starts
            .iter()
            .zip(ends)
            .map(|(&start, end)| Function {
                name: String::new(),
                address: base + start as u64,
                code: code[start..end].to_vec(),
            })
            .collect();
        binary
    }

    /// The commands of each handler of `binary`.
    fn commands(binary: &Binary) -> Vec<(u64, Vec<u32>)> {
        ioctl_handlers(binary)
            .into_iter()
            .map(|handler| {
                (handler.address, handler.commands.iter().map(|command| command.raw).collect())
            })
            .collect()
    }

    #[test]
    fn the_constants_that_the_command_is_compared_with_are_its_commands() {
        let code = [
            0x528a_4020, // mov w0, #0x5201
            0x72a8_0080, // movk w0, #0x4004, lsl #16
            0x6b00_003f, // cmp w1, w0
            0x5400_00a0, // b.eq $+0x14
            0x528a_4080, // mov w0, #0x5204
            0x6b00_003f, // cmp w1, w0
            0x5400_0041, // b.ne $+0x8
            0x5280_0000, // mov w0, #0
            0xd65f_03c0, // ret
        ];
        let binary = kernel(Isa::Aarch64, BASE, &code, &[0]);
        assert_eq!(commands(&binary), [(BASE, vec![0x5204, 0x4004_5201])]);
    }

    #[test]
    fn a_function_that_no_data_points_at_is_no_handler() {
        let code = [
            0xd503_201f, // nop
            0xd65f_03c0, // ret
            0x528a_8368, // mov w8, #0x541b
            0x6b08_003f, // cmp w1, w8
            0x5400_0040, // b.eq $+0x8
            0x5280_0000, // mov w0, #0
            0xd65f_03c0, // ret
        ];
        assert_eq!(commands(&kernel(Isa::Aarch64, BASE, &code, &[0, 8])), []);
    }

    #[test]
    fn a_command_goes_on_into_the_function_that_gets_it() {
        let code = [
            0xa9be_7bfd, // stp x29, x30, [sp, #-0x20]!
            0xf900_0bf3, // str x19, [sp, #0x10]
            0x2a01_03f3, // mov w19, w1
            0x528a_c088, // mov w8, #0x5604
            0x6b08_003f, // cmp w1, w8
            0x5400_0060, // b.eq $+0xc
            0x2a13_03e2, // mov w2, w19
            0x9400_0004, // bl $+0x10
            0xf940_0bf3, // ldr x19, [sp, #0x10]
            0xa8c2_7bfd, // ldp x29, x30, [sp], #0x20
            0xd65f_03c0, // ret
            0x528a_c0a8, // mov w8, #0x5605
            0x6b08_005f, // cmp w2, w8
            0x1a9f_17e0, // cset w0, eq
            0x3400_0040, // cbz w0, $+0x8
            0x5280_0020, // mov w0, #1
            0xd65f_03c0, // ret
        ];
        let binary = kernel(Isa::Aarch64, BASE, &code, &[0, 0x2c]);
        assert_eq!(commands(&binary), [(BASE, vec![0x5604, 0x5605])]);
    }

    #[test]
    fn the_call_of_the_tracer_keeps_the_command() {
        let code = [
            0xaa1e_03e9, // mov x9, x30
            0x9400_0006, // bl $+0x18
            0x528a_8368, // mov w8, #0x541b
            0x6b08_003f, // cmp w1, w8
            0x5400_0040, // b.eq $+0x8
            0x5280_0000, // mov w0, #0
            0xd65f_03c0, // ret
            0xd65f_0120, // ret x9
        ];
        let binary = kernel(Isa::Aarch64, BASE, &code, &[0, 0x1c]);
        assert_eq!(commands(&binary), [(BASE, vec![0x541b])]);
    }

    #[test]
    fn an_entry_that_only_jumps_stands_for_its_target() {
        let code = [
            0xd503_245f, // bti c
            0x1400_0001, // b $+0x4
            0x528a_8368, // mov w8, #0x541b
            0x6b08_003f, // cmp w1, w8
            0x5400_0040, // b.eq $+0x8
            0x5280_0000, // mov w0, #0
            0xd65f_03c0, // ret
        ];
        let binary = kernel(Isa::Aarch64, BASE, &code, &[0, 8]);
        assert_eq!(commands(&binary), [(BASE + 8, vec![0x541b])]);
    }

    #[test]
    fn a_powerpc_compare_after_xoris_gives_the_whole_command() {
        let code = [
            0x6c89_2000, // xoris r9, r4, 0x2000
            0x2809_5206, // cmplwi r9, 0x5206
            0x4182_0014, // beq $+0x14
            0x6c89_8004, // xoris r9, r4, 0x8004
            0x2809_5201, // cmplwi r9, 0x5201
            0x4182_0008, // beq $+0x8
            0x3860_0000, // li r3, 0
            0x4e80_0020, // blr
        ];
        let binary = kernel(Isa::PowerPc, 0xc000_0000, &code, &[0]);
        assert_eq!(commands(&binary), [(0xc000_0000, vec![0x2000_5206, 0x8004_5201])]);
    }

    #[test]
    fn a_mips_delay_slot_gives_the_command_to_the_callee() {
        let code = [
            0x3c02_4004, // lui v0, 0x4004
            0x3442_5200, // ori v0, v0, 0x5200
            0x10a2_0003, // beq a1, v0, $+0x10
            0x0000_0000, // nop
            0x0800_0008, // j 0x80000020
            0x00a0_3025, // move a2, a1
            0x03e0_0008, // jr ra
            0x0000_0000, // nop
            0x38c2_5401, // xori v0, a2, 0x5401
            0x2c42_0001, // sltiu v0, v0, 1
            0x1440_fffb, // bnez v0, $-0x10
            0x0000_0000, // nop
            0x03e0_0008, // jr ra
            0x0000_0000, // nop
        ];
        let binary = kernel(Isa::Mips32Be, BASE, &code, &[0, 0x20]);
        assert_eq!(commands(&binary), [(BASE, vec![0x5401, 0x4004_5200])]);
    }

    #[test]
    fn each_case_of_a_jump_table_is_a_command_but_the_default() {
        let code = [
            0xe241_1c56, // sub r1, r1, #0x5600
            0xe351_0003, // cmp r1, #3
            0x979f_f101, // ldrls pc, [pc, r1, lsl #2]
            0xea00_0005, // b 0x8028
            0x0000_8020,
            0x0000_8028,
            0x0000_8030,
            0x0000_8028,
            0xe3a0_0001, // mov r0, #1
            0xe12f_ff1e, // bx lr
            0xe3e0_0015, // mvn r0, #0x15
            0xe12f_ff1e, // bx lr
            0xe3a0_0002, // mov r0, #2
            0xe12f_ff1e, // bx lr
        ];
        let binary = kernel(Isa::Arm32, 0x8000, &code, &[0]);
        assert_eq!(commands(&binary), [(0x8000, vec![0x5600, 0x5602])]);
    }

    #[test]
    fn a_compare_that_runs_on_a_condition_joins_the_one_before() {
        let code = [
            0xe305_3401, // movw r3, #0x5401
            0xe151_0003, // cmp r1, r3
            0xe305_2402, // movw r2, #0x5402
            0x1151_0002, // cmpne r1, r2
            0x0a00_0000, // beq $+0x8
            0xe3a0_0000, // mov r0, #0
            0xe12f_ff1e, // bx lr
        ];
        let binary = kernel(Isa::Arm32, 0x8000, &code, &[0]);
        assert_eq!(commands(&binary), [(0x8000, vec![0x5401, 0x5402])]);
    }

    #[test]
    fn a_32_bit_x86_kernel_passes_the_command_in_edx() {
        // cmp edx, 0x541b; je $+4; xor eax, eax; ret
        let code = [0x541b_fa81, 0x0274_0000, 0x90c3_c031];
        let binary = kernel(Isa::X86, 0xc100_0000, &code, &[0]);
        assert_eq!(commands(&binary), [(0xc100_0000, vec![0x541b])]);
    }

    #[test]
    fn arithmetic_on_a_command_is_undone() {
        let held = Held::COMMAND
            .flipped_by(0x2000_0000)
            .and_then(|held| held.plus(0u32.wrapping_sub(0x5200)));
        assert_eq!(held.and_then(|held| held.command_for(4)), Some(0x2000_5204));
        let moved = Held::COMMAND.plus(1).expect("a sum of a command is known");
        assert_eq!(moved.flipped_by(1), None, "a flip after a sum is not kept");
        assert_eq!(Held::Constant(4).command_for(4), None);
    }

    #[test]
    fn numbers_that_are_no_commands_show_no_handler() {
        let is_handler = |numbers: &[u32]| {
            let command = |&raw: &u32| Command { raw, encoding: Encoding::Generic };
            are_of_a_handler(&numbers.iter().map(command).collect::<Vec<_>>())
        };
        assert!(is_handler(&[0x541b]), "FIONREAD");
        assert!(is_handler(&[0x4004_5201]), "a size says that it is a command");
        assert!(is_handler(&[0x5604, 0x5605]), "two of one type");
        assert!(!is_handler(&[0x5604, 0x4b31]), "one each of two types");
        assert!(!is_handler(&[0x4000, 0x8000]), "the types of an ACL");
        assert!(!is_handler(&[0x3e9, 0x3ea, 0x3eb]), "options of a socket");
        assert!(!is_handler(&[0x4200, 0x4201]), "requests of ptrace");
        assert!(!is_handler(&[]));
    }

    #[test]
    fn addresses_in_the_image_are_no_commands() {
        let binary = kernel(Isa::Mips32, BASE, &[0x03e0_0008, 0], &[0]);
        let command = |raw| Command { raw, encoding: Encoding::Wide };
        assert!(are_addresses(&[command(0x8004_5200)], &binary));
        assert!(!are_addresses(&[command(0x8004_5201)], &binary), "it is not aligned");
        assert!(!are_addresses(&[command(0x8004_5200), command(0x5401)], &binary));
    }
}
