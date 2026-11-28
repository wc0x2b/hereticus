//! Check that the high IL of a function computes what its IL computes.
//!
//! The high IL folds statements into one another, shows registers by their
//! roles as `arg1` and `ret`, and hides the keeping of the frame. Each of
//! these rewrites must keep what the function does. This module runs the
//! two views of one function on the same registers and memory, and
//! compares what each does that a caller can see: the stores outside the
//! frame, the calls and their arguments, the way each branch goes, and the
//! result at the return. Where the two views do the same on many random
//! inputs, the folds are likely right; where they differ on one input, a
//! fold is wrong, or the high IL shows too little to tell.
//!
//! A [`Program`] holds the statements of one view, parsed once. [`check`]
//! runs two of them on the inputs that a seed gives. The names of the
//! registers are those of AArch64.
//!
//! The model of the world outside the function is simple. Memory that the
//! function did not write holds values that a hash of the address gives.
//! A call gives a new result, changes the registers that a call can
//! change, and can change any memory, so after it all memory reads anew.

mod parse;

use std::collections::HashMap;

use hereticus_il::Width;

use self::parse::{
    BinaryOp, Expr, FlagCond, Line, Place, Relation, Signedness, Step, Symbol, UnaryOp,
    is_stack_place,
};
use crate::Statement;

/// How many statements a run can take before it stops, so that a loop
/// whose end the inputs do not reach does not run for ever.
const STEP_LIMIT: usize = 10_000;

/// How far below the stack pointer at the entry the frame of the function
/// can reach. A store there is no store a caller sees.
const FRAME_DEPTH: u64 = 1 << 20;

/// The registers that pass the arguments of a call, `x0` to `x7`.
const ARGUMENT_REGISTERS: usize = 8;

/// The highest register, `x30`.
const LAST_REGISTER: usize = 30;

/// The statements of one view of a function, parsed.
#[derive(Clone, Debug)]
pub struct Program {
    lines: Vec<(u64, String, Line)>,
    /// The index of each line by its address, in the order of the
    /// addresses, to find where a branch goes.
    by_address: Vec<(u64, usize)>,
}

impl Program {
    /// Parse each statement of one view.
    pub fn new(statements: &[Statement]) -> Self {
        let lines: Vec<(u64, String, Line)> = statements
            .iter()
            .map(|statement| {
                (statement.address, statement.text.clone(), parse::line(&statement.text))
            })
            .collect();
        let mut by_address: Vec<(u64, usize)> =
            lines.iter().enumerate().map(|(index, (address, ..))| (*address, index)).collect();
        by_address.sort_unstable();
        Self { lines, by_address }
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

    /// The first line at or after `address`. A branch of the high IL can
    /// go to an instruction that it hides; the code runs on from there to
    /// the next line it shows.
    fn index_at(&self, address: u64) -> Option<usize> {
        let at = self.by_address.partition_point(|(line, _)| *line < address);
        self.by_address.get(at).map(|(_, index)| *index)
    }
}

/// What a function does that its caller can see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A store outside the frame of the function.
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
    let il_run = Machine::new(il, setup.inputs, seed).run();
    let hil_run = Machine::new(hil, setup.inputs, seed).run();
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
            Event::Call { callee: il_callee, arguments: il_arguments },
            Event::Call { callee: hil_callee, arguments: hil_arguments },
        ) => {
            il_callee == hil_callee
                && il_arguments
                    .iter()
                    .zip(hil_arguments)
                    .all(|(il, hil)| same_argument(il.bits, *hil, setup.inputs))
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
    inputs: Inputs,
    seed: u64,
    registers: [u64; LAST_REGISTER + 1],
    stack: u64,
    flags: Option<Nzcv>,
    /// The bytes that the function wrote since the last call.
    memory: HashMap<u64, u8>,
    /// How many calls ran: the memory after each reads anew.
    calls: u64,
    /// What the last call gave back.
    result: Option<u64>,
    /// The argument registers and the stack pointer at the entry.
    entry_arguments: [u64; ARGUMENT_REGISTERS],
    entry_stack: u64,
    events: Vec<(usize, Event)>,
    /// The line that runs.
    line: usize,
}

impl<'p> Machine<'p> {
    fn new(program: &'p Program, inputs: Inputs, seed: u64) -> Self {
        let registers: [u64; LAST_REGISTER + 1] =
            core::array::from_fn(|number| inputs.value(seed, Tag::Register, number as u64));
        let entry_arguments = core::array::from_fn(|number| registers[number]);
        // A stack pointer is a multiple of 16, high in the address space.
        let stack = 0x7ff0_0000_0000 + (mix(seed) & 0xffff_fff0);
        Self {
            program,
            inputs,
            seed,
            registers,
            stack,
            flags: None,
            memory: HashMap::new(),
            calls: 0,
            result: None,
            entry_arguments,
            entry_stack: stack,
            events: Vec::new(),
            line: 0,
        }
    }

    fn run(mut self) -> Run {
        let mut taken = 0;
        let ending = loop {
            let Some((address, _, line)) = self.program.lines.get(self.line) else {
                break Ending::Finished;
            };
            taken += 1;
            if taken > STEP_LIMIT {
                break Ending::Stopped(self.line, Stop::StepLimit);
            }
            let Line::Steps(steps) = line else {
                break Ending::Stopped(self.line, Stop::UnknownLine);
            };
            match self.line_flow(*address, steps) {
                Ok(Flow::Next) => self.line += 1,
                Ok(Flow::Jump(target)) => match self.program.index_at(target) {
                    Some(index) => self.line = index,
                    None => break Ending::Finished,
                },
                Ok(Flow::End) => break Ending::Finished,
                Err(stop) => break Ending::Stopped(self.line, stop),
            }
        };
        Run { events: self.events, ending }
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

    fn emit(&mut self, event: Event) {
        self.events.push((self.line, event));
    }

    fn step(&mut self, address: u64, step: &Step) -> Result<Flow, Stop> {
        match step {
            Step::Assign(places, value) => self.assign(places, value)?,
            Step::Store { width, address, values } => {
                let first = self.word(address, Width::Bits64)?.bits;
                let size = u64::from(width.bits() / 8);
                for (at, value) in (0..).map(|n| first.wrapping_add(n * size)).zip(values) {
                    let value = self.word(value, *width)?;
                    self.store(at, *width, value.bits)?;
                }
            }
            Step::Call { callee, arguments, result: _ } => {
                let callee = self.callee(callee)?;
                let arguments = arguments
                    .iter()
                    .map(|argument| self.word(argument, Width::Bits64))
                    .collect::<Result<Vec<_>, _>>()?;
                self.call(callee, arguments);
            }
            Step::CallRegisters(callee) => {
                let callee = self.callee(callee)?;
                let arguments = self.argument_registers();
                self.call(callee, arguments);
            }
            Step::Goto(Expr::Relative(distance)) => {
                return Ok(Flow::Jump(address.wrapping_add_signed(*distance)));
            }
            // A jump to another function is a call that returns for this
            // one. It shows no arguments, and the registers that it does not
            // pass can hold anything, so only the callee counts.
            Step::Goto(callee) => {
                let callee = self.callee(callee)?;
                self.emit(Event::Call { callee, arguments: Vec::new() });
                return Ok(Flow::End);
            }
            Step::Branch(cond, Expr::Relative(distance)) => {
                let taken = self.word(cond, Width::Bits64)?.bits != 0;
                let way = if taken { Way::Taken } else { Way::NotTaken };
                self.emit(Event::Branch { at: address, way });
                if taken {
                    return Ok(Flow::Jump(address.wrapping_add_signed(*distance)));
                }
            }
            Step::Branch(..) => return Err(Stop::Unsupported("a branch to another function")),
            Step::Return => {
                self.emit(Event::Return { result: self.registers[0] });
                return Ok(Flow::End);
            }
        }
        Ok(Flow::Next)
    }

    fn argument_registers(&self) -> Vec<Word> {
        self.registers[..ARGUMENT_REGISTERS]
            .iter()
            .map(|bits| Word::of_width(*bits, Width::Bits64))
            .collect()
    }

    fn assign(&mut self, places: &[Place], value: &Expr) -> Result<(), Stop> {
        let hint = match places {
            [Place::Name(name)] => register_width(name).unwrap_or(Width::Bits64),
            _ => Width::Bits64,
        };
        match (places, value) {
            ([place], value) => {
                let value = self.value(value, hint)?;
                self.write(place, value)
            }
            // A load of a pair, as `ldp`, fills each place from the next
            // address.
            (places, Expr::Load { width, signed, address }) => {
                let first = self.word(address, Width::Bits64)?.bits;
                let size = u64::from(width.bits() / 8);
                for (at, place) in (0..).map(|n| first.wrapping_add(n * size)).zip(places) {
                    let loaded = self.load(at, *width, *signed)?;
                    self.write(place, Value::Word(loaded))?;
                }
                Ok(())
            }
            _ => Err(Stop::Unsupported("two places for one value that is no load")),
        }
    }

    fn write(&mut self, place: &Place, value: Value) -> Result<(), Stop> {
        let Place::Name(name) = place;
        match (name.as_str(), value) {
            ("flags", Value::Flags(flags)) => {
                self.flags = Some(flags);
                Ok(())
            }
            // `tst` shows as `flags = x0 & 3`: it sets N and Z by the value,
            // and clears C and V.
            ("flags", Value::Word(word)) => {
                let width = word.width.unwrap_or(Width::Bits64);
                self.flags = Some(Nzcv {
                    negative: (word.bits >> (width.bits() - 1)) & 1 == 1,
                    zero: word.bits == 0,
                    carry: false,
                    overflow: false,
                });
                Ok(())
            }
            (_, Value::Flags(_)) => Err(Stop::Unsupported("flags written to a register")),
            (place, Value::Word(word)) if is_stack_place(place) => {
                let at = self.stack_place(place)?;
                self.store(at, word.width.unwrap_or(Width::Bits64), word.bits)
            }
            (register, Value::Word(word)) => self.set_register(register, word.bits),
        }
    }

    fn set_register(&mut self, name: &str, bits: u64) -> Result<(), Stop> {
        match register(name) {
            Some(Register::General(number, width)) => {
                // A write of a W register clears the upper half of its X
                // register.
                self.registers[number] = bits & width.mask();
                Ok(())
            }
            Some(Register::Zero(_)) => Ok(()),
            Some(Register::Stack(width)) => {
                self.stack = bits & width.mask();
                Ok(())
            }
            None => Err(Stop::UnknownName(name.to_string())),
        }
    }

    /// The value of `expr` as a word.
    fn word(&mut self, expr: &Expr, hint: Width) -> Result<Word, Stop> {
        match self.value(expr, hint)? {
            Value::Word(word) => Ok(word),
            Value::Flags(_) => Err(Stop::Unsupported("flags read as a value")),
        }
    }

    /// The value of `expr`. `hint` is the width of the place it goes to,
    /// which a place on the stack as `var_8` takes, as it names no width.
    fn value(&mut self, expr: &Expr, hint: Width) -> Result<Value, Stop> {
        let word = match expr {
            Expr::Const(bits) => Word::new(*bits, None),
            Expr::Name(name) => self.read_name(name, hint)?,
            Expr::AddressOf(symbol) => Word::of_width(self.address_of(symbol)?, Width::Bits64),
            Expr::Slot(name) => Word::of_width(symbol_hash("@", name), Width::Bits64),
            Expr::Relative(_) => return Err(Stop::Unsupported("a branch target as a value")),
            // A slot of the global offset table holds the address of its
            // symbol, which the high IL shows as `&name`.
            Expr::Load { width: Width::Bits64, address, .. }
                if let Expr::Slot(name) = address.as_ref() =>
            {
                Word::of_width(symbol_hash("&", name), Width::Bits64)
            }
            Expr::Load { width, signed, address } => {
                let at = self.word(address, Width::Bits64)?.bits;
                self.load(at, *width, *signed)?
            }
            Expr::Unary(op, value) => unary(*op, self.word(value, hint)?),
            Expr::Binary(op, left, right) => {
                let left = self.word(left, hint)?;
                let right = self.word(right, hint)?;
                binary(*op, left, right)
            }
            Expr::Extend { value, from, signed, shift } => {
                let value = self.word(value, hint)?;
                Word::of_width(extend(value.bits, *from, *signed) << shift, Width::Bits64)
            }
            Expr::Select { cond, then, otherwise } => {
                let flags = self.flags.ok_or(Stop::UnknownFlags)?;
                let chosen = if flags.holds(*cond) { then } else { otherwise };
                return self.value(chosen, hint);
            }
            Expr::Flags(cond) => {
                let flags = self.flags.ok_or(Stop::UnknownFlags)?;
                Word::new(u64::from(flags.holds(*cond)), None)
            }
            Expr::Apply(callee, arguments) => return self.apply(callee, arguments, hint),
        };
        Ok(Value::Word(word))
    }

    /// An operation that the IL spells as a function, or a call of the
    /// high IL inside an expression, as `if (strlen(x0) == 0) …`.
    fn apply(&mut self, callee: &Expr, arguments: &[Expr], hint: Width) -> Result<Value, Stop> {
        let mut words = Vec::with_capacity(arguments.len());
        for argument in arguments {
            match self.value(argument, hint)? {
                Value::Word(word) => words.push(word),
                Value::Flags(_) => return Err(Stop::Unsupported("flags as an argument")),
            }
        }
        if let Expr::Name(name) = callee
            && let Some(value) = operation(name, &words)
        {
            return value;
        }
        let callee = self.callee(callee)?;
        Ok(Value::Word(Word::of_width(self.call(callee, words), Width::Bits64)))
    }

    /// The address a call goes to: the value of a register or a role, or a
    /// hash of the name of a function.
    fn callee(&mut self, callee: &Expr) -> Result<u64, Stop> {
        match callee {
            Expr::Name(name) => match self.read_name(name, Width::Bits64) {
                Ok(word) => Ok(word.bits),
                Err(Stop::UnknownName(_)) => Ok(symbol_hash("", name)),
                Err(stop) => Err(stop),
            },
            callee => Ok(self.word(callee, Width::Bits64)?.bits),
        }
    }

    fn call(&mut self, callee: u64, arguments: Vec<Word>) -> u64 {
        self.emit(Event::Call { callee, arguments });
        self.calls += 1;
        // A call changes the registers that the convention lets it change,
        // but compiled code never reads one of them before it writes it
        // again. The high IL can move a call past the writes of such a
        // register, as it folds the call into a later line, so a change of
        // them would show that move as a difference where the function does
        // the same. A call changes only `x0`, the flags and memory here.
        let result = self.inputs.value(self.seed, Tag::Result, self.calls);
        self.registers[0] = result;
        self.result = Some(result);
        self.flags = None;
        self.memory.clear();
        result
    }

    fn read_name(&self, name: &str, hint: Width) -> Result<Word, Stop> {
        if let Some(register) = register(name) {
            return Ok(match register {
                Register::General(number, width) => Word::of_width(self.registers[number], width),
                Register::Zero(width) => Word::of_width(0, width),
                Register::Stack(width) => Word::of_width(self.stack, width),
            });
        }
        if name == "ret" {
            let result = self.result.ok_or(Stop::NoCallYet)?;
            return Ok(Word::of_width(result, Width::Bits64));
        }
        if let Some(number) = argument_number(name) {
            return Ok(Word::of_width(self.entry_arguments[number], Width::Bits64));
        }
        if is_stack_place(name) {
            let at = self.stack_place(name)?;
            return self.load(at, hint, Signedness::Unsigned);
        }
        Err(Stop::UnknownName(name.to_string()))
    }

    /// The address of a place on the stack, by its distance from the stack
    /// pointer at the entry: `var_8` is 8 bytes below it, and `arg_10` is
    /// 0x10 bytes above it.
    fn stack_place(&self, name: &str) -> Result<u64, Stop> {
        let parse = |hex: &str| u64::from_str_radix(hex, 16).ok();
        if let Some(below) = name.strip_prefix("var_").and_then(parse) {
            return Ok(self.entry_stack.wrapping_sub(below));
        }
        if let Some(above) = name.strip_prefix("arg_").and_then(parse) {
            return Ok(self.entry_stack.wrapping_add(above));
        }
        Err(Stop::UnknownName(name.to_string()))
    }

    fn address_of(&self, symbol: &Symbol) -> Result<u64, Stop> {
        match symbol {
            Symbol::Named(name) if is_stack_place(name) => self.stack_place(name),
            Symbol::Named(name) => Ok(symbol_hash("&", name)),
            Symbol::Text(text) => Ok(symbol_hash("\"", text)),
        }
    }

    fn load(&self, address: u64, width: Width, signed: Signedness) -> Result<Word, Stop> {
        let size = byte_count(width)?;
        let bits = (0..size).rev().fold(0, |bits, offset| {
            let at = address.wrapping_add(offset);
            let byte = match self.memory.get(&at) {
                Some(byte) => *byte,
                None => self.fresh_byte(at),
            };
            (bits << 8) | u64::from(byte)
        });
        Ok(match signed {
            Signedness::Unsigned => Word::of_width(bits, width),
            Signedness::Signed => Word::of_width(sign_extend(bits, width) as u64, Width::Bits64),
        })
    }

    fn store(&mut self, address: u64, width: Width, bits: u64) -> Result<(), Stop> {
        let size = byte_count(width)?;
        for offset in 0..size {
            let byte = (bits >> (8 * offset)) as u8;
            self.memory.insert(address.wrapping_add(offset), byte);
        }
        let in_frame = self.entry_stack.wrapping_sub(address).wrapping_sub(1) < FRAME_DEPTH;
        if !in_frame {
            self.emit(Event::Store { address, width, value: bits & width.mask() });
        }
        Ok(())
    }

    /// A byte that memory holds where the function did not write it since
    /// the last call: a byte of the word that a hash of its address gives.
    fn fresh_byte(&self, address: u64) -> u8 {
        let word = fresh(self.seed, Tag::Memory, (address & !7) ^ (self.calls << 56));
        (word >> (8 * (address & 7))) as u8
    }
}

/// A register, as AArch64 names it.
enum Register {
    /// `x0` to `x30`, read as 64 bits, or `w0` to `w30`, as 32.
    General(usize, Width),
    /// `xzr` or `wzr`.
    Zero(Width),
    /// `sp` or `wsp`.
    Stack(Width),
}

fn register(name: &str) -> Option<Register> {
    match name {
        "xzr" => return Some(Register::Zero(Width::Bits64)),
        "wzr" => return Some(Register::Zero(Width::Bits32)),
        "sp" => return Some(Register::Stack(Width::Bits64)),
        "wsp" => return Some(Register::Stack(Width::Bits32)),
        _ => {}
    }
    let (width, number) = match name.split_at_checked(1)? {
        ("x", number) => (Width::Bits64, number),
        ("w", number) => (Width::Bits32, number),
        _ => return None,
    };
    // `x01` is no register.
    if number.len() > 1 && number.starts_with('0') {
        return None;
    }
    let number: usize = number.parse().ok()?;
    (number <= LAST_REGISTER).then_some(Register::General(number, width))
}

/// The width that a write to the register `name` sets.
fn register_width(name: &str) -> Option<Width> {
    match register(name)? {
        Register::General(_, width) | Register::Zero(width) | Register::Stack(width) => Some(width),
    }
}

/// The index of an argument register that a role as `arg1` names.
fn argument_number(name: &str) -> Option<usize> {
    let number: usize = name.strip_prefix("arg")?.parse().ok()?;
    (1..=ARGUMENT_REGISTERS).contains(&number).then(|| number - 1)
}

/// An operation that the IL spells as a function, by its name. `None`
/// where `name` is no such operation, so that it is a call.
fn operation(name: &str, arguments: &[Word]) -> Option<Result<Value, Stop>> {
    let word = |bits: u64| Ok(Value::Word(Word::of_width(bits, Width::Bits64)));
    let field = |lsb: Word, width: Word| -> Result<(u32, u32), Stop> {
        match (u32::try_from(lsb.bits), u32::try_from(width.bits)) {
            (Ok(lsb), Ok(width)) if (1..=64).contains(&width) && lsb + width <= 64 => {
                Ok((lsb, width))
            }
            _ => Err(Stop::Unsupported("a bit field outside 64 bits")),
        }
    };
    let ones = |width: u32| u64::MAX >> (64 - width);
    Some(match (name, arguments) {
        ("compare", [left, right]) => {
            let width = wider(left.width, right.width).unwrap_or(Width::Bits64);
            Ok(Value::Flags(Nzcv::of_compare(*left, *right, width)))
        }
        ("nzcv", [bits]) => Ok(Value::Flags(Nzcv::of_bits(bits.bits))),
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
        ("bfxil", [dest, source, lsb, width]) => field(*lsb, *width).map(|(lsb, width)| {
            let bits = (dest.bits & !ones(width)) | ((source.bits >> lsb) & ones(width));
            Value::Word(Word::new(bits, dest.width))
        }),
        ("umulh", [left, right]) => {
            word(((u128::from(left.bits) * u128::from(right.bits)) >> 64) as u64)
        }
        ("smulh", [left, right]) => {
            let product = i128::from(left.signed()) * i128::from(right.signed());
            word((product >> 64) as u64)
        }
        _ if is_known_function(name) => Err(Stop::Unsupported("an operation not modeled")),
        _ => return None,
    })
}

/// Whether `name` is an operation that the IL spells as a function but
/// this module does not model, so that it is no call.
fn is_known_function(name: &str) -> bool {
    const NAMES: [&str; 22] = [
        "compare", "nzcv", "rev", "rev16", "rev32", "rbit", "clz", "cls", "extr", "scvtf", "ucvtf",
        "fcvtzs", "fcvtzu", "fcvt", "frintm", "frintp", "frintn", "frintz", "fneg", "fabs",
        "fsqrt", "fmadd",
    ];
    NAMES.contains(&name)
}

fn unary(op: UnaryOp, value: Word) -> Word {
    match op {
        UnaryOp::Negate => Word::new(value.bits.wrapping_neg(), value.width),
        UnaryOp::Not => Word::new(!value.bits, value.width),
        UnaryOp::LogicalNot => Word::new(u64::from(value.bits == 0), None),
    }
}

fn binary(op: BinaryOp, left: Word, right: Word) -> Word {
    let width = wider(left.width, right.width);
    let bits = width.unwrap_or(Width::Bits64).bits();
    let (a, b) = (left.bits & mask(width), right.bits & mask(width));
    let amount = (right.bits % u64::from(bits)) as u32;
    let result = match op {
        BinaryOp::Add => a.wrapping_add(b),
        BinaryOp::Subtract => a.wrapping_sub(b),
        BinaryOp::Multiply => a.wrapping_mul(b),
        // AArch64 gives zero for a divide by zero.
        BinaryOp::Divide => a.checked_div(b).unwrap_or(0),
        BinaryOp::And => a & b,
        BinaryOp::Or => a | b,
        BinaryOp::Xor => a ^ b,
        BinaryOp::ShiftLeft => a << amount,
        BinaryOp::ShiftRight => a >> amount,
        BinaryOp::ShiftRightArithmetic => {
            (sign_extend(a, width.unwrap_or(Width::Bits64)) >> amount) as u64
        }
        BinaryOp::RotateRight if amount == 0 => a,
        BinaryOp::RotateRight => (a >> amount) | (a << (bits - amount)),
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
