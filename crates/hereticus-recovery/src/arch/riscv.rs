//! The rules that find functions in RISC-V code, 32-bit and 64-bit.
//!
//! An instruction is 2 or 4 bytes, and a function starts at any even
//! address, so a linker pads little. A function that makes a frame opens
//! with `addi sp, sp, -N`, and one that calls saves `ra` there:
//!
//! ```text
//! addi sp, sp, -0x20
//! sd   ra, 0x18(sp)
//! ```
//!
//! Code forms an address from two parts, as MIPS does: `auipc` adds the
//! upper 20 bits of a distance to its own address, and an `addi`, a load or a
//! store adds the lower 12. Code that is not PIC can use `lui` in place of
//! `auipc`, for an address below 2 GiB. A linker shortens the pair where the
//! data lies near the value that `gp` holds, to one `addi` from `gp`.
//!
//! No data sits among the code: a `switch` keeps its table in `.rodata`.

use super::{Insn, InsnKind, JumpTable, Memory, Recovery};
use core::ops::Range;
use hereticus_il::arch::Decoder as _;
use hereticus_il::arch::riscv::*;
use hereticus_il::{AccessKind, Reg};
use hereticus_memory::{AddressSpace, ConstantKind};
use std::collections::HashMap;

/// `c.nop`, which is `c.addi zero, 0`.
const SHORT_NOP: [u8; SHORTEST] = [0x01, 0x00];

/// `nop`, which is `addi zero, zero, 0`.
const LONG_NOP: [u8; LONGEST] = [0x13, 0x00, 0x00, 0x00];

/// A zero halfword, which is `c.unimp`: it traps.
const ZERO: [u8; SHORTEST] = [0; SHORTEST];

/// The registers a call does not keep: `ra`, `t0` to `t6` and `a0` to
/// `a7`.
const VOLATILE: [u8; 16] = [1, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31];

/// `t1`, through which the ABI makes a tail call to a far function.
const T1: u8 = 6;

/// `t2`, which the first entry of a PLT forms the address of the global
/// offset table in.
const T2: u8 = 7;

/// `t3`, which a stub of a PLT loads its slot into.
const T3: u8 = 28;

/// The size of a stub of the PLT, and of the first entry, which calls the
/// lazy resolver.
const STUB_LEN: usize = 16;
const PLT_HEADER_LEN: usize = 32;

/// How far back the parts of a table jump may lie.
const TABLE_LOOK_BACK: usize = 32;

/// How far back the `li` of the number of cases may lie. A loop around a
/// `switch` keeps the number in a register.
const BOUND_LOOK_BACK: usize = 256;

/// More cases than any `switch` a compiler turns into one table.
const MOST_CASES: usize = 4096;

/// How far from its jump a case may lie when no bound gives the number of
/// cases. A table is followed by other data, which this keeps from reading
/// as more cases.
const MOST_CASE_DISTANCE: u64 = 0x1_0000;

/// The value `reader` holds of `value`: its low 32 bits, or all of it.
fn in_mode(reader: RiscV, value: u64) -> u64 {
    match reader.mode() {
        Mode::Bits32 => value & 0xffff_ffff,
        Mode::Bits64 => value,
    }
}

/// Whether `insn` is an access of `access` that moves `ra` between its
/// register and the stack.
fn moves_return_address(insn: &Insn, access: AccessKind) -> bool {
    let Some(parts) = parts(insn) else { return false };
    let register = match (parts.op, access) {
        (Op::Lw | Op::Ld, AccessKind::Load) => parts.rd,
        (Op::Sw | Op::Sd, AccessKind::Store) => parts.rs2,
        _ => return false,
    };
    register == RA && parts.rs1 == SP
}

impl Recovery for RiscV {
    /// `addi sp, sp, -N`, and `c.addi16sp`, which reads as the same. Only
    /// a function that needs no frame lacks one.
    fn is_prologue(&self, insn: &Insn) -> bool {
        parts(insn).is_some_and(|parts| {
            parts.op == Op::Addi && parts.rd == SP && parts.rs1 == SP && parts.constant < 0
        })
    }

    /// The three forms of `addi sp, sp, -N`, by the bits that name them and
    /// the sign: `c.addi`, `c.addi16sp` and the one of 4 bytes.
    fn may_be_prologue(&self, word: &[u8]) -> bool {
        /// The opcode, the register and the sign of the constant.
        const SHORT_MASK: u16 = 0xff83;
        const SHORT_ADDI: u16 = 0x1101;
        const SHORT_ADDI16SP: u16 = 0x7101;
        const LONG_ADDI: u16 = 0x0113;
        let Some(half) = word.first_chunk::<SHORTEST>() else { return false };
        let half = u16::from_le_bytes(*half);
        matches!(half & SHORT_MASK, SHORT_ADDI | SHORT_ADDI16SP) || half == LONG_ADDI
    }

    fn saves_return_address(&self, insn: &Insn) -> bool {
        moves_return_address(insn, AccessKind::Store)
    }

    fn restores_return_address(&self, insn: &Insn) -> bool {
        moves_return_address(insn, AccessKind::Load)
    }

    /// A zero halfword traps, and the reserved ones run nowhere, so neither
    /// opens a function.
    fn may_open_function(&self, word: &[u8]) -> bool {
        word.first_chunk::<SHORTEST>().is_some_and(|half| *half != ZERO)
    }

    /// `jr t1` and `jalr t1, t3`. The `tail` of the assembler forms a far
    /// callee in `t1`, and a stub of the PLT jumps through `t3`. A `switch`
    /// jumps through an argument register.
    fn is_tail_call(&self, insn: &Insn) -> bool {
        parts(insn).is_some_and(|parts| {
            parts.op == Op::Jalr && matches!((parts.rd, parts.rs1), (0, T1) | (T1, T3))
        })
    }

    /// `unimp`, as clang ends code that no path leaves. `ebreak` can be a
    /// warning of the kernel, which runs on.
    fn is_dead_end(&self, insn: &Insn) -> bool {
        is_trap(insn) && op_of(insn) != Some(Op::Ebreak)
    }

    fn is_trap(&self, insn: &Insn) -> bool {
        op_of(insn) == Some(Op::Ebreak)
    }

    /// GNU `as` aligns code with `nop`, and a linker fills a gap with zeros.
    fn is_padding(&self, insn: &Insn) -> bool {
        insn.bytes() == SHORT_NOP || insn.bytes() == LONG_NOP || insn.bytes() == ZERO
    }

    fn is_trap_fill(&self, insn: &Insn) -> bool {
        insn.bytes() == ZERO
    }

    /// The `nop`s and the zeros at the end are removed. One zero halfword
    /// alone stays: clang ends a function that no path leaves with it.
    fn trim_padding<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        let mut kept = bytes;
        loop {
            let zeros = kept.len() - kept.trim_suffix_zeros().len();
            kept = if let Some(rest) = kept.strip_suffix(&LONG_NOP) {
                rest
            } else if let Some(rest) = kept.strip_suffix(&SHORT_NOP) {
                rest
            } else if zeros > ZERO.len() {
                &kept[..kept.len() - zeros]
            } else {
                return kept;
            };
        }
    }

    /// A vector instruction, or a scalar float one of an extension that the
    /// decoder does not read: the major opcodes of both.
    fn is_unread_extension(&self, insn: &Insn) -> bool {
        /// Loads and stores of vectors, the vector operations, and those of
        /// vector cryptography.
        const MAJORS: [u8; 4] = [0x07, 0x27, 0x57, 0x77];
        insn.kind == InsnKind::Unknown
            && insn.bytes().len() == LONGEST
            && MAJORS.contains(&(insn.bytes()[0] & 0x7f))
    }

    /// A `switch` compiles to a load from a table and `jr`. PIC code, and
    /// clang in any code, holds the distance from the table to each case in 4
    /// bytes, and adds the table to it:
    ///
    /// ```text
    /// li    a4, 0x1d
    /// bltu  a4, a5, default
    /// auipc a4, hi
    /// addi  a4, a4, lo
    /// slli  a5, a5, 2          ; or sh2add a5, a5, a4 for this and the add
    /// add   a5, a5, a4
    /// lw    a5, 0(a5)
    /// add   a5, a5, a4
    /// jr    a5
    /// ```
    ///
    /// A table of addresses leaves out the second `add`. The branch before
    /// it bounds the table.
    fn jump_tables(&self, memory: &Memory<'_>, code: Range<u64>, insns: &[Insn]) -> Vec<JumpTable> {
        let shapes: Vec<TableShape> =
            (0..insns.len()).filter_map(|index| table_shape(insns, index)).collect();
        if shapes.is_empty() {
            return Vec::new();
        }
        // The place of each table shows at one instruction, which the shapes
        // name out of order.
        let mut wanted: HashMap<usize, Vec<usize>> = HashMap::new();
        for (at, shape) in shapes.iter().enumerate() {
            wanted.entry(shape.table_at).or_default().push(at);
        }
        let mut tables = vec![None; shapes.len()];
        let mut tracker = Tracker::of(*self, None);
        for (index, insn) in insns.iter().enumerate() {
            for &at in wanted.get(&index).into_iter().flatten() {
                let shape = &shapes[at];
                tables[at] = shape
                    .bases
                    .iter()
                    .flatten()
                    .find_map(|&base| tracker.place(base, shape.offset))
                    .map(|formed| formed.address);
            }
            tracker.step(index, insn);
        }
        shapes
            .iter()
            .zip(tables)
            .filter_map(|(shape, table)| read_table(*self, memory, &code, insns, shape, table?))
            .collect()
    }

    /// The stub LLD and GNU `ld` write for each PLT entry:
    ///
    /// ```text
    /// auipc t3, hi
    /// ld    t3, lo(t3)
    /// jalr  t1, t3
    /// nop
    /// ```
    fn stub_slot(&self, code: &[u8], address: u64) -> Option<u64> {
        /// The bits of `auipc t3`.
        const AUIPC_T3: u16 = 0x0e17;
        const STUB_WORK: usize = 3;
        let first = u16::from_le_bytes(*code.first_chunk()?);
        if first & 0x0fff != AUIPC_T3 {
            return None;
        }
        let mut insns = (0..STUB_WORK)
            .map(|index| self.decode(code, index * LONGEST, address).ok())
            .collect::<Option<Vec<Insn>>>()?
            .into_iter()
            .map(|insn| parts(&insn));
        let (high, load, jump) = (insns.next()??, insns.next()??, insns.next()??);
        let loads = match self.mode() {
            Mode::Bits32 => load.op == Op::Lw,
            Mode::Bits64 => load.op == Op::Ld,
        };
        let is_stub = loads
            && (load.rd, load.rs1) == (T3, T3)
            && (jump.op, jump.rs1, jump.constant) == (Op::Jalr, T3, 0)
            && matches!(jump.rd, 0 | T1);
        let slot = address.wrapping_add_signed(high.constant + load.constant);
        is_stub.then_some(in_mode(*self, slot))
    }

    fn plt_entry_size(&self) -> Option<u64> {
        Some(STUB_LEN as u64)
    }

    fn plt_entries(&self, code: &[u8], base: u64) -> Vec<Range<u64>> {
        let first = (base.next_multiple_of(LONGEST as u64) - base) as usize;
        let mut stubs: Vec<Range<u64>> = Vec::new();
        for at in (first..code.len()).step_by(LONGEST) {
            let start = base + at as u64;
            let is_apart = stubs.last().is_none_or(|last| last.end <= start);
            if is_apart
                && code.len() - at >= STUB_LEN
                && self.stub_slot(&code[at..], start).is_some()
            {
                stubs.push(start..start + STUB_LEN as u64);
            }
        }
        stubs
    }

    /// The first entry is `auipc t2`, `sub t1, t1, t3` and six more.
    fn plt_header(&self, code: &[u8], base: u64, first_stub: u64) -> Option<u64> {
        let start = first_stub.checked_sub(PLT_HEADER_LEN as u64)?;
        let offset = usize::try_from(start.checked_sub(base)?).ok()?;
        let read = |at: usize| parts(&self.decode(code, at, base).ok()?);
        let (high, distance) = (read(offset)?, read(offset + LONGEST)?);
        let opens = (high.op, high.rd) == (Op::Auipc, T2)
            && (distance.op, distance.rd, distance.rs1, distance.rs2) == (Op::Sub, T1, T1, T3);
        opens.then_some(start)
    }

    /// The addresses a function forms, and the pointers it loads from one
    /// where they point into the image, as from a slot of the global offset
    /// table.
    fn data_addresses(
        &self,
        _code: &[u8],
        body: &[Insn],
        space: &AddressSpace,
        memory: &Memory<'_>,
    ) -> Vec<u64> {
        let tracked = track(*self, body, space, None);
        let width = self.pointer_width();
        let loaded = tracked.pointer_loads.iter().filter_map(|&address| {
            let pointer = self.read_pointer(memory.bytes(address, width)?);
            (pointer != address && space.contains_formed(pointer)).then_some(pointer)
        });
        let formed = tracked.joins.iter().flatten().copied();
        let mut addresses: Vec<u64> =
            formed.filter(|&address| space.contains_formed(address)).chain(loaded).collect();
        addresses.dedup();
        addresses
    }

    /// Code built with `-fno-plt` loads each import from its slot, and calls
    /// through the register.
    fn register_call_slots(&self, insns: &[Insn]) -> Vec<(usize, u64)> {
        let joins = track(*self, insns, &AddressSpace::default(), None).joins;
        let pointer = match self.mode() {
            Mode::Bits32 => Op::Lw,
            Mode::Bits64 => Op::Ld,
        };
        let held = hereticus_il::flow::held_on_every_path(
            insns,
            |_| 0,
            |index, held: &mut HashMap<Reg, u64>| {
                let insn = &insns[index];
                if insn.kind.is_call() {
                    for &register in &VOLATILE {
                        held.remove(&Reg::General(register));
                    }
                    return;
                }
                let Some(lifted) = self.lift(insn) else { return };
                for reg in lifted.writes.iter() {
                    match joins[index] {
                        Some(slot) if op_of(insn) == Some(pointer) => held.insert(reg, slot),
                        _ => held.remove(&reg),
                    };
                }
            },
        );
        insns
            .iter()
            .enumerate()
            .filter(|(_, insn)| insn.kind == InsnKind::Call { target: None })
            .filter_map(|(index, insn)| {
                let base = parts(insn)?.rs1;
                Some((index, *held[index].get(&Reg::General(base))?))
            })
            .collect()
    }
}

/// Bytes without the zero halfwords at their end.
trait TrimZeros {
    fn trim_suffix_zeros(&self) -> &Self;
}

impl TrimZeros for [u8] {
    fn trim_suffix_zeros(&self) -> &Self {
        let mut rest = self;
        while let Some(shorter) = rest.strip_suffix(&ZERO) {
            rest = shorter;
        }
        rest
    }
}

/// What an entry of a jump table holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entries {
    /// The address of each case.
    Addresses,
    /// The distance from the table to each case.
    FromTable,
}

/// The parts of a jump through a table, as [`table_shape`] reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TableShape {
    /// The index of the `jr`.
    jump: usize,
    /// The index of the instruction before which a register holds the
    /// table.
    table_at: usize,
    /// The registers of which one holds the table there.
    bases: [Option<u8>; 2],
    /// What the load from the table adds to it.
    offset: i64,
    /// What the table holds.
    entries: Entries,
    /// How many bytes an entry takes.
    width: usize,
}

/// The last instruction before `insns[before]` that writes general register
/// `register`, with its index and its parts, within `reach` instructions.
fn last_write(insns: &[Insn], before: usize, register: u8, reach: usize) -> Option<(usize, Parts)> {
    let written = match register {
        SP => Reg::Stack,
        _ => Reg::General(register),
    };
    let from = before.saturating_sub(reach);
    (from..before).rev().find_map(|at| {
        let lifted = hereticus_il::arch::lift_named(&insns[at])?.lifted;
        lifted
            .writes
            .contains(written)
            .then(|| parts(&insns[at]))
            .flatten()
            .map(|parts| (at, parts))
    })
}

/// How many bytes an entry takes that `op` loads from a jump table.
fn entry_width(op: Op) -> Option<usize> {
    match op {
        Op::Lw | Op::Lwu => Some(4),
        Op::Ld => Some(8),
        _ => None,
    }
}

/// Whether `op` adds two registers, the first shifted or not.
fn adds_registers(op: Op) -> bool {
    matches!(
        op,
        Op::Add
            | Op::AddUw
            | Op::Sh1add
            | Op::Sh2add
            | Op::Sh3add
            | Op::Sh1addUw
            | Op::Sh2addUw
            | Op::Sh3addUw
    )
}

/// Read the parts of a jump through a table at `insns[index]`, where it is
/// one.
fn table_shape(insns: &[Insn], index: usize) -> Option<TableShape> {
    if insns[index].kind != (InsnKind::Jump { target: None }) {
        return None;
    }
    let jump = parts(&insns[index])?;
    if (jump.op, jump.rd, jump.constant) != (Op::Jalr, 0, 0) {
        return None;
    }
    let (at, def) = last_write(insns, index, jump.rs1, TABLE_LOOK_BACK)?;
    if let Some(width) = entry_width(def.op) {
        let (table_at, sum) = last_write(insns, at, def.rs1, TABLE_LOOK_BACK)?;
        return adds_registers(sum.op).then_some(TableShape {
            jump: index,
            table_at,
            bases: [Some(sum.rs2), Some(sum.rs1)],
            offset: def.constant,
            entries: Entries::Addresses,
            width,
        });
    }
    if def.op != Op::Add {
        return None;
    }
    [(def.rs1, def.rs2), (def.rs2, def.rs1)].into_iter().find_map(|(loaded, table)| {
        let (_, load) = last_write(insns, at, loaded, TABLE_LOOK_BACK)?;
        // A load from the frame can be the place of the table.
        let width = entry_width(load.op).filter(|&width| width == 4 && load.rs1 != SP)?;
        Some(TableShape {
            jump: index,
            table_at: at,
            bases: [Some(table), None],
            offset: 0,
            entries: Entries::FromTable,
            width,
        })
    })
}

/// The number of cases, from the branch past the table that guards it: it
/// compares the case number with a constant that `li` gave.
fn case_count(insns: &[Insn], index: usize) -> Option<usize> {
    let from = index.saturating_sub(TABLE_LOOK_BACK);
    (from..index).rev().find_map(|at| {
        let branch = parts(&insns[at])?;
        let constant = |register: u8| {
            let (_, set) = last_write(insns, at, register, BOUND_LOOK_BACK)?;
            let is_li = (set.op, set.rs1) == (Op::Addi, 0);
            is_li.then(|| usize::try_from(set.constant).ok()).flatten()
        };
        // `bltu 29, n` and `bgeu 29, n` tell 0 to 29 from the rest, and
        // `bltu n, 30` and `bgeu n, 30` do too.
        let count = match branch.op {
            Op::Bltu | Op::Bgeu => {
                constant(branch.rs1).map(|last| last + 1).or_else(|| constant(branch.rs2))?
            }
            _ => return None,
        };
        (1..=MOST_CASES).contains(&count).then_some(count)
    })
}

/// Read the cases of the table `shape` names, which lies at `table`.
fn read_table(
    reader: RiscV,
    memory: &Memory<'_>,
    code: &Range<u64>,
    insns: &[Insn],
    shape: &TableShape,
    table: u64,
) -> Option<JumpTable> {
    let jump = insns[shape.jump].address;
    let bound = case_count(insns, shape.jump);
    let mut targets = Vec::new();
    let mut place = table;
    for _ in 0..bound.unwrap_or(MOST_CASES) {
        let Some(entry) = memory.bytes(place, shape.width) else { break };
        let value = entry.iter().rev().fold(0, |value, &byte| value << 8 | u64::from(byte));
        let target = match shape.entries {
            Entries::Addresses => value,
            Entries::FromTable => {
                in_mode(reader, table.wrapping_add_signed(i64::from(value as u32 as i32)))
            }
        };
        let holds_code = target.is_multiple_of(SHORTEST as u64) && code.contains(&target);
        let near = target.abs_diff(jump) < MOST_CASE_DISTANCE;
        if !holds_code || (bound.is_none() && !near) {
            break;
        }
        targets.push(target);
        place += shape.width as u64;
    }
    (!targets.is_empty()).then_some(JumpTable { jump, words: table..place, targets })
}

/// Where an address the code holds comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    /// From constants in the code, as `lui` and `addi` give it. It is an
    /// address only where it lies inside the image.
    Constant,
    /// From the program counter, or from `gp`. It is an address wherever it
    /// lies.
    Counter,
}

/// What a general register holds, as far as the code before shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// The upper part of a value, from the `lui` or `auipc` at `from`.
    Upper { value: u64, from: usize, origin: Origin },
    /// An address whole.
    Whole { value: u64, origin: Origin },
    /// An address whose value the code alone does not show: that in `gp`.
    Unknown,
}

/// An address that an instruction formed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Formed {
    address: u64,
    origin: Origin,
    /// The index of the instruction that made its upper part, where one
    /// did.
    from: Option<usize>,
}

/// What one instruction formed, as [`Tracker::step`] tells.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Step {
    /// The address it completed, or reads or writes.
    join: Option<Formed>,
    /// Whether its constant is a distance from the program counter or from
    /// `gp`, whatever address that gives.
    from_counter: bool,
    /// The upper part it made, as `lui` and `auipc` do.
    upper: Option<u64>,
}

/// What each general register holds.
type Registers = [Option<Held>; 32];

/// What the general registers hold, one instruction after the next.
///
/// Branches are stepped over, as if the code ran straight down: a compiler
/// forms an address next to where it uses it.
#[derive(Clone, Debug)]
struct Tracker {
    reader: RiscV,
    held: Registers,
    /// The address that each slot of the frame holds, by its distance from
    /// `sp`, or `None` where the code stores more than one value there.
    /// Clang keeps the place of a table there where it runs out of
    /// registers, as in `inflateBack` of zlib.
    spilled: HashMap<i64, Option<Held>>,
}

impl Tracker {
    /// A tracker of code that knows nothing yet but that `gp` holds an
    /// address throughout, `global_pointer` where that is known.
    fn of(reader: RiscV, global_pointer: Option<u64>) -> Self {
        let mut held = [None; 32];
        held[usize::from(GP)] = Some(match global_pointer {
            Some(value) => Held::Whole { value, origin: Origin::Counter },
            None => Held::Unknown,
        });
        Self { reader, held, spilled: HashMap::new() }
    }

    fn get(&self, register: u8) -> Option<Held> {
        self.held[usize::from(register)]
    }

    /// Say what general register `register` holds. `zero` holds nothing
    /// else, and only the start of a program writes `gp`.
    fn set(&mut self, register: u8, held: Option<Held>) {
        match (register, held) {
            (0, _) | (GP, None) => {}
            _ => self.held[usize::from(register)] = held,
        }
    }

    /// The address that what `base` holds and `offset` form.
    fn place(&self, base: u8, offset: i64) -> Option<Formed> {
        let (value, origin, from) = match self.get(base)? {
            Held::Upper { value, from, origin } => (value, origin, Some(from)),
            Held::Whole { value, origin } => (value, origin, None),
            Held::Unknown => return None,
        };
        let address = in_mode(self.reader, value.wrapping_add_signed(offset));
        Some(Formed { address, origin, from })
    }

    /// [`Tracker::place`], for an instruction whose constant is a part of
    /// the address. An offset from an address that constants gave whole is a
    /// field of what lies there.
    fn join(&self, base: u8, offset: i64) -> Step {
        let place = self.place(base, offset);
        let join = place.filter(|formed| formed.from.is_some() || formed.origin == Origin::Counter);
        let from_counter = matches!(self.get(base), Some(Held::Unknown))
            || join.is_some_and(|formed| formed.origin == Origin::Counter);
        Step { join, from_counter, upper: None }
    }

    /// Step over `insn`, the instruction at `index`, and say what it formed.
    fn step(&mut self, index: usize, insn: &Insn) -> Step {
        let Some(Parts { op, rd, rs1, rs2, constant }) = parts(insn) else {
            return Step::default();
        };
        let upper = |value: u64, origin| {
            let value = in_mode(self.reader, value);
            (Some(Held::Upper { value, from: index, origin }), value)
        };
        let (held, step) = match op {
            Op::Lui => {
                let (held, value) = upper(constant as u64, Origin::Constant);
                (held, Step { upper: Some(value), ..Step::default() })
            }
            Op::Auipc => {
                let value = insn.address.wrapping_add_signed(constant);
                let (held, value) = upper(value, Origin::Counter);
                (held, Step { upper: Some(value), from_counter: true, join: None })
            }
            Op::Addi if constant == 0 && !is_plain(insn) => (self.get(rs1), Step::default()),
            Op::Addi => {
                let step = self.join(rs1, constant);
                let held = step
                    .join
                    .map(|Formed { address: value, origin, .. }| Held::Whole { value, origin });
                (held, step)
            }
            // An element of a table whose lower part the access adds, as
            // `lui a5, hi`, `add a5, a5, a4` and `lw a0, lo(a5)`.
            op if adds_registers(op) => {
                let upper = [rs2, rs1].into_iter().find_map(|register| {
                    self.get(register).filter(|held| match held {
                        Held::Upper { origin: Origin::Constant, .. } => true,
                        Held::Upper { .. } | Held::Whole { .. } | Held::Unknown => false,
                    })
                });
                (upper, Step::default())
            }
            Op::Jalr => {
                // A callee is no data, so only its constant counts.
                let step = Step { join: None, ..self.join(rs1, constant) };
                if insn.kind.is_call() {
                    VOLATILE.iter().for_each(|&register| self.set(register, None));
                }
                (None, step)
            }
            Op::Jal => {
                if insn.kind.is_call() {
                    VOLATILE.iter().for_each(|&register| self.set(register, None));
                }
                (None, Step::default())
            }
            Op::Sw | Op::Sd if rs1 == SP => {
                let stored = self.get(rs2).filter(|held| match held {
                    Held::Whole { .. } => true,
                    Held::Upper { .. } | Held::Unknown => false,
                });
                self.spilled
                    .entry(constant)
                    .and_modify(|slot| *slot = slot.filter(|held| stored == Some(*held)))
                    .or_insert(stored);
                (None, Step::default())
            }
            Op::Lw | Op::Ld if rs1 == SP => {
                (self.spilled.get(&constant).copied().flatten(), Step::default())
            }
            // An atomic access has no offset to join.
            _ => match self.reader.lift(insn).and_then(|lifted| lifted.memory) {
                Some(access) if access.kind != AccessKind::LoadStore => {
                    (None, self.join(rs1, constant))
                }
                _ => (None, Step::default()),
            },
        };
        let writes = self.reader.lift(insn).is_some_and(|lifted| {
            lifted.writes.contains(Reg::General(rd))
                || rd == SP && lifted.writes.contains(Reg::Stack)
        });
        if writes {
            self.set(rd, held);
        }
        step
    }
}

/// What the registers hold where two paths meet: what both agree on.
fn merged(left: &Registers, right: &Registers) -> Registers {
    core::array::from_fn(|register| left[register].filter(|held| right[register] == Some(*held)))
}

/// Whether `insn`, an `addi` of 0, adds the lower part of an address.
fn is_plain(insn: &Insn) -> bool {
    decoded(insn).is_some_and(|decoded| decoded.form == Form::Plain)
}

/// What [`track`] found in a body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tracked {
    /// For each instruction, whether its constant is an address.
    pub kinds: Vec<ConstantKind>,
    /// For each instruction, the address it completes, reads or writes,
    /// where the code shows it.
    pub joins: Vec<Option<u64>>,
    /// [`Tracked::joins`], and the upper part of each address at the `lui`
    /// or `auipc` that made it, as the page of an `adrp` is.
    pub formed: Vec<Option<u64>>,
    /// Where a load of a whole pointer reads.
    pointer_loads: Vec<u64>,
}

/// The constants of `body` that are parts of an address, and the addresses
/// they form.
///
/// The upper part from `lui` is one only where the part joined to it gives
/// an address inside `space`: `lui` also builds a large constant. In PIC,
/// which is linked at zero, it only does that, as no linker puts an address
/// there. Any offset from the program counter or from `gp` is an address. `global_pointer` is
/// the value in `gp`, where that is known.
pub fn track(
    reader: RiscV,
    body: &[Insn],
    space: &AddressSpace,
    global_pointer: Option<u64>,
) -> Tracked {
    let mut tracked = Tracked {
        kinds: vec![ConstantKind::Value; body.len()],
        joins: vec![None; body.len()],
        formed: vec![None; body.len()],
        pointer_loads: Vec::new(),
    };
    let pointer = match reader.mode() {
        Mode::Bits32 => Op::Lw,
        Mode::Bits64 => Op::Ld,
    };
    let mut uppers = vec![None; body.len()];
    // What the registers hold where a forward branch lands, from each branch
    // that reaches there, merged.
    let index_of: HashMap<u64, usize> =
        body.iter().enumerate().map(|(index, insn)| (insn.address, index)).collect();
    let mut landing: HashMap<usize, Registers> = HashMap::new();
    let mut tracker = Tracker::of(reader, global_pointer);
    for (index, insn) in body.iter().enumerate() {
        if let Some(reached) = landing.remove(&index) {
            let falls_in =
                index.checked_sub(1).is_some_and(|before| !body[before].kind.ends_flow());
            tracker.held = match falls_in {
                true => merged(&tracker.held, &reached),
                false => reached,
            };
        }
        let step = tracker.step(index, insn);
        if let InsnKind::Branch { target: Some(target) } | InsnKind::Jump { target: Some(target) } =
            insn.kind
            && let Some(&at) = index_of.get(&target)
            && at > index
        {
            let held = tracker.held;
            landing
                .entry(at)
                .and_modify(|reached| *reached = merged(reached, &held))
                .or_insert(held);
        }
        uppers[index] = step.upper;
        if step.from_counter {
            tracked.kinds[index] = ConstantKind::Address;
            tracked.formed[index] = step.upper;
        }
        let Some(Formed { address, origin, from }) = step.join else { continue };
        let is_fixed = || space.starts_high() && space.contains_formed(address);
        if origin == Origin::Constant && !is_fixed() {
            continue;
        }
        tracked.kinds[index] = ConstantKind::Address;
        tracked.joins[index] = Some(address);
        tracked.formed[index] = Some(address);
        if op_of(insn) == Some(pointer) {
            tracked.pointer_loads.push(address);
        }
        if let Some(from) = from {
            tracked.kinds[from] = ConstantKind::Address;
            tracked.formed[from] = uppers[from];
        }
    }
    tracked
}

/// The value that `gp` holds, as the start of a program in `code`, loaded at
/// `base`, makes it: `auipc gp, hi` and `addi gp, gp, lo`. A library makes
/// none.
pub fn global_pointer(reader: RiscV, code: &[u8], base: u64) -> Option<u64> {
    /// The opcode and the register of `auipc gp`.
    const AUIPC_GP: u16 = 0x0197;
    let first = (base.next_multiple_of(SHORTEST as u64) - base) as usize;
    (first..code.len().saturating_sub(2 * LONGEST - 1)).step_by(SHORTEST).find_map(|at| {
        let half = u16::from_le_bytes([code[at], code[at + 1]]);
        if half & 0x0fff != AUIPC_GP {
            return None;
        }
        let read = |at: usize| parts(&reader.decode(code, at, base).ok()?);
        let (high, low) = (read(at)?, read(at + LONGEST)?);
        let is_pair = (high.op, high.rd) == (Op::Auipc, GP)
            && (low.op, low.rd, low.rs1) == (Op::Addi, GP, GP);
        let value = (base + at as u64).wrapping_add_signed(high.constant + low.constant);
        is_pair.then_some(in_mode(reader, value))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The bytes of `words`, each 2 bytes long where its two lowest bits say
    /// so.
    fn code(words: &[u32]) -> Vec<u8> {
        words
            .iter()
            .flat_map(|word| {
                let length = if word & 3 == 3 { LONGEST } else { SHORTEST };
                word.to_le_bytes().into_iter().take(length)
            })
            .collect()
    }

    fn decode_at(reader: RiscV, words: &[u32], address: u64) -> Vec<Insn> {
        super::super::decode_all(&reader, &code(words), address).0
    }

    fn one(word: u32) -> Insn {
        decode_at(RiscV::BITS64, &[word], 0x1000).remove(0)
    }

    #[rstest]
    #[case::short(0x1101, true)] // addi sp, sp, -0x20
    #[case::by_16(0x7179, true)] // addi sp, sp, -0x30
    #[case::long(0x8101_0113, true)] // addi sp, sp, -0x7f0
    #[case::up(0x6105, false)] // addi sp, sp, 0x20
    #[case::long_up(0x7f01_0113, false)]
    #[case::address_of_a_local(0x0028, false)] // addi a0, sp, 0x8
    #[case::save(0xec06, false)] // sd ra, 0x18(sp)
    fn the_frame_allocation_opens_a_function(#[case] word: u32, #[case] opens: bool) {
        assert_eq!(RiscV::BITS64.is_prologue(&one(word)), opens);
    }

    /// The quick test of the bits never refuses a word the full test takes.
    #[test]
    fn the_bits_of_a_prologue_admit_every_prologue() {
        bolero::check!().with_type::<(bool, [u8; 4])>().for_each(|(is_wide, bytes)| {
            let reader = if *is_wide { RiscV::BITS64 } else { RiscV::BITS32 };
            // Half of the words hold `addi sp, sp`, so that the test meets
            // prologues.
            let mut prologue = *bytes;
            (prologue[0], prologue[1]) = (0x13, 0x01);
            for bytes in [*bytes, prologue] {
                let insn = reader.decode(&bytes, 0, 0).expect("4 bytes hold an instruction");
                if reader.is_prologue(&insn) {
                    assert!(reader.may_be_prologue(&bytes), "{insn}");
                }
            }
        });
    }

    #[rstest]
    #[case::ld(0x60e2, false, true)] // ld ra, 0x18(sp)
    #[case::sd(0xec06, true, false)] // sd ra, 0x18(sp)
    #[case::another_register(0xe822, false, false)] // sd s0, 0x10(sp)
    fn the_return_address_moves_through_the_stack(
        #[case] word: u32,
        #[case] saves: bool,
        #[case] restores: bool,
    ) {
        let insn = one(word);
        assert_eq!(RiscV::BITS64.saves_return_address(&insn), saves);
        assert_eq!(RiscV::BITS64.restores_return_address(&insn), restores);
    }

    #[rstest]
    #[case::jr_t1(0x8302, true)]
    #[case::stub(0x000e_0367, true)] // jalr t1, t3
    #[case::jr_a5(0x8782, false)]
    #[case::ret(0x8082, false)]
    fn a_tail_call_goes_through_t1_or_a_stub(#[case] word: u32, #[case] is_tail: bool) {
        assert_eq!(RiscV::BITS64.is_tail_call(&one(word)), is_tail);
    }

    #[test]
    fn a_trap_of_clang_ends_code_and_one_of_the_kernel_may_not() {
        let (unimp, zero, ebreak) = (one(0xc000_1073), one(0), one(0x9002));
        assert!(RiscV::BITS64.is_dead_end(&unimp) && RiscV::BITS64.is_dead_end(&zero));
        assert!(!RiscV::BITS64.is_dead_end(&ebreak) && RiscV::BITS64.is_trap(&ebreak));
    }

    #[rstest]
    #[case::none(&[0x82, 0x80], 2)]
    #[case::short_nop(&[0x82, 0x80, 0x01, 0x00], 2)]
    #[case::long_nop(&[0x82, 0x80, 0x13, 0, 0, 0], 2)]
    #[case::one_trap_is_work(&[0x82, 0x80, 0, 0], 4)]
    #[case::zeros(&[0x82, 0x80, 0, 0, 0, 0], 2)]
    #[case::mixed(&[0x82, 0x80, 0x01, 0x00, 0, 0, 0, 0, 0x01, 0x00], 2)]
    #[case::empty(&[], 0)]
    fn only_padding_leaves_the_end(#[case] bytes: &[u8], #[case] kept: usize) {
        assert_eq!(RiscV::BITS64.trim_padding(bytes).len(), kept);
    }

    /// The first entry of a PLT of GNU `ld`, then the stub of `snprintf`.
    const PLT: [u32; 12] = [
        0x0000_2397, // auipc t2, 0x2
        0x41c3_0333, // sub t1, t1, t3
        0xce03_be03, // ld t3, -0x320(t2)
        0xfd43_0313, // addi t1, t1, -0x2c
        0xce03_8293, // addi t0, t2, -0x320
        0x0013_5313, // srli t1, t1, 0x1
        0x0082_b283, // ld t0, 0x8(t0)
        0x000e_0067, // jr t3
        0x0000_2e17, // auipc t3, 0x2
        0xcd0e_3e03, // ld t3, -0x330(t3)
        0x000e_0367, // jalr t1, t3
        0x0000_0013, // nop
    ];

    #[test]
    fn a_stub_names_its_slot() {
        let reader = RiscV::BITS64;
        let plt = code(&PLT);
        assert_eq!(reader.stub_slot(&plt[32..], 0x330), Some(0x2000));
        assert_eq!(reader.stub_slot(&plt, 0x310), None, "the first entry");
        assert_eq!(reader.stub_slot(&plt[32..40], 0x330), None, "cut short");
        assert_eq!(RiscV::BITS32.stub_slot(&plt[32..], 0x330), None, "`ld` of 64 bits");
        assert_eq!(reader.plt_entries(&plt, 0x310), core::slice::from_ref(&(0x330..0x340)));
        assert_eq!(reader.plt_header(&plt, 0x310, 0x330), Some(0x310));
        assert_eq!(reader.plt_header(&plt[32..], 0x330, 0x330), None);
    }

    /// The `switch` of `gz_open` of zlib, built by GCC, whose loop keeps the
    /// bound and the table in registers.
    const SWITCH: [u32; 9] = [
        0x4539,      // 0x1000 li a0, 0xe... the last case is 14
        0x0000_1597, // 0x1002 auipc a1, 0x1
        0xffe5_8593, // 0x1006 addi a1, a1, -0x2    ; 0x2000
        0x00f5_6a63, // 0x100a bltu a0, a5, 0x101e
        0x078a,      // 0x100e slli a5, a5, 0x2
        0x97ae,      // 0x1010 add a5, a5, a1
        0x439c,      // 0x1012 lw a5, 0x0(a5)
        0x97ae,      // 0x1014 add a5, a5, a1
        0x8782,      // 0x1016 jr a5
    ];

    #[test]
    fn a_table_of_distances_gives_its_cases() {
        let insns = decode_at(RiscV::BITS64, &SWITCH, 0x1000);
        // More entries than the bound allows, all of them code.
        let table: Vec<u8> =
            (0..20_i32).flat_map(|case| (0x1018 + 2 * (case % 3) - 0x2000).to_le_bytes()).collect();
        let regions = [(0x2000, table.as_slice())];
        let tables = RiscV::BITS64.jump_tables(&Memory::new(&regions), 0x1000..0x1020, &insns);
        let [table] = tables.as_slice() else { panic!("one table: {tables:x?}") };
        assert_eq!(table.jump, 0x1016);
        assert_eq!(table.targets.len(), 15, "`li a0, 14` bounds it");
        assert_eq!(table.words, 0x2000..0x2000 + 15 * 4);
        assert_eq!(table.targets[..3], [0x1018, 0x101a, 0x101c]);
    }

    /// Clang keeps the place of the table in the frame, as in `inflateBack`
    /// of zlib for 32 bits, and loads it into the register it jumps
    /// through.
    #[test]
    fn a_table_whose_place_is_in_the_frame_is_read() {
        let words = [
            0x0000_1517, // 0x1000 auipc a0, 0x1
            0x0000_0513, // 0x1004 li a0, 0x0
            0x0000_1517, // 0x1008 auipc a0, 0x1
            0xff85_0513, // 0x100c addi a0, a0, -0x8   ; 0x2000
            0x02a1_2023, // 0x1010 sw a0, 0x20(sp)
            0x4501,      // 0x1014 li a0, 0x0
            0x050a,      // 0x1016 slli a0, a0, 0x2
            0x5582,      // 0x1018 lw a1, 0x20(sp)
            0x952e,      // 0x101a add a0, a0, a1
            0x4108,      // 0x101c lw a0, 0x0(a0)
            0x95aa,      // 0x101e add a1, a1, a0
            0x8582,      // 0x1020 jr a1
        ];
        let insns = decode_at(RiscV::BITS32, &words, 0x1000);
        let table: Vec<u8> = [0x1022_i32 - 0x2000, 0x1024 - 0x2000, 0]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let regions = [(0x2000, table.as_slice())];
        let tables = RiscV::BITS32.jump_tables(&Memory::new(&regions), 0x1000..0x1030, &insns);
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].targets, [0x1022, 0x1024]);
    }

    fn space() -> AddressSpace {
        AddressSpace::from_ranges(core::iter::once(0x1000..0x20000))
    }

    #[test]
    fn two_parts_form_an_address() {
        let words = [
            0x0001_0517, // 0x1000 auipc a0, 0x10
            0x1141,      // 0x1004 addi sp, sp, -0x10
            0x0285_0593, // 0x1006 addi a1, a0, 0x28
            0x6581,      // 0x100a ld... an access through what is formed
        ];
        let tracked =
            track(RiscV::BITS64, &decode_at(RiscV::BITS64, &words, 0x1000), &space(), None);
        use ConstantKind::{Address, Value};
        assert_eq!(tracked.kinds[..3], [Address, Value, Address]);
        assert_eq!(tracked.joins[..3], [None, None, Some(0x11028)]);
        assert_eq!(tracked.formed[..3], [Some(0x11000), None, Some(0x11028)]);
    }

    /// The lower part of an address can be 0, where `addi` reads as `mv`.
    #[test]
    fn a_lower_part_of_zero_completes_an_address() {
        let words = [0x0001_0517, 0x0005_0593]; // auipc a0, 0x10; addi a1, a0, 0
        let tracked =
            track(RiscV::BITS64, &decode_at(RiscV::BITS64, &words, 0x1000), &space(), None);
        assert_eq!(tracked.kinds, [ConstantKind::Address; 2]);
        assert_eq!(tracked.joins, [None, Some(0x11000)]);
    }

    /// `lui` gives an address only where the whole lies in the image: it
    /// also builds a large constant.
    #[rstest]
    #[case::address(0x0000_6537, true)] // lui a0, 0x6
    #[case::constant(0x1234_5537, false)] // lui a0, 0x12345
    fn a_constant_is_an_address_where_the_image_holds_it(
        #[case] lui: u32,
        #[case] is_address: bool,
    ) {
        let words = [lui, 0x0285_0513]; // addi a0, a0, 0x28
        let tracked =
            track(RiscV::BITS64, &decode_at(RiscV::BITS64, &words, 0x1000), &space(), None);
        let kind = if is_address { ConstantKind::Address } else { ConstantKind::Value };
        assert_eq!(tracked.kinds, [kind, kind]);
        assert_eq!(tracked.joins[1].is_some(), is_address);
    }

    /// The code of a shared library is linked at zero, where `lui` and
    /// `addi` build a constant that only looks as an address, as the 0xfff1
    /// of `adler32`.
    #[test]
    fn pic_takes_no_address_from_constants() {
        let words = [0x0000_6537, 0x0285_0513];
        let space = AddressSpace::from_ranges(core::iter::once(0..0x20000));
        let tracked = track(RiscV::BITS64, &decode_at(RiscV::BITS64, &words, 0x1000), &space, None);
        assert_eq!(tracked.kinds, [ConstantKind::Value; 2]);
        assert_eq!(tracked.formed, [None, None]);
    }

    /// An offset from `gp` moves with the data, whatever `gp` holds, and
    /// gives an address where that is known.
    #[test]
    fn an_offset_from_gp_is_part_of_an_address() {
        let insns = decode_at(RiscV::BITS64, &[0x0101_b503, 0x8101_8593], 0x1000);
        let unknown = track(RiscV::BITS64, &insns, &space(), None);
        assert_eq!(unknown.kinds, [ConstantKind::Address; 2]);
        assert_eq!(unknown.joins, [None, None]);
        let known = track(RiscV::BITS64, &insns, &space(), Some(0x12800));
        assert_eq!(known.joins, [Some(0x12810), Some(0x12010)]);
    }

    /// An offset from an address that constants gave whole is a field of
    /// what lies there, which no linker moves.
    #[test]
    fn a_field_of_a_global_is_a_value() {
        let words = [0x0000_6537, 0x0285_0513, 0x4508]; // lw a0, 0x8(a0)
        let tracked =
            track(RiscV::BITS64, &decode_at(RiscV::BITS64, &words, 0x1000), &space(), None);
        assert_eq!(tracked.kinds[2], ConstantKind::Value);
    }

    #[test]
    fn a_call_through_a_register_names_its_slot() {
        let words = [
            0x0001_0317, // 0x1000 auipc t1, 0x10
            0x0103_3303, // 0x1004 ld t1, 0x10(t1)
            0x9302,      // 0x1008 jalr t1
            0x9302,      // 0x100a jalr t1, which the call may have changed
        ];
        let insns = decode_at(RiscV::BITS64, &words, 0x1000);
        assert_eq!(RiscV::BITS64.register_call_slots(&insns), [(2, 0x11010)]);
    }

    #[test]
    fn the_start_of_a_program_makes_the_global_pointer() {
        let words = [
            0x8082,      // 0x1000 ret
            0x0001_1197, // 0x1002 auipc gp, 0x11
            0x7fe1_8193, // 0x1006 addi gp, gp, 0x7fe
        ];
        let reader = RiscV::BITS64;
        assert_eq!(global_pointer(reader, &code(&words), 0x1000), Some(0x12800));
        assert_eq!(global_pointer(reader, &code(&words[..2]), 0x1000), None, "one half");
        assert_eq!(global_pointer(reader, &[], 0x1000), None);
    }

    /// Any code reads without a panic, with one answer for each
    /// instruction.
    #[test]
    fn any_code_is_tracked() {
        bolero::check!().with_type::<(bool, Vec<u8>)>().for_each(|(is_wide, bytes)| {
            let reader = if *is_wide { RiscV::BITS64 } else { RiscV::BITS32 };
            let (insns, _) = super::super::decode_all(&reader, bytes, 0x1000);
            let tracked = track(reader, &insns, &space(), Some(0x2000));
            assert_eq!(tracked.kinds.len(), insns.len());
            let regions = [(0x1000, bytes.as_slice())];
            let end = 0x1000 + bytes.len() as u64;
            for table in reader.jump_tables(&Memory::new(&regions), 0x1000..end, &insns) {
                assert!(table.targets.iter().all(|target| (0x1000..end).contains(target)));
            }
            reader.register_call_slots(&insns);
            reader.plt_entries(bytes, 0x1000);
        });
    }
}
