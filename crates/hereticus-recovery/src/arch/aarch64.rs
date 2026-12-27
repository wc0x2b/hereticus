//! The rules that find functions in A64 code.
//!
//! Every instruction is 4 bytes, and a pointer 8. A64 keeps no literal pool
//! among its code where a compiler builds for PIC: it forms an address from
//! the page of `pc` and an offset in that page,
//!
//! ```text
//! adrp x0, page       ; the 4 KiB page of the data, relative to pc
//! add  x0, x0, #lo12  ; the data itself, or `ldr x1, [x0, #lo12]`
//! ```
//!
//! so the offset in the page is part of an address, and moves with it. The
//! unwind tables are `.eh_frame`, which the scan reads for any architecture,
//! and a `switch` jumps through a table of distances in `.rodata`.

use super::{Insn, InsnKind, JumpTable, Memory, Recovery};
use core::ops::Range;
use hereticus_il::arch::aarch64::*;
use hereticus_memory::{AddressSpace, ConstantKind};
use std::collections::{HashMap, HashSet};
use yaxpeax_arch::{Decoder as _, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Instruction, Opcode, Operand, ShiftStyle, SizeCode};

/// A page, as `adrp` counts them.
const PAGE: u64 = 0x1000;

/// The bits that make a word `adr` or `adrp`: `x 0 0 1 0 0 0 0` at the top,
/// where `x` tells them apart.
const ADR_MASK: u32 = 0x1f00_0000;

const ADR_BITS: u32 = 0x1000_0000;

/// `bti c`, which opens a function that a pointer can reach.
const BTI_C_BYTES: [u8; 4] = [0x5f, 0x24, 0x03, 0xd5];

/// `bti j`, which opens a case of a `switch`.
const BTI_J_BYTES: [u8; 4] = [0x9f, 0x24, 0x03, 0xd5];

/// The A64 `nop` encoding, little endian.
const NOP_BYTES: [u8; 4] = [0x1f, 0x20, 0x03, 0xd5];

/// Zero words, which some linkers pad with instead.
const ZERO_BYTES: [u8; 4] = [0; 4];

/// How far back the parts of a table jump may lie.
const TABLE_LOOK_BACK: usize = 32;

/// More cases than any `switch` a compiler turns into one table.
const MOST_CASES: usize = 4096;

/// Whether `body` opens with the check of its stack that Go puts first in
/// each function that makes a frame:
///
/// ```text
/// ldr x16, [x28, #0x10]   ; the stack bound of the goroutine, which x28 holds
/// cmp sp, x16
/// ```
///
/// Go makes the frame after the check, and ends each function with `b` back
/// to its start, after it grows the stack, so without the check one
/// function ran on into the next.
pub fn is_go_stack_check(body: &[Insn]) -> bool {
    /// Go keeps the current goroutine in x28.
    const GOROUTINE: u16 = 28;
    /// The offset of the stack bound in a goroutine.
    const STACK_GUARD: i32 = 0x10;
    let [load, compare, ..] = body else { return false };
    let bound = match (opcode_of(load), operands_of(load).as_slice()) {
        (
            Some(Opcode::LDR),
            [
                Operand::Register(SizeCode::X, bound),
                Operand::RegPreIndex(GOROUTINE, STACK_GUARD, false),
                ..,
            ],
        ) => *bound,
        _ => return false,
    };
    // `cmp sp, x16` takes the extended register form, as `sp` needs.
    matches!(
        (opcode_of(compare), operands_of(compare).as_slice()),
        (
            Some(Opcode::SUBS),
            [
                _,
                Operand::RegisterOrSP(SizeCode::X, SP),
                Operand::Register(SizeCode::X, register)
                | Operand::RegShift(ShiftStyle::LSL | ShiftStyle::UXTX, 0, SizeCode::X, register),
                ..
            ],
        ) if *register == bound
    )
}

impl Recovery for Aarch64 {
    /// `ldr x1, <pc-relative>`, by which code that must reach any address
    /// takes one from a pool after the function, as the Linux kernel did
    /// before 4.6.
    fn counter_loads(&self, insns: &[Insn]) -> Vec<(u64, u64)> {
        insns
            .iter()
            .filter(|insn| matches!(opcode_of(insn), Some(Opcode::LDR | Opcode::LDRSW)))
            .filter_map(|insn| match operands_of(insn).get(1) {
                Some(&Operand::PCOffset(offset)) => {
                    Some((insn.address, insn.address.wrapping_add_signed(offset)))
                }
                _ => None,
            })
            .collect()
    }

    /// Almost every function that calls another saves the frame pointer and
    /// the link register first, as `stp x29, x30, [sp, #-N]!`. A leaf that
    /// needs no frame has no prologue, which is why the scan treats this as
    /// one source among several.
    ///
    /// Code that signs its return address does so before it makes the frame,
    /// and other work can come between: a function with a stack protector
    /// moves `sp` first, as `sub sp, sp, #0x60`.
    fn is_prologue(&self, insn: &Insn) -> bool {
        if signs_return_address(insn) {
            return true;
        }
        const X29: Operand = Operand::Register(SizeCode::X, 29);
        const X30: Operand = Operand::Register(SizeCode::X, 30);
        let operands = operands_of(insn);
        match (opcode_of(insn), operands.as_slice()) {
            (Some(Opcode::STP), [X29, X30, slot, ..]) => memory_base(*slot) == Some(SP),
            // Only the form that moves `sp` first, as `str x30, [sp, #-16]!`.
            (Some(Opcode::STR), [X30, Operand::RegPreIndex(SP, _, true), ..]) => true,
            _ => false,
        }
    }

    /// `stp x19, x30, [sp, 16]` or `str x30, [sp, 8]`, in any form.
    fn saves_return_address(&self, insn: &Insn) -> bool {
        const X30: Operand = Operand::Register(SizeCode::X, 30);
        match (opcode_of(insn), operands_of(insn).as_slice()) {
            (Some(Opcode::STP), [_, X30, slot, ..] | [X30, _, slot, ..])
            | (Some(Opcode::STR), [X30, slot, ..]) => memory_base(*slot) == Some(SP),
            _ => false,
        }
    }

    /// `ldp x29, x30, [sp]` or `ldr x30, [sp]`, in any form.
    fn restores_return_address(&self, insn: &Insn) -> bool {
        const X30: Operand = Operand::Register(SizeCode::X, 30);
        match (opcode_of(insn), operands_of(insn).as_slice()) {
            (Some(Opcode::LDP), [_, X30, slot, ..]) | (Some(Opcode::LDR), [X30, slot, ..]) => {
                memory_base(*slot) == Some(SP)
            }
            _ => false,
        }
    }

    /// See [`replacement_ranges`].
    fn replacement_code(&self, regions: &[(u64, &[u8])]) -> Vec<Range<u64>> {
        replacement_ranges(regions)
    }

    /// See [`is_go_stack_check`]. A call through a register can only land on
    /// `bti c` where the pages are guarded, so a compiler puts it first in
    /// a function, and nowhere else.
    fn is_function_entry(&self, body: &[Insn]) -> bool {
        body.first().is_some_and(|insn| insn.bytes() == BTI_C_BYTES) || is_go_stack_check(body)
    }

    /// `bti j` marks what a jump through a register reaches: a case of a
    /// `switch`. A call cannot land there.
    fn may_open_function(&self, word: &[u8]) -> bool {
        word.first_chunk() != Some(&BTI_J_BYTES)
    }

    /// A signed return address, or a branch target mark, can come before
    /// the frame is made.
    fn preamble_before_prologue(&self, earlier: &[Insn]) -> usize {
        /// `bti c`, up to four `nop`s that a kernel can patch, and `paciasp`.
        const LONGEST: usize = 6;
        let opens = |insn: &&Insn| {
            signs_return_address(insn)
                || insn.bytes() == NOP_BYTES
                || decoded(insn).is_some_and(|decoded| decoded.alias == Alias::BranchTarget)
        };
        let run: Vec<&Insn> = earlier.iter().rev().take(LONGEST).take_while(opens).collect();
        // A `nop` with no mark before it can be padding.
        run.iter().rposition(|insn| insn.bytes() != NOP_BYTES).map_or(0, |mark| mark + 1)
    }

    /// A zero word decodes as `udf #0`, which no compiler emits as work: Go
    /// pads between its functions with it.
    fn is_padding(&self, insn: &Insn) -> bool {
        decoded(insn).is_some_and(|decoded| decoded.alias == Alias::Nop)
            || insn.bytes() == ZERO_BYTES
    }

    fn is_trap_fill(&self, insn: &Insn) -> bool {
        insn.bytes() == ZERO_BYTES
    }

    /// GNU `ld` works around the erratum 843419 of the Cortex-A53 with a
    /// stub for each load or store after an `adrp` that ends a page: the
    /// stub runs the access, then branches back to the code after it. Stubs
    /// placed among the functions open with a branch over them. Of nginx
    /// 1.24.0 for AArch64, one build holds four such islands, and the next
    /// build one.
    fn is_stub_island(&self, body: &[Insn], end: u64) -> bool {
        let Some((over, rest)) = body.split_first() else { return false };
        let jumps_outside = |insn: &Insn| {
            opcode_of(insn) == Some(Opcode::B)
                && matches!(insn.kind, InsnKind::Jump { target: Some(target) }
                    if target < over.address || target >= end)
        };
        let jumps_over =
            matches!(over.kind, InsnKind::Jump { target: Some(target) } if target >= end);
        if !(jumps_outside(over) && jumps_over) {
            return false;
        }
        let stubs: Vec<&Insn> = rest.iter().filter(|insn| !self.is_padding(insn)).collect();
        !stubs.is_empty()
            && stubs.chunks(2).all(|stub| match stub {
                [access, back] => {
                    decoded(access).is_some_and(accesses_memory) && jumps_outside(back)
                }
                _ => false,
            })
    }

    /// Only whole words at the end are removed, and only the two encodings a
    /// linker pads with.
    fn trim_padding<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        let mut end = bytes.len() - bytes.len() % INSN_WIDTH;
        while end >= INSN_WIDTH
            && (bytes[end - INSN_WIDTH..end] == NOP_BYTES
                || bytes[end - INSN_WIDTH..end] == ZERO_BYTES)
        {
            end -= INSN_WIDTH;
        }
        &bytes[..end]
    }

    /// The addresses a function forms from a page, and the pointers it
    /// loads from one where they point into the image: a text that only a
    /// table of pointers reaches is a text of the function too. A pointer
    /// of a Mach-O file reads as an address once its chained fixups are
    /// applied, as `hereticus_image::Links` does.
    fn data_addresses(
        &self,
        code: &[u8],
        body: &[Insn],
        space: &AddressSpace,
        memory: &Memory<'_>,
    ) -> Vec<u64> {
        let pages = track_pages(code, body, space);
        let loaded = pages.pointer_loads.iter().filter_map(|&address| {
            let pointer = u64::from_le_bytes(memory.bytes(address, 8)?.try_into().ok()?);
            (pointer != address && space.contains_formed(pointer)).then_some(pointer)
        });
        pages.addresses.iter().copied().chain(loaded).collect()
    }

    /// Clang and GCC jump through a table of distances in `.rodata`:
    ///
    /// ```text
    /// adr  x28, table              ; or adrp and add
    /// ldrh w10, [x28, x9, lsl #1]  ; one entry, a count of instructions
    /// adr  x8, base
    /// add  x8, x8, x10, lsl #2     ; GCC: add x3, x3, w0, sxth #2
    /// br   x8
    /// ```
    ///
    /// A `cmp` of the case number before it bounds the table.
    fn jump_tables(&self, memory: &Memory<'_>, code: Range<u64>, insns: &[Insn]) -> Vec<JumpTable> {
        (0..insns.len()).filter_map(|index| read_jump_table(memory, &code, insns, index)).collect()
    }

    /// The stub LLD and GNU `ld` write for each PLT entry, and the import
    /// thunk that LLD and MSVC write in a PE file:
    ///
    /// ```text
    /// adrp x16, page               adrp x16, page
    /// ldr  x17, [x16, #lo12]       ldr  x16, [x16, #lo12]
    /// add  x16, x16, #lo12         br   x16
    /// br   x17
    /// ```
    fn stub_slot(&self, code: &[u8], address: u64) -> Option<u64> {
        // The scan asks at the target of every jump, so a word that is no
        // `adrp` or `adr` ends the question before anything decodes.
        let first = u32::from_le_bytes(code.get(..INSN_WIDTH)?.try_into().ok()?);
        if first & ADR_MASK != ADR_BITS {
            return None;
        }
        let length = code.len().min(4 * INSN_WIDTH) / INSN_WIDTH * INSN_WIDTH;
        let (insns, _) = super::decode_all(self, &code[..length], address);
        let loaded_into = |load: &Insn, dest: u16| match operands_of(load).as_slice() {
            [loaded, Operand::RegPreIndex(16, offset, false)]
                if is_x(*loaded, dest) && opcode_of(load) == Some(Opcode::LDR) =>
            {
                Some(i64::from(*offset) as u64)
            }
            _ => None,
        };
        let jumps_through = |jump: &Insn, register: u16| {
            opcode_of(jump) == Some(Opcode::BR)
                && matches!(operands_of(jump).as_slice(), [target] if is_x(*target, register))
        };
        let page = page_of(insns.first()?)?;
        if let [_, load, jump, ..] = insns.as_slice()
            && let Some(low) = loaded_into(load, 16)
            && jumps_through(jump, 16)
        {
            return Some(page + low);
        }
        let [_, load, add, jump] = insns.as_slice() else { return None };
        let low = loaded_into(load, 17)?;
        let adds_to_x16 = matches!(
            operands_of(add).as_slice(),
            [dest, source, ..] if is_x(*dest, 16) && is_x(*source, 16)
        );
        let shape = opcode_of(add) == Some(Opcode::ADD) && adds_to_x16 && jumps_through(jump, 17);
        shape.then_some(page + low)
    }

    /// `br x16` and `br x17`: the ABI keeps these two for a jump the linker
    /// adds, a PLT stub or a veneer. A `switch` jumps through another.
    fn register_call_slots(&self, insns: &[Insn]) -> Vec<(usize, u64)> {
        let code: Vec<u8> = insns.iter().flat_map(|insn| insn.bytes().iter().copied()).collect();
        let formed = track_pages(&code, insns, &AddressSpace::default()).formed;
        let held = hereticus_il::flow::held_on_every_path(
            insns,
            |_| 0,
            |index, held: &mut std::collections::HashMap<Tracked, u64>| {
                let insn = &insns[index];
                if insn.kind.is_call() {
                    // A call leaves nothing known in a register it may change.
                    held.retain(|register, _| register.is_preserved_by_a_call());
                    return;
                }
                let operands = operands_of(insn);
                let Some(destination) = operands.first().and_then(|&first| Tracked::of(first))
                else {
                    return;
                };
                if !may_write_first(insn) {
                    return;
                }
                let loads_a_pointer = opcode_of(insn) == Some(Opcode::LDR)
                    && matches!(operands[0], Operand::Register(SizeCode::X, _));
                match formed[index] {
                    Some(slot) if loads_a_pointer => drop(held.insert(destination, slot)),
                    _ => drop(held.remove(&destination)),
                }
            },
        );
        insns
            .iter()
            .enumerate()
            .filter(|(_, insn)| insn.kind == InsnKind::Call { target: None })
            .filter_map(|(index, insn)| {
                let register = operands_of(insn).first().and_then(|&first| Tracked::of(first))?;
                Some((index, *held[index].get(&register)?))
            })
            .collect()
    }

    fn is_tail_call(&self, insn: &Insn) -> bool {
        opcode_of(insn) == Some(Opcode::BR)
            && matches!(operands_of(insn).as_slice(), [target] if is_x(*target, 16) || is_x(*target, 17))
    }
}

/// The operands of `insn`, as the decoder reads them from its bytes.
pub fn operands_of(insn: &Insn) -> Vec<Operand> {
    let mut inst = Instruction::default();
    if InstDecoder::default().decode_into(&mut inst, &mut U8Reader::new(insn.bytes())).is_err() {
        return Vec::new();
    }
    inst.operands.into_iter().take_while(|operand| *operand != Operand::Nothing).collect()
}

/// The number the A64 encodings give the stack pointer where it is the base
/// of an access, or the destination of `add` and `mov`.
pub const SP: u16 = 31;

/// The base register of an access, by number, where `operand` is one.
pub fn memory_base(operand: Operand) -> Option<u16> {
    match operand {
        Operand::RegPreIndex(base, ..)
        | Operand::RegPostIndex(base, _)
        | Operand::RegPostIndexReg(base, _)
        | Operand::RegRegOffset(base, ..) => Some(base),
        _ => None,
    }
}

/// A general register by its width and number, as `w8` is `(W, 8)`.
type Named = (SizeCode, u16);

/// The general register `operand` names.
fn named(operand: Operand) -> Option<Named> {
    match operand {
        Operand::Register(size, number) | Operand::RegisterOrSP(size, number) => {
            Some((size, number))
        }
        _ => None,
    }
}

/// The value of a constant operand, shifted where it names a shift.
fn immediate(operand: Operand) -> Option<u64> {
    match operand {
        Operand::Immediate(value) => Some(value.into()),
        Operand::ImmShift(value, shift) => Some(u64::from(value) << shift),
        _ => None,
    }
}

/// Whether `operand` is the 64-bit register `number`, as `x16`.
fn is_x(operand: Operand, number: u16) -> bool {
    matches!(operand, Operand::Register(SizeCode::X, n) | Operand::RegisterOrSP(SizeCode::X, n) if n == number)
}

/// The ranges that the table of alternatives of a Linux kernel names as
/// replacements, in order, where ranges that meet are one.
///
/// Each entry is 12 bytes: the signed distances from two fields to the code
/// to replace and to its replacement, a feature of the processor in 2
/// bytes, and the lengths of both. An entry with a callback has no
/// replacement, and its second length is 0. No symbol names the table in an
/// image, so a run of entries that fit does.
///
/// In the kernel of Debian 11 with Linux 5.10.180, 439 of the 977 false
/// starts lay in a replacement, and 378 of the 702 missed functions
/// followed one.
fn replacement_ranges(regions: &[(u64, &[u8])]) -> Vec<Range<u64>> {
    const ENTRY_LENGTH: usize = 12;
    const REPLACEMENT_FIELD: u64 = 4;
    /// Fewer entries than this can be other data.
    const LEAST_ENTRIES: usize = 8;

    let is_code = |address: u64, length: u64| {
        address.is_multiple_of(INSN_WIDTH as u64)
            && regions.iter().any(|&(base, bytes)| {
                address >= base && address - base + length <= bytes.len() as u64
            })
    };
    let read_entry = |bytes: &[u8], address: u64| {
        let distance = |at: usize| {
            bytes.get(at..)?.first_chunk().map(|word| i64::from(i32::from_le_bytes(*word)))
        };
        let &[original_length, length] = bytes.get(10..ENTRY_LENGTH)? else { return None };
        let fits = original_length > 0
            && usize::from(original_length).is_multiple_of(INSN_WIDTH)
            && (length == original_length || length == 0);
        if !fits {
            return None;
        }
        let original = address.checked_add_signed(distance(0)?)?;
        let start = (address + REPLACEMENT_FIELD).checked_add_signed(distance(4)?)?;
        let length = u64::from(length);
        (is_code(original, u64::from(original_length)) && is_code(start, length))
            .then_some(start..start + length)
    };

    let mut ranges: Vec<Range<u64>> = Vec::new();
    for &(base, bytes) in regions {
        let mut offset = (base.next_multiple_of(INSN_WIDTH as u64) - base) as usize;
        while offset + ENTRY_LENGTH <= bytes.len() {
            let run: Vec<Range<u64>> = (offset..bytes.len())
                .step_by(ENTRY_LENGTH)
                .map_while(|at| read_entry(&bytes[at..], base + at as u64))
                .collect();
            if run.len() >= LEAST_ENTRIES {
                offset += run.len() * ENTRY_LENGTH;
                ranges.extend(run.into_iter().filter(|range| !range.is_empty()));
            } else {
                offset += INSN_WIDTH;
            }
        }
    }
    ranges.sort_unstable_by_key(|range| range.start);
    ranges.dedup_by(|next, last| {
        let meets = next.start <= last.end;
        if meets {
            last.end = last.end.max(next.end);
        }
        meets
    });
    ranges
}

/// Whether `insn` signs the return address with `sp`, as the first work of
/// a function that saves it.
fn signs_return_address(insn: &Insn) -> bool {
    matches!(opcode_of(insn), Some(Opcode::PACIASP | Opcode::PACIBSP))
}

fn opcode_of(insn: &Insn) -> Option<Opcode> {
    decoded(insn).map(|decoded| decoded.opcode)
}

/// A load, a store or an atomic access of memory.
fn accesses_memory(decoded: Decoded) -> bool {
    !matches!(role_of(decoded.opcode, decoded.alias), Role::Compute | Role::ReadOnly)
}

/// Whether `insn` may write the register its operands name first. A store
/// names first a register it reads, and a compare the value it compares.
fn may_write_first(insn: &Insn) -> bool {
    decoded(insn).is_none_or(|decoded| {
        decoded.alias != Alias::Compare
            && !matches!(role_of(decoded.opcode, decoded.alias), Role::Store | Role::StoreExclusive)
    })
}

/// The page an `adrp` names, or the address an `adr` does.
fn page_of(insn: &Insn) -> Option<u64> {
    let Some(&Operand::PCOffset(offset)) = operands_of(insn).get(1) else { return None };
    let base = match opcode_of(insn)? {
        Opcode::ADRP => insn.address & !(PAGE - 1),
        Opcode::ADR => insn.address,
        _ => return None,
    };
    Some(base.wrapping_add(offset as u64))
}

/// What reading a function for its pages found.
pub struct Pages {
    pub kinds: Vec<ConstantKind>,
    /// The address each instruction forms or reads, or the page it takes.
    pub formed: Vec<Option<u64>>,
    addresses: Vec<u64>,
    /// Where a load of a whole pointer reads, from an address the page
    /// forms.
    pointer_loads: Vec<u64>,
}

/// Follow each register that holds a page from `adrp`, or an address from
/// `adr`, to the `add` or the load that joins an offset to it.
pub fn track_pages(code: &[u8], body: &[Insn], space: &AddressSpace) -> Pages {
    let mut kinds = vec![ConstantKind::Value; body.len()];
    let mut formed_at = vec![None; body.len()];
    let mut addresses = Vec::new();
    let mut pointer_loads = Vec::new();
    let Some(start) = body.first().map(|insn| insn.address) else {
        return Pages { kinds, formed: formed_at, addresses, pointer_loads };
    };
    // Registers holding a page, or an address.
    let mut held: Vec<(Tracked, u64)> = Vec::new();
    // The page each register last took from `adrp`. An `add` to itself
    // keeps it: on another path through the function, the register still
    // holds the page. GCC's `inflate_table` for AArch64 at `-Os` adds the
    // same offset to one page register on two paths.
    let mut pages = PageRegisters::default();
    // The registers that hold what `adrp` gave them, with no offset yet.
    let mut bare: HashSet<Tracked> = HashSet::new();
    fn values_of(list: &[(Tracked, u64)], register: Tracked) -> impl Iterator<Item = u64> + '_ {
        list.iter().filter(move |(held, _)| *held == register).map(|&(_, value)| value)
    }
    // The address a base register and an offset form, if what the register
    // holds, or a page it may hold, lands in the image.
    let formed = |held: &[(Tracked, u64)], pages: &PageRegisters, base: Tracked, low: u64| {
        values_of(held, base)
            .chain(pages.values(base).iter().copied())
            .map(|value| value.wrapping_add(low))
            .find(|&address| space.contains_formed(address))
    };

    let end = body.last().map_or(start, |insn| insn.address);
    // What each forward branch brings to its target, by the target.
    let mut arriving: HashMap<u64, Vec<PathState>> = HashMap::new();
    // The code that a branch back can reach, and whether a jump through a
    // register can reach any code: what neither reaches, the forward
    // branches into it alone reach.
    let reached_back: HashSet<u64> = body
        .iter()
        .filter_map(|insn| match insn.kind {
            InsnKind::Branch { target: Some(target) } | InsnKind::Jump { target: Some(target) }
                if target <= insn.address =>
            {
                Some(target)
            }
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Call { .. }
            | InsnKind::Return => None,
        })
        .collect();
    let jumps_anywhere = body.iter().any(|insn| match insn.kind {
        InsnKind::Jump { target: None } => true,
        InsnKind::Normal
        | InsnKind::Unknown
        | InsnKind::Jump { .. }
        | InsnKind::Branch { .. }
        | InsnKind::Call { .. }
        | InsnKind::Return => false,
    });
    for (index, insn) in body.iter().enumerate() {
        let after_an_end = index > 0 && body[index - 1].kind.ends_flow();
        // After an end that only forward branches reach, what they bring is
        // all a register can hold.
        let only_forward = !jumps_anywhere && !reached_back.contains(&insn.address);
        let mut paths = arriving.remove(&insn.address).unwrap_or_default();
        if !after_an_end && !paths.is_empty() {
            // The path that runs down into the block comes first.
            paths.insert(0, pages.leave(&held));
        }
        if !paths.is_empty() {
            held = pages.arrive(&paths, &held, after_an_end && !only_forward);
        } else if after_an_end {
            // Only a jump through a table, or a branch back, reaches it.
            pages.after_an_end();
            bare.clear();
        }
        if let InsnKind::Branch { target: Some(target) } | InsnKind::Jump { target: Some(target) } =
            insn.kind
            && target > insn.address
            && target <= end
        {
            arriving.entry(target).or_default().push(pages.leave(&held));
        }
        // The operands as the decoder read them, from the word itself: the
        // text would have to be split and parsed again for each.
        let Some(decoded) = decoded(insn) else { continue };
        let Some(inst) = usize::try_from(insn.address - start)
            .ok()
            .and_then(|offset| code.get(offset..offset + INSN_WIDTH))
            .and_then(|word| {
                let mut inst = Instruction::default();
                InstDecoder::default().decode_into(&mut inst, &mut U8Reader::new(word)).ok()?;
                Some(inst)
            })
        else {
            continue;
        };
        let operands = &inst.operands;
        let destination = Tracked::of(operands[0]);
        match (decoded.opcode, decoded.alias, operands) {
            // The distance from `pc` to a page or to data moves whenever the
            // code or the data does.
            (Opcode::ADRP | Opcode::ADR, ..) => {
                kinds[index] = ConstantKind::Address;
                let Some(destination) = destination else { continue };
                held.retain(|(held, _)| *held != destination);
                pages.forget(destination);
                bare.remove(&destination);
                if let Some(value) = page_of(insn) {
                    formed_at[index] = Some(value);
                    if decoded.opcode == Opcode::ADR && space.contains_formed(value) {
                        addresses.push(value);
                    }
                    held.push((destination, value));
                    if decoded.opcode == Opcode::ADRP {
                        pages.take(destination, value);
                        bare.insert(destination);
                    }
                }
                continue;
            }
            // `add xD, xP, #lo12`: the address on the page.
            // A 32-bit add, as `add w20, w20, #0x1`, counts: it forms no
            // address, though it writes the register.
            (
                Opcode::ADD,
                Alias::None,
                [
                    Operand::RegisterOrSP(SizeCode::X, _),
                    source @ Operand::RegisterOrSP(SizeCode::X, _),
                    Operand::Immediate(low),
                    Operand::Nothing,
                ],
            ) => {
                let (Some(destination), Some(source)) = (destination, Tracked::of(*source)) else {
                    continue;
                };
                let low = u64::from(*low);
                let address = formed(&held, &pages, source, low);
                // An address outside what the image holds, as the data of a
                // kext linked apart, is still one to show.
                if address.is_none() {
                    formed_at[index] =
                        pages.values(source).first().map(|page| page.wrapping_add(low));
                }
                if let Some(address) = address {
                    kinds[index] = ConstantKind::Address;
                    formed_at[index] = Some(address);
                    addresses.push(address);
                    held.retain(|(held, _)| *held != destination);
                    held.push((destination, address));
                    bare.remove(&destination);
                    if destination != source {
                        pages.forget(destination);
                    }
                    continue;
                }
            }
            // `ldr xD, [xP, #lo12]` and stores: data on the page. An index
            // register names no offset, but the page still moves.
            _ if accesses_memory(decoded) => {
                // Data at the start of a page takes no offset: `[x8]` reads it
                // where every path brings the page itself in `x8`.
                let page_start = |operand| match operand {
                    Operand::RegPreIndex(number, 0, false) => {
                        let base = Tracked(number.min(31) as u8);
                        let only = values_of(&held, base).eq(pages.values(base).iter().copied())
                            && !pages.values(base).is_empty();
                        (only && bare.contains(&base)).then_some((base, Some(0)))
                    }
                    _ => None,
                };
                if let Some((base, low)) = operands
                    .iter()
                    .find_map(|&operand| page_offset(operand).or_else(|| page_start(operand)))
                {
                    // A page outside the image, as the GOT can be, still moves.
                    let on_a_page = !pages.values(base).is_empty();
                    let address = low.and_then(|low| formed(&held, &pages, base, low));
                    if on_a_page || address.is_some() {
                        kinds[index] = ConstantKind::Address;
                    }
                    // A page outside the image, as the GOT of a kext can be,
                    // still names a slot.
                    formed_at[index] = address.or_else(|| {
                        let low = low?;
                        pages.values(base).first().map(|page| page.wrapping_add(low))
                    });
                    // `ldr x0, [x8, #lo12]` reads a whole pointer, as from a
                    // slot of the GOT or a table of texts.
                    if let Some(address) = address
                        && decoded.opcode == Opcode::LDR
                        && matches!(operands[0], Operand::Register(SizeCode::X, _))
                    {
                        pointer_loads.push(address);
                    }
                }
            }
            _ => {}
        }
        // Any other write of the register ends what it held. A write of
        // the low half, as `mov w24, w0`, clears the high half too.
        if let Some(destination) = destination
            && may_write_first(insn)
        {
            held.retain(|(held, _)| *held != destination);
            pages.forget(destination);
            bare.remove(&destination);
        }
    }
    Pages { kinds, formed: formed_at, addresses, pointer_loads }
}

/// A register [`track_pages`] follows: a general register by its number,
/// whichever width names it, or the stack pointer, as 31. The zero
/// register holds nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Tracked(u8);

impl Tracked {
    /// How many registers there are to follow.
    const COUNT: usize = 32;

    /// Whether a call leaves the register as it found it: `x19` to `x28`,
    /// the frame pointer and the stack pointer, as the AAPCS64 says.
    fn is_preserved_by_a_call(self) -> bool {
        (19..=29).contains(&self.0) || self.0 == 31
    }

    fn of(operand: Operand) -> Option<Self> {
        match operand {
            Operand::Register(_, 31) => None,
            Operand::Register(_, number) | Operand::RegisterOrSP(_, number) => {
                Some(Self(number.min(31) as u8))
            }
            _ => None,
        }
    }

    fn index(self) -> usize {
        usize::from(self.0)
    }
}

/// The base register of a memory operand that names an offset in a page,
/// and the offset, `None` for an index register. An offset of zero, as in
/// `[x8]`, is most often a field or an address made before, so it needs more
/// evidence than the operand. No page joins a load that writes its base back, as
/// `ldr w2, [x3, #0x48]!`: on libgnutls for arm64 that is a field of a
/// structure, and reading it as an address reported texts that are none.
fn page_offset(operand: Operand) -> Option<(Tracked, Option<u64>)> {
    let base = |number: u16| Tracked(number.min(31) as u8);
    match operand {
        Operand::RegPreIndex(number, offset, false) if offset != 0 => {
            Some((base(number), Some(i64::from(offset) as u64)))
        }
        // `[x1, x2]`. One that shifts or extends the index, as
        // `[x1, x14, lsl #2]`, indexes a table of its own.
        Operand::RegRegOffset(number, _, SizeCode::X, ShiftStyle::LSL, 0) => {
            Some((base(number), None))
        }
        _ => None,
    }
}

/// The pages each register may hold, as [`track_pages`] reads on.
///
/// Code that only a branch reaches, after a jump or a return, can find a
/// register as any path left it, and the path the page came by is not always
/// the one above: `inflate_table` copies over the page register just before
/// it jumps away. So each register keeps every page it ever took, and after
/// an end may hold any of them.
///
/// `track_pages` reads a whole region of a stripped library as one body, and
/// a library of 300000 instructions takes thousands of pages. A copy of every
/// page after each end then took 9.5 seconds on `libgnutls` for AArch64, so
/// a register after an end holds a count of its pages, not a copy. Only the
/// first page of a register that forms an address counts, so each page is
/// kept once, in the order it came.
struct PageRegisters {
    /// Every page each register took, each once, the first first.
    ever: [Vec<u64>; Tracked::COUNT],
    /// What each register holds on the path read now. `None` holds no page.
    now: [Option<MayHold>; Tracked::COUNT],
}

impl Default for PageRegisters {
    fn default() -> Self {
        Self { ever: core::array::from_fn(|_| Vec::new()), now: core::array::from_fn(|_| None) }
    }
}

/// The pages a register may hold.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MayHold {
    /// The first so many pages the register ever took.
    AnyOf(usize),
    /// The page it took last, on this path.
    One(u64),
    /// The pages that the paths into a block bring, the first path first.
    Several(Vec<u64>),
}

/// What each register holds where a branch leaves, to give to the code it
/// reaches.
#[derive(Clone)]
struct PathState {
    held: Vec<(Tracked, u64)>,
    now: [Option<MayHold>; Tracked::COUNT],
}

impl PageRegisters {
    /// The pages `register` may hold, the most likely first.
    fn values(&self, register: Tracked) -> &[u64] {
        match &self.now[register.index()] {
            Some(MayHold::AnyOf(count)) => &self.ever[register.index()][..*count],
            Some(MayHold::One(page)) => core::slice::from_ref(page),
            Some(MayHold::Several(pages)) => pages,
            None => &[],
        }
    }

    /// What the registers hold now, with `held`, to give to a branch.
    fn leave(&self, held: &[(Tracked, u64)]) -> PathState {
        PathState { held: held.to_vec(), now: self.now.clone() }
    }

    /// Take what the paths into a block bring, the first path first, and
    /// give the addresses that they hold.
    ///
    /// After an end, a branch back or a jump through a table can reach the
    /// block too, and neither brings what it holds. So a register that no
    /// path brings a value in keeps what it held above, and may hold any
    /// page it took, as [`Self::after_an_end`] says.
    fn arrive(
        &mut self,
        paths: &[PathState],
        above: &[(Tracked, u64)],
        after_an_end: bool,
    ) -> Vec<(Tracked, u64)> {
        let mut held: Vec<(Tracked, u64)> = Vec::new();
        for path in paths {
            for entry in &path.held {
                if !held.contains(entry) {
                    held.push(*entry);
                }
            }
        }
        let brought = |register: usize| {
            paths.iter().any(|path| {
                path.now[register].is_some()
                    || path.held.iter().any(|(held, _)| held.index() == register)
            })
        };
        if after_an_end {
            let kept: Vec<(Tracked, u64)> =
                above.iter().filter(|(register, _)| !brought(register.index())).copied().collect();
            held.extend(kept);
        }
        for register in 0..Tracked::COUNT {
            let mut pages: Vec<u64> = Vec::new();
            for path in paths {
                let values = match &path.now[register] {
                    Some(MayHold::AnyOf(count)) => &self.ever[register][..*count],
                    Some(MayHold::One(page)) => core::slice::from_ref(page),
                    Some(MayHold::Several(pages)) => pages.as_slice(),
                    None => &[],
                };
                for &page in values {
                    if !pages.contains(&page) {
                        pages.push(page);
                    }
                }
            }
            let taken = self.ever[register].len();
            self.now[register] = match pages.as_slice() {
                [] if after_an_end && !brought(register) && taken > 0 => {
                    Some(MayHold::AnyOf(taken))
                }
                [] => None,
                [page] => Some(MayHold::One(*page)),
                _ => Some(MayHold::Several(pages)),
            };
        }
        held
    }

    /// `register` takes `page` from `adrp`.
    fn take(&mut self, register: Tracked, page: u64) {
        self.now[register.index()] = Some(MayHold::One(page));
        let taken = &mut self.ever[register.index()];
        if !taken.contains(&page) {
            taken.push(page);
        }
    }

    /// `register` holds no page any more.
    fn forget(&mut self, register: Tracked) {
        self.now[register.index()] = None;
    }

    /// Past a jump or a return, each register may hold any page it took.
    fn after_an_end(&mut self) {
        for (now, taken) in self.now.iter_mut().zip(&self.ever) {
            *now = (!taken.is_empty()).then_some(MayHold::AnyOf(taken.len()));
        }
    }
}

/// Read the table a `br` at `insns[index]` jumps through.
fn read_jump_table(
    memory: &Memory<'_>,
    code: &Range<u64>,
    insns: &[Insn],
    index: usize,
) -> Option<JumpTable> {
    let jump = &insns[index];
    if opcode_of(jump) != Some(Opcode::BR) {
        return None;
    }
    let earlier = &insns[index.saturating_sub(TABLE_LOOK_BACK)..index];
    let last_write = |register: Named, before: u64| {
        earlier.iter().rev().filter(|insn| insn.address < before).find(|insn| {
            may_write_first(insn)
                && operands_of(insn).first().and_then(|&op| named(op)) == Some(register)
        })
    };
    // `add xT, xB, xE, lsl #2`, or GCC's `add xT, xB, wE, sxth #2`.
    let target = operands_of(jump).first().and_then(|&op| named(op))?;
    let add = last_write(target, jump.address)?;
    let (base_register, entry, style) = match operands_of(add).as_slice() {
        [_, base, Operand::RegShift(style, 2, _, entry)] => (named(*base)?, *entry, *style),
        _ => return None,
    };
    if opcode_of(add) != Some(Opcode::ADD) {
        return None;
    }
    let signed =
        matches!(style, ShiftStyle::SXTB | ShiftStyle::SXTH | ShiftStyle::SXTW | ShiftStyle::SXTX);
    let base = page_of(last_write(base_register, add.address)?)?;

    // `ldrb wE, [xTab, xI, lsl #1]` and the like: one entry.
    let load = last_write((SizeCode::W, entry), add.address)?;
    let width = match opcode_of(load)? {
        Opcode::LDRB | Opcode::LDRSB => 1,
        Opcode::LDRH | Opcode::LDRSH => 2,
        Opcode::LDR | Opcode::LDRSW => 4,
        _ => return None,
    };
    let (table_number, index_number) = match operands_of(load).as_slice() {
        [_, Operand::RegRegOffset(table, index, ..)] => (*table, *index),
        _ => return None,
    };
    let table_insn = last_write((SizeCode::X, table_number), load.address)?;
    let table = match opcode_of(table_insn)? {
        Opcode::ADR => page_of(table_insn)?,
        Opcode::ADD => {
            let (page_register, low) = match operands_of(table_insn).as_slice() {
                [_, page, low] => (named(*page)?, immediate(*low)?),
                _ => return None,
            };
            let page = page_of(last_write(page_register, table_insn.address)?)?;
            page.wrapping_add(low)
        }
        _ => return None,
    };

    // `cmp wI, #n`: the cases run from 0 to n.
    let bound = earlier.iter().rev().find_map(|insn| {
        let is_cmp = decoded(insn).is_some_and(|decoded| {
            decoded.opcode == Opcode::SUBS && decoded.alias == Alias::Compare
        });
        match operands_of(insn).as_slice() {
            [_, register, bound]
                if is_cmp && named(*register).map(|(_, n)| n) == Some(index_number) =>
            {
                immediate(*bound)
            }
            _ => None,
        }
    })?;
    let cases = usize::try_from(bound).ok()?.checked_add(1).filter(|&cases| cases <= MOST_CASES)?;

    let mut targets = Vec::with_capacity(cases);
    for case in 0..cases {
        let bytes = memory.bytes(table + (case * width) as u64, width)?;
        let entry = match (bytes, signed) {
            ([byte], false) => i64::from(*byte),
            ([byte], true) => i64::from(*byte as i8),
            ([low, high], false) => i64::from(u16::from_le_bytes([*low, *high])),
            ([low, high], true) => i64::from(i16::from_le_bytes([*low, *high])),
            ([a, b, c, d], _) => i64::from(i32::from_le_bytes([*a, *b, *c, *d])),
            _ => return None,
        };
        let target = base.checked_add_signed(entry * INSN_WIDTH as i64)?;
        if !code.contains(&target) {
            return None;
        }
        targets.push(target);
    }
    Some(JumpTable { jump: jump.address, words: table..table + (cases * width) as u64, targets })
}

#[cfg(test)]
mod tests {
    use super::*;

    use hereticus_il::arch::Decoder as _;

    use crate::arch::decode_all;

    /// After an end, a register may hold any page it took, each once and
    /// the first first; a new page on the path read now replaces them.
    #[test]
    fn a_register_after_an_end_may_hold_any_page_it_took() {
        let mut pages = PageRegisters::default();
        pages.take(Tracked(8), 0x1000);
        pages.take(Tracked(8), 0x2000);
        pages.take(Tracked(8), 0x1000);
        pages.take(Tracked(9), 0x3000);
        assert_eq!(pages.values(Tracked(8)), [0x1000]);
        pages.forget(Tracked(9));
        assert!(pages.values(Tracked(9)).is_empty());

        pages.after_an_end();
        assert_eq!(pages.values(Tracked(8)), [0x1000, 0x2000]);
        assert_eq!(pages.values(Tracked(9)), [0x3000]);
        assert!(pages.values(Tracked(10)).is_empty());

        // A page taken later is not one this path may hold.
        pages.take(Tracked(9), 0x4000);
        pages.forget(Tracked(9));
        assert_eq!(pages.values(Tracked(8)), [0x1000, 0x2000]);
        pages.after_an_end();
        assert_eq!(pages.values(Tracked(9)), [0x3000, 0x4000]);
    }

    /// A write of `w24` ends the page that `x24` held, and code that only a
    /// branch reaches finds the page that the branch left `x24` with, not
    /// the first page `x24` ever took.
    #[test]
    fn a_branch_brings_the_page_its_path_holds() {
        let words = [
            0x9000_0098, // 0x1000 adrp x24, 0x11000
            0xf940_3708, // 0x1004 ldr x8, [x24, #0x68]
            0xd65f_03c0, // 0x1008 ret
            0x9000_0118, // 0x100c adrp x24, 0x21000
            0xb400_0080, // 0x1010 cbz x0, 0x1020
            0x2a01_03f8, // 0x1014 mov w24, w1
            0xf940_3708, // 0x1018 ldr x8, [x24, #0x68]
            0xd65f_03c0, // 0x101c ret
            0xf940_3709, // 0x1020 ldr x9, [x24, #0x68]
            0xd65f_03c0, // 0x1024 ret
        ];
        let (insns, _) = decode_all(&Aarch64, &code(&words), 0x1000);
        let space = AddressSpace::from_ranges(core::iter::once(0x1000..0x30000));
        let formed = track_pages(&code(&words), &insns, &space).formed;
        assert_eq!(formed[1], Some(0x11068));
        assert_eq!(formed[6], None, "the write of w24 ends the page");
        assert_eq!(formed[8], Some(0x21068), "the branch brings the second page");
    }

    /// Where no branch brings a register a value, code after an end still
    /// guesses that it holds a page it took: a branch back, or a jump
    /// through a table, can reach it.
    #[test]
    fn a_register_no_branch_brings_keeps_its_pages_after_an_end() {
        let words = [
            0x9000_0098, // 0x1000 adrp x24, 0x11000
            0xb400_0060, // 0x1004 cbz x0, 0x1010
            0xd65f_03c0, // 0x1008 ret
            0xd65f_03c0, // 0x100c ret
            0xf940_3708, // 0x1010 ldr x8, [x24, #0x68]
            0xd65f_03c0, // 0x1014 ret
            0xf940_3709, // 0x1018 ldr x9, [x24, #0x68]
            0xd65f_03c0, // 0x101c ret
        ];
        let (insns, _) = decode_all(&Aarch64, &code(&words), 0x1000);
        let space = AddressSpace::from_ranges(core::iter::once(0x1000..0x30000));
        let formed = track_pages(&code(&words), &insns, &space).formed;
        assert_eq!(formed[4], Some(0x11068), "the branch brings the page");
        assert_eq!(formed[6], Some(0x11068), "no branch reaches it, so it guesses");
    }

    fn code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    fn decode_one(word: u32) -> Insn {
        Aarch64.decode(&word.to_le_bytes(), 0, 0x1000).expect("the word must decode")
    }

    /// Encodings from `llvm-mc --triple=aarch64 -mattr=+lse --show-encoding`.
    mod words {}

    /// A call through a register reads its callee from the slot that every
    /// path loads the register from, and a call clears what it may change.
    #[test]
    fn a_call_through_a_register_reads_the_slot_every_path_loads() {
        let words = [
            0xf000_001a, // 0x1000 adrp x26, 0x4000
            0xf940_075a, // 0x1004 ldr x26, [x26, #8]
            0xb400_00a0, // 0x1008 cbz x0, 0x101c
            0xf000_001a, // 0x100c adrp x26, 0x4000
            0xf940_0b5a, // 0x1010 ldr x26, [x26, #16]
            0xd63f_0340, // 0x1014 blr x26, from 0x1010 and 0x1020
            0xd65f_03c0, // 0x1018 ret
            0xd63f_0340, // 0x101c blr x26, from 0x1008 only
            0x17ff_fffd, // 0x1020 b 0x1014
        ];
        let (insns, _) = decode_all(&Aarch64, &code(&words), 0x1000);
        assert_eq!(Aarch64.register_call_slots(&insns), [(7, 0x4008)]);

        let words = [
            0xf000_0001, // 0x1000 adrp x1, 0x4000
            0xf940_0421, // 0x1004 ldr x1, [x1, #8]
            0xd63f_0020, // 0x1008 blr x1
            0xd63f_0020, // 0x100c blr x1: the call before may change x1
        ];
        let (insns, _) = decode_all(&Aarch64, &code(&words), 0x1000);
        assert_eq!(Aarch64.register_call_slots(&insns), [(2, 0x4008)]);
    }

    #[test]
    fn the_frame_record_opens_a_function() {
        assert!(Aarch64.is_prologue(&decode_one(0xa9bd_7bfd))); // stp x29, x30, [sp, #-0x30]!
        assert!(!Aarch64.is_prologue(&decode_one(0xa901_57f6))); // stp x22, x21, [sp, #0x10]
        assert!(Aarch64.is_tail_call(&decode_one(0xd61f_0220))); // br x17
        assert!(!Aarch64.is_tail_call(&decode_one(0xd61f_0100))); // br x8
    }

    /// An island of stubs for the erratum 843419, from nginx 1.24.0 of
    /// Ubuntu 24.04 for AArch64: `b` over it, `nop` to align the stub, and
    /// one stub, `ldr x2, [x1]` and `b` back.
    const ISLAND: [u32; 4] = [0x1400_0400, 0xd503_201f, 0xf940_0022, 0x17ff_db0e];

    fn is_island(words: &[u32], address: u64) -> bool {
        let (insns, _) = decode_all(&Aarch64, &code(words), address);
        Aarch64.is_stub_island(&insns, address + 4 * words.len() as u64)
    }

    #[test]
    fn a_linker_island_of_stubs_is_no_function() {
        assert!(is_island(&ISLAND, 0xdd3c8));
        // Two stubs, with no padding between.
        let two = [ISLAND[0], ISLAND[2], ISLAND[3], ISLAND[2], ISLAND[3]];
        assert!(is_island(&two, 0xdd3c8));
    }

    #[test]
    fn a_function_that_opens_with_a_branch_is_no_island() {
        // A tail call alone.
        assert!(!is_island(&ISLAND[3..], 0xdd3c8));
        // A branch over, and no stub.
        assert!(!is_island(&ISLAND[..2], 0xdd3c8));
        // A stub cut short.
        assert!(!is_island(&ISLAND[..3], 0xdd3c8));
        // Work that touches no memory, as `add x0, x0, #0x1`, before a branch.
        assert!(!is_island(&[ISLAND[0], 0x9100_0400, ISLAND[3]], 0xdd3c8));
        // A first branch back is a tail call, not a branch over.
        assert!(!is_island(&[ISLAND[3], ISLAND[2], ISLAND[3]], 0xdd3c8));
        // A stub that branches back into the island.
        assert!(!is_island(&[ISLAND[0], ISLAND[2], 0x17ff_ffff], 0xdd3c8));
    }

    #[test]
    fn any_words_read_as_an_island_or_not() {
        bolero::check!().with_type::<Vec<u32>>().for_each(|words| {
            let _ = is_island(words, 0x1000);
        });
    }

    /// Code that signs its return address opens so, before it moves `sp`.
    #[rstest::rstest]
    #[case::paciasp(0xd503_233f, true)]
    #[case::pacibsp(0xd503_237f, true)]
    #[case::autiasp(0xd503_23bf, false)]
    #[case::sub_sp(0xd101_83ff, false)]
    fn a_signed_return_address_opens_a_function(#[case] word: u32, #[case] expected: bool) {
        assert_eq!(Aarch64.is_prologue(&decode_one(word)), expected);
    }

    /// `bti c` and `paciasp` come before the frame, and other work does not.
    #[test]
    fn the_marks_before_a_frame_belong_to_the_function() {
        let (ret, bti, paciasp) = (0xd65f_03c0, 0xd503_245f, 0xd503_233f);
        let preamble = |words: &[u32]| {
            let insns: Vec<Insn> = words.iter().map(|&word| decode_one(word)).collect();
            Aarch64.preamble_before_prologue(&insns)
        };
        assert_eq!(preamble(&[ret, bti, paciasp]), 2);
        assert_eq!(preamble(&[ret, paciasp]), 1);
        // Two `nop`s that the kernel turns into a call to trace it.
        let nop = 0xd503_201f;
        assert_eq!(preamble(&[ret, bti, nop, nop, paciasp]), 4);
        assert_eq!(preamble(&[bti, ret]), 0);
        assert_eq!(preamble(&[]), 0);
    }

    /// Only a call lands on `bti c`, and only a jump inside a function on
    /// `bti j`.
    #[rstest::rstest]
    #[case::bti_c(0xd503_245f, true, true)]
    #[case::bti_j(0xd503_249f, false, false)]
    #[case::mov(0x5280_0000, false, true)]
    fn a_landing_mark_tells_what_reaches_it(
        #[case] word: u32,
        #[case] is_entry: bool,
        #[case] may_open: bool,
    ) {
        assert_eq!(Aarch64.is_function_entry(&[decode_one(word)]), is_entry);
        assert_eq!(Aarch64.may_open_function(&word.to_le_bytes()), may_open);
    }

    #[rstest::rstest]
    #[case::ldp_x29_x30(0xa8c1_7bfd, true)]
    #[case::ldr_x30(0xf841_07fe, true)]
    #[case::stp_x29_x30(0xa9bf_7bfd, false)]
    #[case::ldp_x19_x20(0xa941_53f3, false)]
    fn a_load_of_x30_from_the_stack_restores_it(#[case] word: u32, #[case] expected: bool) {
        assert_eq!(Aarch64.restores_return_address(&decode_one(word)), expected);
    }

    /// An image at 0x1000 with `entries` alternatives in a table at offset
    /// 0x100, each with a replacement of `length` bytes from offset 0x40 on.
    fn image_with_alternatives(entries: usize, length: u8) -> Vec<u8> {
        let mut image = vec![0xff; 0x100];
        for index in 0..entries {
            let field = (0x100 + 12 * index) as i32;
            let replacement = 0x40 + index as i32 * i32::from(length);
            image.extend((-field).to_le_bytes());
            image.extend((replacement - field - 4).to_le_bytes());
            image.extend([0x01, 0x00, 4, length]);
        }
        image.extend([0xff; 0x20]);
        image
    }

    #[rstest::rstest]
    #[case::a_table(10, 4, vec![0x1040..0x1068])]
    #[case::too_few_entries(7, 4, vec![])]
    #[case::callbacks_have_no_replacement(10, 0, vec![])]
    #[case::lengths_that_differ(10, 8, vec![])]
    fn a_table_of_alternatives_names_the_replacements(
        #[case] entries: usize,
        #[case] length: u8,
        #[case] expected: Vec<Range<u64>>,
    ) {
        let image = image_with_alternatives(entries, length);
        assert_eq!(replacement_ranges(&[(0x1000, &image)]), expected);
    }

    /// Whatever the bytes, the ranges are in order, apart, and in the image.
    #[test]
    fn replacements_lie_apart_in_the_image() {
        bolero::check!().with_type::<(Vec<u8>, u8, u8)>().for_each(|(noise, entries, base)| {
            let mut image = image_with_alternatives(usize::from(entries % 32), 4);
            image.extend(noise);
            let base = 0x1000 + u64::from(*base);
            let ranges = replacement_ranges(&[(base, &image)]);
            let end = base + image.len() as u64;
            assert!(ranges.iter().all(|range| base <= range.start && range.start < range.end));
            assert!(ranges.iter().all(|range| range.end <= end));
            assert!(ranges.windows(2).all(|pair| pair[0].end < pair[1].start));
        });
    }

    /// The bits `stub_slot` tests first are those of `adr` and `adrp`.
    #[test]
    fn the_address_bits_are_adr_and_adrp() {
        bolero::check!().with_type::<u32>().for_each(|&word| {
            let opcode = opcode_of(&decode_one(word));
            let is_address = matches!(opcode, Some(Opcode::ADR | Opcode::ADRP));
            assert_eq!(word & ADR_MASK == ADR_BITS, is_address, "{word:#010x}");
        });
    }

    /// The PLT stub of LLD for AArch64, from zlib.
    #[test]
    fn reads_the_slot_a_plt_stub_jumps_through() {
        let stub = code(&[0x9000_0110, 0xf942_3e11, 0x9111_e210, 0xd61f_0220]);
        assert_eq!(Aarch64.stub_slot(&stub, 0x1a210), Some(0x3a478));
        assert_eq!(Aarch64.stub_slot(&stub[..8], 0x1a210), None, "too short");
        // The stub of `lua_settable` in Lua for AArch64 at `-Os`, whose slot
        // starts its page: `ldr x17, [x16]`.
        let at_page = code(&[0xd000_0110, 0xf940_0211, 0x9100_0210, 0xd61f_0220]);
        assert_eq!(Aarch64.stub_slot(&at_page, 0x36710), Some(0x58000));
    }

    /// The import thunk of `log_event` that LLD writes in the ARM64 DLL of
    /// the firmware fixture.
    #[test]
    fn reads_the_slot_a_pe_import_thunk_jumps_through() {
        let thunk = code(&[0xb000_0010, 0xf940_4610, 0xd61f_0200]);
        assert_eq!(Aarch64.stub_slot(&thunk, 0x1_8000_144c), Some(0x1_8000_2088));
        assert_eq!(Aarch64.stub_slot(&thunk[..8], 0x1_8000_144c), None, "no jump");
        // `br x17` after `ldr x16` jumps through no slot that was loaded.
        let other = code(&[0xb000_0010, 0xf940_4610, 0xd61f_0220]);
        assert_eq!(Aarch64.stub_slot(&other, 0x1_8000_144c), None);
    }

    #[test]
    fn the_go_stack_check_opens_a_function() {
        let words =
            |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        let insns = |code: &[u8]| crate::arch::decode_all(&Aarch64, code, 0x1000).0;
        // ldr x16, [x28, #0x10]; cmp sp, x16
        assert!(Aarch64.is_function_entry(&insns(&words(&[0xf940_0b90, 0xeb30_63ff]))));
        // ldr x16, [x27, #0x10]; cmp sp, x16
        assert!(!Aarch64.is_function_entry(&insns(&words(&[0xf940_0b70, 0xeb30_63ff]))));
        // ldr x16, [x28, #0x10]; cmp x0, x16
        assert!(!Aarch64.is_function_entry(&insns(&words(&[0xf940_0b90, 0xeb10_001f]))));
    }

    #[test]
    fn padding_is_nops_and_zeros() {
        let bytes = code(&[0xd65f_03c0, 0xd503_201f, 0]);
        assert_eq!(Aarch64.trim_padding(&bytes), &bytes[..4]);
        assert!(Aarch64.is_padding(&decode_one(0xd503_201f)));
    }

    /// A function that loads a pointer from a table points at what the
    /// pointer does, where it lands in the image.
    #[test]
    fn a_pointer_loaded_from_a_page_is_an_address_of_the_function() {
        let words = [
            0x9000_0088, // 0x1000 adrp x8, 0x11000
            0xf940_0900, // 0x1004 ldr x0, [x8, #0x10]
            0xd65f_03c0, // 0x1008 ret
        ];
        let (insns, _) = decode_all(&Aarch64, &code(&words), 0x1000);
        let space = AddressSpace::from_ranges(core::iter::once(0x1000..0x20000));
        let addresses = |pointer: u64| {
            let mut data = vec![0u8; 0x20];
            data[0x10..0x18].copy_from_slice(&pointer.to_le_bytes());
            let regions = [(0x11000, data.as_slice())];
            Aarch64.data_addresses(&code(&words), &insns, &space, &Memory::new(&regions))
        };
        assert!(addresses(0x12345).contains(&0x12345), "a pointer into the image");
        assert!(!addresses(0).contains(&0), "an unrelocated slot holds nothing");
        assert!(!addresses(0x9999_0000).contains(&0x9999_0000), "a pointer out of the image");
    }
}
