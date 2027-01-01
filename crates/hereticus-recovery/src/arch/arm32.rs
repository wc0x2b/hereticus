//! The rules that find functions in A32 code.

use super::{DataAmongCode, Decoder, Insn, InsnKind, JumpTable, Memory, Recovery};
use core::ops::Range;
use hereticus_il as il;
use hereticus_il::arch::ByteOrder;
use hereticus_il::arch::arm32::*;
use hereticus_il::arch::thumb::{THUMB2_BE8, THUMB2_BE32, Thumb2};
use hereticus_memory::{AddressSpace, ConstantKind};
use std::collections::BTreeSet;
use yaxpeax_arm::armv7::{ConditionCode, Opcode};

/// A pool word, or a pointer, is 4 bytes wide.
const WORD_WIDTH: usize = 4;

/// The section holding the ARM exception index.
///
/// One entry a function, each naming where that function starts. It survives
/// stripping, so it is the strongest source of function boundaries there is.
pub const UNWIND_SECTION: &str = ".ARM.exidx";

/// The A32 `nop` encoding, little endian.
const NOP_BYTES: [u8; 4] = [0x00, 0xf0, 0x20, 0xe3];

/// Zero words, which some linkers pad with instead.
const ZERO_BYTES: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

/// The A32 `nop`, big endian. In BE8, LLD writes the padding after a
/// literal pool in the order of the data: measured on Lua 5.3.5, after the
/// pool that ends `luaopen_os`, where it started a function.
const NOP_BYTES_BIG: [u8; 4] = [0xe3, 0x20, 0xf0, 0x00];

/// Whether `a32` reads BE8, where LLD stores padding in the order of the
/// data, unlike the instructions.
fn is_be8(a32: &Arm32) -> bool {
    (a32.data_order(), a32.instruction_order()) == (ByteOrder::Big, ByteOrder::Little)
}

/// The program counter, as an operand names it.
const PC_OPERAND: il::Operand = il::Operand::Reg(il::Reg::ProgramCounter);

/// The link register, which a function that calls another saves first.
const LR: il::Reg = il::Reg::General(14);

/// Whether `insn` does `opcode` always and keeps the flags: the plain form,
/// as `add` and not `addeq` or `adds`.
pub(super) fn is_plain(insn: &Insn, opcode: Opcode) -> bool {
    decoded(insn)
        == Some(Decoded::Core { opcode, condition: ConditionCode::AL, flags: Flags::Kept })
}

/// Whether `insn` is a `pop` whose registers hold `pc`, as `arch` lifts it.
pub(super) fn pops_program_counter(arch: &dyn Decoder, insn: &Insn) -> bool {
    pops(arch, insn, il::Reg::ProgramCounter)
}

/// Whether `insn` is a `pop` whose registers hold `lr`, as `arch` lifts it.
pub(super) fn pops_link_register(arch: &dyn Decoder, insn: &Insn) -> bool {
    pops(arch, insn, LR)
}

/// Whether `insn` stores `lr` relative to `sp`, as `arch` lifts it. GCC for
/// Cortex-A15 opens a function so: `str r4, [sp, #-8]!; str lr, [sp, #4]`.
pub(super) fn stores_link_register(arch: &dyn Decoder, insn: &Insn) -> bool {
    core_opcode(insn) == Some(Opcode::STR)
        && arch.lift(insn).is_some_and(|lifted| {
            matches!(
                lifted.operands.as_slice(),
                [il::Operand::Reg(LR), il::Operand::Memory { base: Some(il::Reg::Stack), .. }, ..]
            )
        })
}

fn pops(arch: &dyn Decoder, insn: &Insn, register: il::Reg) -> bool {
    core_opcode(insn) == Some(Opcode::POP)
        && arch.lift(insn).is_some_and(|lifted| {
            // `pop` of one register lifts as the register, not a list.
            lifted.operands.iter().any(|operand| match operand {
                il::Operand::RegisterList(list) => list.contains(register),
                il::Operand::Reg(reg) => *reg == register,
                il::Operand::Zero
                | il::Operand::Const(_)
                | il::Operand::Shifted { .. }
                | il::Operand::Memory { .. }
                | il::Operand::Target(_)
                | il::Operand::Other => false,
            })
        })
}

impl Recovery for Arm32 {
    /// The first instruction of a function runs always, as almost every
    /// A32 instruction does: its top four bits are `0xE`.
    fn can_open_function(&self, bytes: &[u8]) -> bool {
        bytes
            .first_chunk::<INSN_WIDTH>()
            .is_some_and(|word| self.instruction_order().read_word(*word) >> 28 == 0xe)
    }

    /// A function that calls anything must save the link register first, so
    /// `push {..., lr}` is how almost every non-leaf ARM function begins.
    /// Measured on a stripped kernel object, every real function start matched
    /// this and nothing else did.
    ///
    /// A leaf function has no prologue at all, which is why the scanner treats
    /// this as one source among several.
    fn is_prologue(&self, insn: &Insn) -> bool {
        matches!(core_opcode(insn), Some(Opcode::PUSH | Opcode::STM(..)))
            && lifted(insn).is_some_and(|lifted| {
                // `push {lr}` alone is `str lr, [sp, #-4]!`, which names it
                // as one register.
                lifted.operands.iter().any(|operand| match operand {
                    il::Operand::RegisterList(list) => list.contains(LR),
                    il::Operand::Reg(reg) => *reg == LR,
                    il::Operand::Zero
                    | il::Operand::Const(_)
                    | il::Operand::Shifted { .. }
                    | il::Operand::Memory { .. }
                    | il::Operand::Target(_)
                    | il::Operand::Other => false,
                })
            })
    }

    /// The `nop` hint, which [`decode_fallback`] reads where `yaxpeax-arm`
    /// 0.4 does not, or the word of it or of zeros that no decoder reads. A
    /// core before ARMv6K has no such hint, so GCC pads with `mov r0, r0`
    /// there. A word of data that holds zero is no padding.
    fn is_padding(&self, insn: &Insn) -> bool {
        const R0: il::Operand = il::Operand::Reg(il::Reg::General(0));
        let moves_r0_to_itself =
            || lifted(insn).is_some_and(|lifted| lifted.operands.as_slice() == [R0, R0]);
        core_opcode(insn) == Some(Opcode::NOP)
            || (is_plain(insn, Opcode::MOV) && moves_r0_to_itself())
            || (insn.kind == InsnKind::Unknown
                && insn.opcode != super::Opcode::Data
                && (insn.bytes() == NOP_BYTES || insn.bytes() == ZERO_BYTES))
            || (is_be8(self) && insn.bytes() == NOP_BYTES_BIG)
    }

    /// Only whole words at the end are removed, and only the two encodings a
    /// linker pads with.
    fn trim_padding<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        let mut end = bytes.len();
        while end >= INSN_WIDTH {
            let word = &bytes[end - INSN_WIDTH..end];
            let little = self
                .instruction_order()
                .read_word([word[0], word[1], word[2], word[3]])
                .to_le_bytes();
            let big_nop = is_be8(self) && word == NOP_BYTES_BIG;
            if little == NOP_BYTES || little == ZERO_BYTES || big_nop {
                end -= INSN_WIDTH;
            } else {
                break;
            }
        }

        &bytes[..end]
    }

    /// The addresses `Arch::constant_kinds` of `hereticus-arch` finds
    /// formed, and the pool words that hold an address whole, as non-PIC
    /// code keeps them.
    fn data_addresses(
        &self,
        code: &[u8],
        body: &[Insn],
        space: &AddressSpace,
        _memory: &Memory<'_>,
    ) -> Vec<u64> {
        track_pool_words(code, body, space, PcModel::A32.with_data(self.data_order())).addresses
    }

    /// `bx` through a register other than `lr`. A `switch` jumps with `add pc`
    /// or `ldr pc` instead.
    fn is_tail_call(&self, insn: &Insn) -> bool {
        is_plain(insn, Opcode::BX) && insn.kind == (InsnKind::Jump { target: None })
    }

    fn pops_return_address(&self, insn: &Insn) -> bool {
        pops_program_counter(self, insn)
    }

    fn saves_return_address(&self, insn: &Insn) -> bool {
        stores_link_register(self, insn)
    }

    fn restores_return_address(&self, insn: &Insn) -> bool {
        pops_link_register(self, insn)
    }

    /// A variadic function reserves room for its register arguments before it
    /// saves anything, so `sub sp, sp, #N` opens it one word before the
    /// `push`. Measured on Lua built as an ARM shared library: without this,
    /// `lua_pushfstring`, `luaG_runerror` and `luaO_pushfstring` each left a
    /// one-word fragment that no release could pair.
    fn preamble_before_prologue(&self, earlier: &[Insn]) -> usize {
        let Some(last) = earlier.last() else { return 0 };
        const SP: il::Operand = il::Operand::Reg(il::Reg::Stack);
        let reserves_stack = core_opcode(last) == Some(Opcode::SUB)
            && lifted(last).is_some_and(|lifted| lifted.operands.starts_with(&[SP, SP]));
        usize::from(reserves_stack)
    }

    /// A function opens unconditionally: nothing has set the flags a
    /// condition would test. Words of a pool mostly decode as conditional
    /// instructions, `0x00000000` as `andeq`. Measured on `factorial` in the
    /// `-O2` fixture, the constants `vld1` loads after the return otherwise
    /// started a function.
    fn may_open_function(&self, word: &[u8]) -> bool {
        word.first_chunk::<WORD_WIDTH>()
            .is_some_and(|word| self.instruction_order().read_word(*word) >> 28 >= 0xe)
    }

    fn is_trap(&self, insn: &Insn) -> bool {
        core_opcode(insn) == Some(Opcode::UDF)
    }

    /// The top four bits of a word hold its condition: `0xe` is `al`, and
    /// `blx` has `0xf` there and runs always. An instruction keeps its bytes
    /// little endian in BE32 too.
    fn is_doubtful_call(&self, insns: &[Insn], index: usize) -> bool {
        /// The decompressor of a kernel tests the flags 5 instructions before
        /// `blcs cache_on`.
        const LOOK_BACK: usize = 8;
        const ALWAYS: u32 = 0xe;
        let condition = |insn: &Insn| {
            insn.bytes()
                .first_chunk::<WORD_WIDTH>()
                .map_or(ALWAYS, |word| u32::from_le_bytes(*word) >> 28)
        };
        let compares = |insn: &Insn| {
            condition(insn) == ALWAYS
                && matches!(
                    core_opcode(insn),
                    Some(Opcode::CMP | Opcode::CMN | Opcode::TST | Opcode::TEQ)
                )
        };
        let call = &insns[index];
        call.kind.is_call()
            && condition(call) < ALWAYS
            && !insns[index.saturating_sub(LOOK_BACK)..index].iter().any(compares)
    }

    fn data_among_code(&self) -> DataAmongCode {
        DataAmongCode::LiteralPools
    }

    /// `ldr rX, [pc, imm]` loads one pool word, and `ldrd` and `vldr` two.
    fn literal_pool_words(&self, insns: &[Insn]) -> Vec<u64> {
        pool_words_loaded(insns, PcModel::A32)
    }

    fn counter_loads(&self, insns: &[Insn]) -> Vec<(u64, u64)> {
        pool_loads(insns, PcModel::A32)
    }

    fn is_unread_extension(&self, insn: &Insn) -> bool {
        decoded(insn) == Some(Decoded::NeonData)
    }

    /// See `is_long_thunk` and `is_go_stack_check`.
    fn is_function_entry(&self, body: &[Insn]) -> bool {
        is_long_thunk(body) || is_go_stack_check(body)
    }

    fn call_targets(&self, insns: &[Insn]) -> Vec<(usize, Option<super::CallTarget>)> {
        call_targets_through_thunks(insns, PcModel::A32)
    }

    /// The table GCC emits for a `switch` in PIC code:
    ///
    /// ```text
    /// adr  r1, table             ; r1 = the address of the table
    /// ldr  r0, [r1, r0, lsl 2]   ; an offset from the table to one case
    /// add  pc, r1, r0
    /// ```
    ///
    /// The cases follow the table, so it ends where the first case starts.
    fn jump_tables(&self, memory: &Memory<'_>, code: Range<u64>, insns: &[Insn]) -> Vec<JumpTable> {
        insns
            .iter()
            .enumerate()
            .filter_map(|(index, jump)| {
                read_jump_table(memory, &code, &insns[..index], jump, self.data_order())
            })
            .collect()
    }

    /// The stub LLD and GNU `ld` write for each PLT entry:
    ///
    /// ```text
    /// add ip, pc, imm        ; the decoder writes `adr ip, pc, imm`
    /// add ip, ip, imm
    /// ldr pc, [ip, imm]!
    /// ```
    ///
    /// The slot is the sum, from `pc`, which reads two words ahead.
    fn stub_slot(&self, code: &[u8], address: u64) -> Option<u64> {
        const PC_AHEAD: u64 = 8;

        // The scan asks at the target of every jump, so a first word that is
        // no `adr` ends the question before the rest decode.
        if !is_plain(&self.decode(code, 0, address).ok()?, Opcode::ADR) {
            return None;
        }
        let (insns, _) = super::decode_all(self, code.get(..3 * INSN_WIDTH)?, address);
        let [first, second, third] = insns.as_slice() else { return None };
        const IP: il::Operand = il::Operand::Reg(il::Reg::General(12));
        const PC: il::Operand = il::Operand::Reg(il::Reg::ProgramCounter);
        let operands = |insn: &Insn| self.lift(insn).map(|lifted| lifted.operands);
        // `add ip, pc, #high`; `add ip, ip, #middle`; `ldr pc, [ip, #low]!`.
        let high = match operands(first)?.as_slice() {
            [IP, PC, il::Operand::Const(high)] => *high,
            _ => return None,
        };
        let middle = match operands(second)?.as_slice() {
            [IP, IP, il::Operand::Const(middle)] => *middle,
            _ => return None,
        };
        let low = match operands(third)?.as_slice() {
            [
                PC,
                il::Operand::Memory {
                    base: Some(il::Reg::General(12)),
                    offset: Some(low @ 0..),
                    index: None,
                    update: il::Update::Before,
                },
            ] => *low as u64,
            _ => return None,
        };
        let shape = is_plain(first, Opcode::ADR)
            && is_plain(second, Opcode::ADD)
            && is_plain(third, Opcode::LDR);
        shape.then(|| address + PC_AHEAD + high + middle + low)
    }

    fn plt_entries(&self, code: &[u8], base: u64) -> Vec<Range<u64>> {
        plt_stubs(code, base, |stub, address| {
            opens_a32_stub(stub, self.instruction_order())
                .then(|| self.stub_slot(stub, address))
                .flatten()?;
            Some(STUB_LENGTH)
        })
    }

    /// GNU `ld` writes a first entry of 5 words, and LLD one of 8, padded
    /// with words that trap. Each opens with `str lr, [sp, -4]!`.
    fn plt_header(&self, code: &[u8], base: u64, first_stub: u64) -> Option<u64> {
        const HEADER_WORDS: [u64; 2] = [5, 8];
        HEADER_WORDS.iter().find_map(|words| {
            let header = first_stub.checked_sub(words * WORD_WIDTH as u64)?;
            let offset = usize::try_from(header.checked_sub(base)?).ok()?;
            let word = code.get(offset..offset + WORD_WIDTH)?.try_into().ok()?;
            (self.instruction_order().read_word(word) == PUSH_LR).then_some(header)
        })
    }

    fn other_set(&self) -> Option<&'static dyn Recovery> {
        Some(match (self.data_order(), self.instruction_order()) {
            (ByteOrder::Little, _) => &Thumb2,
            (ByteOrder::Big, ByteOrder::Little) => &THUMB2_BE8,
            (ByteOrder::Big, ByteOrder::Big) => &THUMB2_BE32,
        })
    }

    fn set_weight(&self, word: [u8; WORD_WIDTH]) -> i16 {
        -weight_of_t32(self.instruction_order().read_word(word))
    }

    /// GNU `ld` writes `__f_from_arm` for a tail call from A32 to `f` in
    /// T32, in PIC and not, and LLD writes `__ARMV7PILongThunk_f`:
    ///
    /// ```text
    /// ldr ip, [pc, 4]          ldr ip, [pc]          movw ip, low
    /// add ip, pc, ip           bx  ip                movt ip, high
    /// bx  ip                   .word f               add  ip, ip, pc
    /// .word f - .                                    bx   ip
    /// ```
    fn veneers(&self, code: &[u8], base: u64) -> Vec<Range<u64>> {
        /// Each word of a stub, as the bits that count and their values. A
        /// word of which no bit counts is the distance to `f`.
        const PIC: &[(u32, u32)] =
            &[(!0, 0xe59f_c004), (!0, 0xe08f_c00c), (!0, 0xe12f_ff1c), (0, 0)];
        const NOT_PIC: &[(u32, u32)] = &[(!0, 0xe59f_c000), (!0, 0xe12f_ff1c), (0, 0)];
        const LONG: &[(u32, u32)] = &[
            (0xfff0_f000, 0xe300_c000),
            (0xfff0_f000, 0xe340_c000),
            (!0, 0xe08c_c00f),
            (!0, 0xe12f_ff1c),
        ];
        let (words, _) = code.as_chunks::<WORD_WIDTH>();
        let order = self.instruction_order();
        let opens = |at: usize, stub: &[(u32, u32)]| {
            words.get(at..at + stub.len()).is_some_and(|found| {
                found
                    .iter()
                    .zip(stub)
                    .all(|(&word, &(mask, bits))| order.read_word(word) & mask == bits)
            })
        };
        (0..words.len())
            .filter_map(|at| {
                let stub = [PIC, NOT_PIC, LONG].into_iter().find(|stub| opens(at, stub))?;
                let start = base + (at * WORD_WIDTH) as u64;
                Some(start..start + (stub.len() * WORD_WIDTH) as u64)
            })
            .collect()
    }

    /// `blx` with a target is `1111101` and `H`, the halfword of the
    /// target, then 24 bits of words from `pc`, which is 8 bytes ahead.
    fn switching_calls(&self, code: &[u8], base: u64) -> Vec<u64> {
        const PC_BIAS: u64 = 8;
        let (words, _) = code.as_chunks::<WORD_WIDTH>();
        (base..)
            .step_by(WORD_WIDTH)
            .zip(words)
            .map(|(address, &word)| (address, self.instruction_order().read_word(word)))
            .filter(|(_, word)| word >> 25 == 0b111_1101)
            .map(|(address, word)| {
                let distance = i64::from((word << 8) as i32 >> 6) | i64::from(word >> 24 & 1) << 1;
                address.wrapping_add(PC_BIAS).wrapping_add_signed(distance)
            })
            .collect()
    }

    fn is_switching_call(&self, insn: &Insn) -> bool {
        core_opcode(insn) == Some(Opcode::BLX)
            && matches!(insn.kind, InsnKind::Call { target: Some(_) })
    }

    fn distance_words(&self, code: &[u8], insns: &[Insn]) -> BTreeSet<u64> {
        let pc = PcModel::A32.with_data(self.data_order());
        track_pool_words(code, insns, &AddressSpace::default(), pc).distances
    }

    fn unwind_section(&self) -> Option<&'static str> {
        Some(UNWIND_SECTION)
    }
}

/// The bytes of the A32 stub that `stub_slot` reads.
pub(super) const STUB_LENGTH: usize = 3 * WORD_WIDTH;

/// The word LLD pads each stub with, which traps.
const TRAP_WORD: [u8; WORD_WIDTH] = [0xd4; WORD_WIDTH];

/// `str lr, [sp, -4]!`, little endian, which opens the first entry of a PLT.
const PUSH_LR: u32 = 0xe52d_e004;

/// How much more `word` looks like T32 than like A32: see
/// [`Recovery::set_weight`].
///
/// A32 keeps its condition in the top four bits, 14 for "always" in nearly
/// nine words of ten, and most of its opcode in the next four. T32 has the
/// second halfword of an instruction, or another instruction, there. The top
/// four bits of the lower halfword name a register in A32, and open an
/// instruction in T32, where the two halves of `bl` and `blx` stand out.
///
/// Counted on zlib, Lua and tinyxml2 by clang and GCC: 1,828,021 words of A32
/// and 616,064 of T32. A small number and a small negative one are words of a
/// pool, which either set can load.
pub(super) fn weight_of_t32(word: u32) -> i16 {
    const ALWAYS: usize = 14;
    const CONDITION: [i16; 16] = [5, -2, 33, 18, 50, 26, 80, 67, 10, 20, 11, 26, 0, 24, -22, 45];
    const OPCODE: [i16; 16] = [5, -38, -33, -49, 10, -36, 19, 21, 16, 22, 8, 8, 36, 31, 29, 60];
    const LOWER: [i16; 16] = [-16, -14, 0, -10, 13, -14, 10, -1, -5, 10, 2, 21, -18, 11, 20, 8];
    const LONG_CALL: i16 = 38;
    /// The first byte of a NEON instruction in A32, which has no condition.
    const NEON: core::ops::RangeInclusive<u32> = 0xf2..=0xf4;
    /// `bx lr` in A32. In T32 it is no two instructions a compiler writes.
    const RETURN: u32 = 0xe12f_ff1e;
    if word == RETURN {
        return -200;
    }
    if matches!(word >> 24, 0 | 0xff) || NEON.contains(&(word >> 24)) {
        return 0;
    }
    let nibble = |shift: u32| (word >> shift & 0xf) as usize;
    let condition = nibble(28);
    let opcode = if condition == ALWAYS { OPCODE[nibble(24)] } else { 0 };
    // `bl` is `11110`, then `11?1` in the upper halfword, and `blx` ends with
    // a zero bit there.
    let is_long_call =
        word & 0xf800 == 0xf000 && word >> 30 == 3 && (word >> 28 & 1 == 1 || word >> 16 & 1 == 0);
    let lower = if is_long_call { LONG_CALL } else { LOWER[nibble(12)] };
    CONDITION[condition] + opcode + lower
}

/// Whether `code` opens with `add ip, pc, imm`, as each A32 stub does, with
/// the instructions stored in `order`. A raw image is searched for stubs
/// word by word, and this costs less than to decode each word.
pub(super) fn opens_a32_stub(code: &[u8], order: ByteOrder) -> bool {
    /// The bits of `add ip, pc, imm` but for the immediate.
    const MASK: u32 = 0xffff_f000;
    const ADD_IP_PC: u32 = 0xe28f_c000;
    code.first_chunk::<WORD_WIDTH>().is_some_and(|word| order.read_word(*word) & MASK == ADD_IP_PC)
}

/// Where each PLT stub in `code` at `base` lies, where `stub_length` gives
/// the bytes of the stub that opens at an address, or `None` where none
/// opens there. A stub takes in the word that traps after it, as LLD
/// writes one.
///
/// A stub starts on a word, and a word inside a stub opens none, so the
/// search goes on past the stub.
pub(super) fn plt_stubs<StubLength: Fn(&[u8], u64) -> Option<usize>>(
    code: &[u8],
    base: u64,
    stub_length: StubLength,
) -> Vec<Range<u64>> {
    let mut stubs = Vec::new();
    let mut offset = 0;
    while offset < code.len() {
        let address = base + offset as u64;
        match stub_length(&code[offset..], address) {
            Some(mut length) => {
                if code.get(offset + length..offset + length + WORD_WIDTH) == Some(&TRAP_WORD) {
                    length += WORD_WIDTH;
                }
                stubs.push(address..address + length as u64);
                offset += length;
            }
            None => offset += WORD_WIDTH,
        }
    }
    stubs
}

/// Read the table behind `add pc, rB, rX`, where `earlier` holds the
/// instructions before the jump.
fn read_jump_table(
    memory: &Memory<'_>,
    code: &Range<u64>,
    earlier: &[Insn],
    jump: &Insn,
    order: ByteOrder,
) -> Option<JumpTable> {
    /// How far back the load of the table and its address may be. GCC puts
    /// them right before the jump, but can move other work between.
    const LOOK_BACK: usize = 16;
    /// More cases than any `switch` a compiler turns into one table.
    const MOST_CASES: usize = 1024;

    if let Some(table) = read_branch_table(memory, code, jump) {
        return Some(table);
    }
    if let Some(table) = read_offset_table(memory, code, earlier, jump, order) {
        return Some(table);
    }
    if let Some(table) = read_address_table(memory, code, earlier, jump, order) {
        return Some(table);
    }
    if !is_plain(jump, Opcode::ADD) || jump.kind != (InsnKind::Jump { target: None }) {
        return None;
    }
    let operands = |insn: &Insn| lifted(insn).map(|lifted| lifted.operands).unwrap_or_default();
    // `add pc, rB, rX`.
    let (table_register, offset_register) = match operands(jump).as_slice() {
        [
            il::Operand::Reg(il::Reg::ProgramCounter),
            il::Operand::Reg(table),
            il::Operand::Reg(offset),
        ] => (*table, *offset),
        _ => return None,
    };

    // The last instruction to write a register, or `None` past the window.
    let last_write = |register: il::Reg| {
        earlier
            .iter()
            .rev()
            .take(LOOK_BACK)
            .find(|insn| operands(insn).first() == Some(&il::Operand::Reg(register)))
    };

    // `ldr rX, [rB, rI, lsl 2]`: one word of the table.
    let load = last_write(offset_register)?;
    let reads_the_table = matches!(
        operands(load).as_slice(),
        [_, il::Operand::Memory { base: Some(base), offset: None, index: Some((_, 2)), update: il::Update::None }]
            if *base == table_register
    );
    if !is_plain(load, Opcode::LDR) || !reads_the_table {
        return None;
    }

    // `adr rB, pc, imm`: the address of the table.
    let address = last_write(table_register)?;
    let immediate = match operands(address).as_slice() {
        [_, il::Operand::Reg(il::Reg::ProgramCounter), il::Operand::Const(immediate)] => *immediate,
        _ => return None,
    };
    if !is_plain(address, Opcode::ADR) {
        return None;
    }
    let table = address.address.checked_add(8)?.checked_add(immediate)?;

    let (base, end) = (code.start, code.end);
    let mut targets = Vec::new();
    let mut first_case = end;
    let mut word = table;
    while word < first_case && targets.len() < MOST_CASES {
        // The end of the section ends the table.
        let Some(bytes) = memory.bytes(word, INSN_WIDTH) else { break };
        let delta = order.read_word([bytes[0], bytes[1], bytes[2], bytes[3]]) as i32;
        let target = table.checked_add_signed(i64::from(delta))?;
        // A case lies inside the code, on a whole word, and outside the
        // table. It can lie before the table: GCC sends a case with no code
        // of its own back to the shared exit before the jump.
        let in_table = (table..word + INSN_WIDTH as u64).contains(&target);
        if in_table || target < base || target >= end || !target.is_multiple_of(INSN_WIDTH as u64) {
            break;
        }
        if target > word {
            first_case = first_case.min(target);
        }
        targets.push(target);
        word += INSN_WIDTH as u64;
    }

    (!targets.is_empty()).then_some(JumpTable { jump: jump.address, words: table..word, targets })
}

/// Read the table GCC emits for a `switch`: the jump adds the case number,
/// times four, to `pc`, which reads two words ahead, so it lands on one of
/// the `b` instructions that follow it.
///
/// ```text
/// cmp    r3, 5
/// addls  pc, pc, r3, lsl 2
/// b      default
/// b      case_0
/// b      case_1
/// ```
///
/// The table is code, so it names no data words.
fn read_branch_table(memory: &Memory<'_>, code: &Range<u64>, jump: &Insn) -> Option<JumpTable> {
    /// More cases than any `switch` a compiler turns into one table.
    const MOST_CASES: usize = 1024;

    let is_jump = match jump.kind {
        InsnKind::Jump { target: None } | InsnKind::Branch { target: None } => true,
        InsnKind::Normal
        | InsnKind::Unknown
        | InsnKind::Jump { .. }
        | InsnKind::Branch { .. }
        | InsnKind::Call { .. }
        | InsnKind::Return => false,
    };
    if core_opcode(jump) != Some(Opcode::ADD) || !is_jump {
        return None;
    }
    // `add pc, pc, rX, lsl #2`.
    let shape = lifted(jump).is_some_and(|lifted| {
        matches!(
            lifted.operands.as_slice(),
            [
                PC_OPERAND,
                PC_OPERAND,
                il::Operand::Shifted { shift: il::Shift::Left, amount: 2, .. }
            ]
        )
    });
    if !shape {
        return None;
    }

    let mut targets = Vec::new();
    let mut entry = jump.address + INSN_WIDTH as u64;
    while targets.len() < MOST_CASES && code.contains(&entry) {
        let Some(bytes) = memory.bytes(entry, INSN_WIDTH) else { break };
        let Ok(insn) = Arm32.decode(bytes, 0, entry) else { break };
        match insn.kind {
            InsnKind::Jump { target: Some(target) } if code.contains(&target) => {
                targets.push(target)
            }
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Call { .. }
            | InsnKind::Return => break,
        }
        entry += INSN_WIDTH as u64;
    }

    (!targets.is_empty()).then_some(JumpTable { jump: jump.address, words: entry..entry, targets })
}

/// Read the table GCC emits for a `switch` of code that loads at a fixed
/// address: each word after the `b` to the default holds the address of a
/// case.
///
/// ```text
/// cmp    r3, 5              ; six cases
/// ldrls  pc, [pc, r3, lsl 2]
/// b      default
/// .word  case_0
/// .word  case_1
/// ```
///
/// Measured on the kernel of OpenWrt for ARM with Linux 5.15.167, 519 jumps
/// go this way, and their cases after a return read as functions.
fn read_address_table(
    memory: &Memory<'_>,
    code: &Range<u64>,
    earlier: &[Insn],
    jump: &Insn,
    order: ByteOrder,
) -> Option<JumpTable> {
    /// How far back the compare may be. GCC can move other work between.
    const LOOK_BACK: usize = 8;
    /// More cases than any `switch` a compiler turns into one table.
    const MOST_CASES: u64 = 1024;
    const PC_AHEAD: u64 = 8;

    if core_opcode(jump) != Some(Opcode::LDR) {
        return None;
    }
    let operands = |insn: &Insn| lifted(insn).map(|lifted| lifted.operands).unwrap_or_default();
    let index_register = match operands(jump).as_slice() {
        [
            PC_OPERAND,
            il::Operand::Memory {
                base: Some(il::Reg::ProgramCounter),
                offset: None,
                index: Some((index, 2)),
                update: il::Update::None,
            },
        ] => *index,
        _ => return None,
    };

    // `cmp rI, n` bounds the case number, so there are n + 1 cases.
    let compare = earlier
        .iter()
        .rev()
        .take(LOOK_BACK)
        .filter(|insn| core_opcode(insn) == Some(Opcode::CMP))
        .map(operands)
        .find(|compared| compared.first() == Some(&il::Operand::Reg(index_register)))?;
    let [_, il::Operand::Const(last_case)] = compare.as_slice() else { return None };
    let cases = last_case.checked_add(1).filter(|&cases| cases <= MOST_CASES)?;

    let table = jump.address.checked_add(PC_AHEAD)?;
    let words = table..table.checked_add(cases * WORD_WIDTH as u64)?;
    let targets = words
        .clone()
        .step_by(WORD_WIDTH)
        .map(|word| {
            let bytes = memory.bytes(word, WORD_WIDTH)?.first_chunk::<WORD_WIDTH>()?;
            let target = u64::from(order.read_word(*bytes));
            let is_case = code.contains(&target)
                && !words.contains(&target)
                && target.is_multiple_of(INSN_WIDTH as u64);
            is_case.then_some(target)
        })
        .collect::<Option<Vec<u64>>>()?;
    Some(JumpTable { jump: jump.address, words, targets })
}

/// Read the compressed table GCC emits for a `switch`: each case is a byte,
/// or a halfword, that says how many words past the jump it starts.
///
/// ```text
/// ldr    ip, [pc, imm]     ; the table, from here
/// add    ip, pc, ip
/// cmp    r3, 3             ; four cases
/// bhi    default
/// ldrb   r3, [ip, r3]
/// add    pc, pc, r3, lsl 2
/// ```
///
/// Measured on Lua built by GCC for ARM, `luaK_storevar` jumps this way, and
/// its cases after the first return read as functions of their own. At -Os,
/// ARMv7 code makes the address with `movw ip, imm`, and with `movt` where
/// the table is far, as `LoadFunction` of Lua does, and a table of signed
/// entries, read by `ldrsb`, holds cases before the jump, as in `gz_open`
/// of zlib. Code that loads at a fixed address makes the address whole, with
/// `ldr` or `movw` and `movt` and no `add`, as the kernel does.
fn read_offset_table(
    memory: &Memory<'_>,
    code: &Range<u64>,
    earlier: &[Insn],
    jump: &Insn,
    order: ByteOrder,
) -> Option<JumpTable> {
    const LOOK_BACK: usize = 16;
    /// How far back the table's address may be made. A `switch` in a loop
    /// has it made once, before the loop: Lua's `sweeplist` for ARM makes it
    /// 24 instructions before the jump.
    const TABLE_LOOK_BACK: usize = 128;
    const PC_AHEAD: u64 = 8;

    let is_jump = match jump.kind {
        InsnKind::Jump { target: None } | InsnKind::Branch { target: None } => true,
        InsnKind::Normal
        | InsnKind::Unknown
        | InsnKind::Jump { .. }
        | InsnKind::Branch { .. }
        | InsnKind::Call { .. }
        | InsnKind::Return => false,
    };
    if core_opcode(jump) != Some(Opcode::ADD) || !is_jump {
        return None;
    }
    let operands = |insn: &Insn| lifted(insn).map(|lifted| lifted.operands).unwrap_or_default();
    // `add pc, pc, rX, lsl #2`.
    let offset_register = match operands(jump).as_slice() {
        [
            PC_OPERAND,
            PC_OPERAND,
            il::Operand::Shifted { reg, shift: il::Shift::Left, amount: 2 },
        ] => *reg,
        _ => return None,
    };

    let window = || earlier.iter().rev().take(LOOK_BACK);
    // A compare names `r0` first but writes nothing, so it is no write.
    let writes = |insn: &Insn, register: il::Reg| {
        writes_first_operand(insn) && operands(insn).first() == Some(&il::Operand::Reg(register))
    };
    let last_write = |register: il::Reg| window().find(|insn| writes(insn, register));

    // `ldrb rX, [rB, rI]`: one entry of the table.
    let load = last_write(offset_register)?;
    let (width, extension) = match core_opcode(load)? {
        Opcode::LDRB => (1, il::Extension::Zero),
        Opcode::LDRH => (2, il::Extension::Zero),
        Opcode::LDRSB => (1, il::Extension::Sign),
        Opcode::LDRSH => (2, il::Extension::Sign),
        _ => return None,
    };
    let (table_register, index_register) = match operands(load).as_slice() {
        [
            _,
            il::Operand::Memory {
                base: Some(base),
                offset: None,
                index: Some((index, 0)),
                update: il::Update::None,
            },
        ] => (*base, *index),
        _ => return None,
    };
    // A load of a halfword takes no scaled index, so the case number is
    // doubled first: `add r3, r3, r3`.
    let doubled = earlier
        .iter()
        .rev()
        .skip_while(|insn| insn.address >= load.address)
        .take(LOOK_BACK)
        .find(|insn| writes(insn, index_register))
        .filter(|insn| width == 2 && core_opcode(insn) == Some(Opcode::ADD))
        .and_then(|insn| match operands(insn).as_slice() {
            [_, il::Operand::Reg(first), il::Operand::Reg(second)] if first == second => {
                Some(*first)
            }
            _ => None,
        });
    let index_register = doubled.unwrap_or(index_register);

    // The table's address: `ldr rB, [pc, imm]` then `add rB, pc, rB`.
    // It is made before the load, which can write the same register, as
    // `ldrb lr, [lr, r1]` in Lua's `intarith` for ARM does.
    let last_write_before = |register: il::Reg, address: u64| {
        earlier
            .iter()
            .rev()
            .skip_while(move |insn| insn.address >= address)
            .take(TABLE_LOOK_BACK)
            .find(|insn| writes(insn, register))
    };
    let mut table_register = table_register;
    // A path between the two that does not reach the load can use the
    // register for a value of its own, as `mov r10, 12` in `LoadFunction`
    // of Lua does, so a write that a return or a jump cuts off from the
    // load gives way to an earlier `add rB, pc, rB`.
    let adds_pc = |insn: &Insn, register: il::Reg| {
        let register = il::Operand::Reg(register);
        core_opcode(insn) == Some(Opcode::ADD)
            && operands(insn).as_slice() == [register, PC_OPERAND, register]
    };
    let block_start = earlier
        .iter()
        .rev()
        .skip_while(|insn| insn.address >= load.address)
        .find(|insn| insn.kind.ends_flow())
        .map_or(0, |end| end.address);
    let mut add = earlier
        .iter()
        .rev()
        .skip_while(|insn| insn.address >= load.address)
        .take(TABLE_LOOK_BACK)
        .filter(|insn| writes(insn, table_register))
        .find(|insn| insn.address > block_start || adds_pc(insn, table_register))
        .or_else(|| last_write_before(table_register, load.address))?;
    // GCC can keep the address in a stack slot, as zlib's `inflateBack`
    // for ARM does: `str r3, [sp, 0x10]` after the `add`, and
    // `ldr r3, [sp, 0x10]` before the load.
    if let Some(slot) = stack_slot(add).filter(|_| is_plain(add, Opcode::LDR)) {
        let spill = earlier
            .iter()
            .rev()
            .skip_while(|insn| insn.address >= add.address)
            .take(TABLE_LOOK_BACK)
            .find(|insn| is_plain(insn, Opcode::STR) && stack_slot(insn) == Some(slot))?;
        let [il::Operand::Reg(spilled), ..] = operands(spill)[..] else { return None };
        table_register = spilled;
        add = last_write_before(table_register, spill.address)?;
    }
    // Code that loads at a fixed address keeps the address of the table
    // whole, with no `add`.
    let (origin, made_before) = match adds_pc(add, table_register) {
        true => (add.address + PC_AHEAD, add.address),
        false => (0, add.address + INSN_WIDTH as u64),
    };
    // The writes of the register before that, from the last.
    let mut makers = earlier
        .iter()
        .rev()
        .skip_while(|insn| insn.address >= made_before)
        .take(LOOK_BACK)
        .filter(|insn| writes(insn, table_register));
    let last = makers.next()?;
    let half = |insn: &Insn, opcode: Opcode| match operands(insn).as_slice() {
        [_, il::Operand::Const(half @ 0..=0xffff)] if is_plain(insn, opcode) => Some(*half as u32),
        _ => None,
    };
    let distance = match operands(last).as_slice() {
        [
            _,
            il::Operand::Memory {
                base: Some(il::Reg::ProgramCounter),
                offset: Some(offset),
                index: None,
                update: il::Update::None,
            },
        ] => {
            let pool = last.address.checked_add(PC_AHEAD)?.checked_add_signed(*offset)?;
            let word = memory.bytes(pool, INSN_WIDTH)?;
            order.read_word([word[0], word[1], word[2], word[3]])
        }
        _ => match half(last, Opcode::MOVT) {
            Some(high) => high << 16 | half(makers.next()?, Opcode::MOV)?,
            None => half(last, Opcode::MOV)?,
        },
    };
    let table = origin.wrapping_add(u64::from(distance)) & 0xffff_ffff;

    // `cmp rI, n` bounds the case number, so there are n + 1 cases.
    let compare = window()
        .filter(|insn| core_opcode(insn) == Some(Opcode::CMP))
        .map(operands)
        .find(|compared| compared.first() == Some(&il::Operand::Reg(index_register)))?;
    let [_, il::Operand::Const(last_case)] = compare.as_slice() else { return None };
    let last_case = *last_case;
    let cases = usize::try_from(last_case).ok()?.checked_add(1).filter(|&cases| cases <= 1024)?;

    let base = jump.address + PC_AHEAD;
    let mut targets = Vec::with_capacity(cases);
    for case in 0..cases {
        let bytes = memory.bytes(table + (case * width) as u64, width)?;
        let raw = match width {
            1 => u16::from(bytes[0]),
            _ => order.read_halfword([bytes[0], bytes[1]]),
        };
        let entry = match (extension, width) {
            (il::Extension::Zero, _) => i64::from(raw),
            (il::Extension::Sign, 1) => i64::from(raw as u8 as i8),
            (il::Extension::Sign, _) => i64::from(raw as i16),
        };
        let target = base.checked_add_signed(entry * INSN_WIDTH as i64)?;
        if !code.contains(&target) {
            return None;
        }
        targets.push(target);
    }
    let words = table..table + (cases * width) as u64;
    Some(JumpTable { jump: jump.address, words, targets })
}

/// The offset from `sp` of the word that `insn` loads or stores, as
/// `ldr r3, [sp, 0x10]`, with no index and no write back.
fn stack_slot(insn: &Insn) -> Option<i64> {
    match lifted(insn)?.operands.as_slice() {
        [
            il::Operand::Reg(_),
            il::Operand::Memory {
                base: Some(il::Reg::Stack),
                offset,
                index: None,
                update: il::Update::None,
            },
        ] => Some(offset.unwrap_or(0)),
        _ => None,
    }
}

/// How `pc` reads in one instruction set, and the byte order of the words
/// a load from `[pc, imm]` reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcModel {
    /// How far past an instruction `pc` reads.
    ahead: u64,
    /// Whether a load from `[pc, imm]` rounds `pc` down to a word first.
    aligns_literal_loads: Alignment,
    /// The byte order of the data, big endian in BE8.
    data: ByteOrder,
}

/// Whether an address rounds down to a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alignment {
    AsIs,
    ToWord,
}

impl PcModel {
    /// A32: `pc` reads two instructions, 8 bytes, ahead.
    pub const A32: Self =
        Self { ahead: 8, aligns_literal_loads: Alignment::AsIs, data: ByteOrder::Little };
    /// T32: `pc` reads 4 bytes ahead, and a literal load rounds it down to a
    /// word.
    pub const T32: Self =
        Self { ahead: 4, aligns_literal_loads: Alignment::ToWord, data: ByteOrder::Little };

    /// This model, with its data in `order`.
    pub const fn with_data(self, order: ByteOrder) -> Self {
        Self { data: order, ..self }
    }

    /// The word of data `bytes` holds.
    pub(super) fn read_word(self, bytes: &[u8]) -> Option<u32> {
        Some(self.data.read_word(bytes.get(..4)?.try_into().ok()?))
    }

    /// What `pc` reads in the instruction at `address`.
    pub(super) fn of(self, address: u64) -> u64 {
        address.wrapping_add(self.ahead)
    }

    /// What `pc` reads in a load from `[pc, imm]` at `address`.
    pub(super) fn of_literal_load(self, address: u64) -> u64 {
        match self.aligns_literal_loads {
            Alignment::AsIs => self.of(address),
            Alignment::ToWord => self.of(address) & !3,
        }
    }
}

/// Whether `body` opens with the check of its stack that Go puts first in
/// each function that makes a frame:
///
/// ```text
/// ldr rX, [r10, 8]   ; the stack bound of the goroutine, which r10 holds
/// cmp sp, rX
/// ```
///
/// Go makes the frame after the check, and pads between its functions with
/// zero words, which a pool can hold too: so without it, a function after
/// a return and its padding read as more of the one before.
pub fn is_go_stack_check(body: &[Insn]) -> bool {
    /// Go keeps the current goroutine in r10.
    const GOROUTINE: il::Reg = il::Reg::General(10);
    /// The offset of the stack bound in a goroutine.
    const STACK_GUARD: i64 = 8;
    let [load, compare, ..] = body else { return false };
    // The opcodes are cheap to read, and rule out almost every word before
    // the lift reads the operands.
    if !is_plain(load, Opcode::LDR) || core_opcode(compare) != Some(Opcode::CMP) {
        return false;
    }
    let operands = |insn: &Insn| lifted(insn).map(|lifted| lifted.operands).unwrap_or_default();
    let bound = match operands(load).as_slice() {
        [
            il::Operand::Reg(bound),
            il::Operand::Memory {
                base: Some(GOROUTINE),
                offset: Some(STACK_GUARD),
                index: None,
                update: il::Update::None,
            },
        ] => *bound,
        _ => return false,
    };
    operands(compare).as_slice() == [il::Operand::Reg(il::Reg::Stack), il::Operand::Reg(bound)]
}

/// Whether `body` opens with LLD's range extension thunk, a function by
/// itself:
///
/// ```text
/// movw ip, lo
/// movt ip, hi
/// add  ip, pc         ; A32 writes `add ip, ip, pc`
/// bx   ip
/// ```
///
/// A thunk that nothing in this build calls still starts there, and a run of
/// them otherwise reads as one function. A library that mixes A32 and
/// Thumb-2 holds both kinds.
pub fn is_long_thunk(body: &[Insn]) -> bool {
    long_thunk_halves(body).is_some()
}

/// The two halves a long thunk moves into `ip`: `movw ip, #low`, `movt ip,
/// #high`, `add ip, pc` or `add ip, ip, pc`, then `bx ip`.
fn long_thunk_halves(body: &[Insn]) -> Option<(u64, u64)> {
    const IP: il::Operand = il::Operand::Reg(il::Reg::General(12));
    let [movw, movt, add, bx, ..] = body else { return None };
    let operands = |insn: &Insn| lifted(insn).map(|lifted| lifted.operands).unwrap_or_default();
    let shape = is_plain(movw, Opcode::MOV)
        && is_plain(movt, Opcode::MOVT)
        && is_plain(add, Opcode::ADD)
        && is_plain(bx, Opcode::BX)
        && matches!(operands(add).as_slice(), [IP, PC_OPERAND] | [IP, IP, PC_OPERAND])
        && operands(bx).as_slice() == [IP];
    if !shape {
        return None;
    }
    match (operands(movw).as_slice(), operands(movt).as_slice()) {
        ([IP, il::Operand::Const(low)], [IP, il::Operand::Const(high)]) => Some((*low, *high)),
        _ => None,
    }
}

fn long_thunk_target(body: &[Insn], pc: PcModel) -> Option<u64> {
    let (low, high) = long_thunk_halves(body)?;
    let distance = (high << 16 | low) as u32;
    let pc = pc.of(body[2].address) as u32;
    Some(u64::from(pc.wrapping_add(distance) & !1))
}

/// The calls of `insns`, the tail calls, and the jump of a range extension
/// thunk to where it formed. See [`super::Recovery::call_targets`].
pub fn call_targets_through_thunks(
    insns: &[Insn],
    pc: PcModel,
) -> Vec<(usize, Option<super::CallTarget>)> {
    insns
        .iter()
        .enumerate()
        .filter_map(|(index, insn)| match insn.kind {
            InsnKind::Call { target } => Some((index, target.map(super::CallTarget::Address))),
            InsnKind::Jump { target: Some(target) } if super::leaves(insns, target) => {
                Some((index, Some(super::CallTarget::Address(target))))
            }
            InsnKind::Jump { target: None } if index >= 3 => {
                long_thunk_target(&insns[index - 3..], pc)
                    .map(|target| (index, Some(super::CallTarget::Address(target))))
            }
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Return => None,
        })
        .collect()
}

/// The addresses of the pool words `insns` load, where `pc` reads as `pc` says.
pub(super) fn pool_words_loaded(insns: &[Insn], pc: PcModel) -> Vec<u64> {
    pool_loads(insns, pc).into_iter().map(|(_, word)| word).collect()
}

/// Each instruction of `insns` that loads from a literal pool, as its
/// address and the address of a word it loads.
pub fn pool_loads(insns: &[Insn], pc: PcModel) -> Vec<(u64, u64)> {
    let mut loads = Vec::new();
    // The registers an `adr` set to an address in the pool. GCC for Thumb-2
    // loads a double with `adr r3, pool` then `ldrd r2, r3, [r3]`, as
    // SQLite's `fts3auxBestIndexMethod` does.
    let mut held: Vec<(il::Reg, u64)> = Vec::new();
    // A pool word can decode as a load from a pool too: in an ARM kernel,
    // the address 0xc0cf96d0 reads as `ldrdgt r9, [pc]`, and it made pool
    // words of the first instructions of the next function.
    let mut pool: BTreeSet<u64> = BTreeSet::new();
    for insn in insns {
        if pool.contains(&insn.address) {
            continue;
        }
        let is_load = matches!(
            decoded(insn),
            Some(
                Decoded::Core { opcode: Opcode::LDR | Opcode::LDRD, .. }
                    | Decoded::Vfp { vfp: Vfp::Load, .. }
            )
        );
        // Most instructions neither form nor load an address, and where no
        // register holds one, they change nothing here: skip their lift.
        let forms_address = matches!(core_opcode(insn), Some(Opcode::ADR | Opcode::SUB));
        if held.is_empty() && !is_load && !forms_address {
            continue;
        }
        let lifted = lifted(insn);
        let operands = lifted.as_ref().map(|lifted| lifted.operands.as_slice()).unwrap_or_default();
        let adr = match (core_opcode(insn), operands) {
            (Some(Opcode::ADR), [il::Operand::Reg(register), .., il::Operand::Const(distance)]) => {
                Some((*register, pc.of_literal_load(insn.address).wrapping_add(*distance)))
            }
            (
                Some(Opcode::SUB),
                [
                    il::Operand::Reg(register),
                    il::Operand::Reg(il::Reg::ProgramCounter),
                    il::Operand::Const(distance),
                ],
            ) => Some((*register, pc.of_literal_load(insn.address).wrapping_sub(*distance))),
            _ => None,
        };
        let from_held = operands.iter().rev().find_map(|operand| match operand {
            il::Operand::Memory { base: Some(base), offset, index: None, .. } => held
                .iter()
                .find(|(register, _)| register == base)
                .map(|&(_, address)| address.wrapping_add(offset.unwrap_or(0) as u64)),
            il::Operand::Reg(_)
            | il::Operand::Zero
            | il::Operand::Const(_)
            | il::Operand::Shifted { .. }
            | il::Operand::Memory { .. }
            | il::Operand::Target(_)
            | il::Operand::RegisterList(_)
            | il::Operand::Other => None,
        });
        // Whatever an instruction writes no longer holds the address, and
        // past a branch the path that set it may not be the one taken.
        match operands.first() {
            _ if insn.kind != InsnKind::Normal => held.clear(),
            Some(il::Operand::Reg(written)) => held.retain(|(register, _)| register != written),
            _ => {}
        }
        if let Some(adr) = adr {
            held.push(adr);
        }
        let Some(lifted) = lifted.filter(|_| is_load) else { continue };
        // `ldr` and a `vldr` of a single read one word, and `ldrd` and a
        // `vldr` of a double two.
        let count = match decoded(insn) {
            Some(Decoded::Core { opcode: Opcode::LDRD, .. }) => 2,
            Some(Decoded::Vfp { .. }) => {
                let width = lifted.memory.and_then(|access| access.width);
                if width == Some(il::Width::Bits64) { 2 } else { 1 }
            }
            _ => 1,
        };
        let from_pc = lifted.operands.iter().rev().find_map(|operand| match operand {
            il::Operand::Memory {
                base: Some(il::Reg::ProgramCounter),
                offset: Some(offset),
                index: None,
                ..
            } => Some(pc.of_literal_load(insn.address).wrapping_add(*offset as u64)),
            il::Operand::Reg(_)
            | il::Operand::Zero
            | il::Operand::Const(_)
            | il::Operand::Shifted { .. }
            | il::Operand::Memory { .. }
            | il::Operand::Target(_)
            | il::Operand::RegisterList(_)
            | il::Operand::Other => None,
        });
        let Some(first) = from_pc.or(from_held) else { continue };
        for word in (0..count).map(|word| first.wrapping_add(word * WORD_WIDTH as u64)) {
            pool.insert(word);
            loads.push((insn.address, word));
        }
    }
    loads
}

/// What reading a function for its pool words found.
pub struct PoolWords {
    /// See `Arch::constant_kinds` of `hereticus-arch`.
    pub kinds: Vec<ConstantKind>,
    /// The addresses inside the image the function forms or loads whole.
    pub(super) addresses: Vec<u64>,
    /// The address each instruction forms or reads, where one does.
    pub formed: Vec<Option<u64>>,
    /// The pool words the function adds to a base, as PIC code adds one to
    /// `pc`: each holds a distance, not an address.
    pub(super) distances: BTreeSet<u64>,
}

/// Read `body` for the pool words that make addresses. See
/// `Arm32::constant_kinds` of `hereticus-arch`.
pub fn track_pool_words(
    code: &[u8],
    body: &[Insn],
    space: &AddressSpace,
    pc_model: PcModel,
) -> PoolWords {
    let mut kinds = vec![ConstantKind::Value; body.len()];
    let mut formed = vec![None; body.len()];
    let mut addresses = Vec::new();
    // Pool words whose value lies in the image, by where they sit, with
    // the load of each. PIC code adds such a word to `pc`, and then the
    // value is only a distance.
    let mut whole: Vec<(u64, u64, usize)> = Vec::new();
    let mut distances: BTreeSet<u64> = BTreeSet::new();
    let Some(start) = body.first().map(|insn| insn.address) else {
        return PoolWords { kinds, addresses, formed, distances };
    };

    // Registers holding a pool word: where the word sits, and its value.
    let mut literal: Vec<(il::Reg, u64, u32)> = Vec::new();
    // Registers holding an address built from `pc` and a pool word.
    let mut relative: Vec<(il::Reg, u64)> = Vec::new();
    // Registers holding a value built by `movw` and `movt`, with where the
    // two are. LLD's range extension thunks for T32 add such a value to `pc`:
    // `movw ip, lo; movt ip, hi; add ip, pc; bx ip`.
    let mut halves: Vec<(il::Reg, [usize; 2], u32)> = Vec::new();

    let word_at = |pool: u64| -> Option<u32> {
        let offset = usize::try_from(pool.checked_sub(start)?).ok()?;
        pc_model.read_word(code.get(offset..offset.checked_add(WORD_WIDTH)?)?)
    };

    for (index, insn) in body.iter().enumerate() {
        let opcode = core_opcode(insn);
        let Some(lifted) = lifted(insn) else { continue };
        let [il::Operand::Reg(destination), rest @ ..] = lifted.operands.as_slice() else {
            continue;
        };
        let destination = *destination;
        if rest.is_empty() {
            continue;
        }
        let pc = pc_model.of(insn.address);

        // `movw rX, lo` then `movt rX, hi`: a 32-bit value in two halves.
        // Any other write ends it, but for the `add rX, pc` that uses it.
        let builds_halves = matches!(opcode, Some(Opcode::MOV | Opcode::MOVT));
        // T32 writes `add rX, pc`, and A32 `add rX, rX, pc`.
        let adds_pc = opcode == Some(Opcode::ADD)
            && (rest == [PC_OPERAND] || rest == [il::Operand::Reg(destination), PC_OPERAND]);
        if writes_first_operand(insn) && !builds_halves && !adds_pc {
            halves.retain(|(held, ..)| *held != destination);
        }
        match (opcode, rest) {
            (Some(Opcode::MOV), [source]) => {
                halves.retain(|(held, ..)| *held != destination);
                if let il::Operand::Const(low @ 0..=0xffff) = source {
                    halves.push((destination, [index, index], *low as u32));
                }
            }
            (Some(Opcode::MOVT), _) => {
                let high = match rest {
                    [il::Operand::Const(high @ 0..=0xffff)] => Some(*high),
                    _ => None,
                };
                match (high, halves.iter_mut().find(|(held, ..)| *held == destination)) {
                    (Some(high), Some((_, at, value))) => {
                        at[1] = index;
                        *value = (*value & 0xffff) | ((high as u32) << 16);
                        // Code that is not PIC builds an address whole, as
                        // Cortex-M firmware does for its globals. A value in
                        // the image is one, as a word in a pool is.
                        if at[0] != at[1] && space.contains(u64::from(*value)) {
                            addresses.push(u64::from(*value));
                            formed[index] = Some(u64::from(*value));
                            for at in *at {
                                kinds[at] = ConstantKind::Address;
                            }
                        }
                    }
                    _ => halves.retain(|(held, ..)| *held != destination),
                }
                continue;
            }
            // `add rX, pc` of a value in both halves forms an address.
            (Some(Opcode::ADD), _) if adds_pc => {
                let whole =
                    halves.iter().find(|(held, at, _)| *held == destination && at[0] != at[1]);
                if let Some(&(_, at, value)) = whole {
                    let address = pc.wrapping_add(i64::from(value as i32) as u64) & 0xffff_ffff;
                    if space.contains_formed(address) {
                        addresses.push(address);
                        formed[index] = Some(address);
                        for at in at {
                            kinds[at] = ConstantKind::Address;
                        }
                    }
                    halves.retain(|(held, ..)| *held != destination);
                    forget(&mut literal, &mut relative, destination);
                    relative.push((destination, address));
                    continue;
                }
            }
            _ => {}
        }
        let literal_of = |register: il::Reg| {
            literal
                .iter()
                .find(|(held, ..)| *held == register)
                .map(|&(_, pool, value)| (pool, value))
        };
        let base_of = |register: il::Reg| match register {
            il::Reg::ProgramCounter => Some(pc),
            il::Reg::General(_) | il::Reg::Vector(_) | il::Reg::Stack | il::Reg::Flags => {
                relative.iter().find(|(held, _)| *held == register).map(|&(_, at)| at)
            }
        };
        // The address a base and a pool word form, when it lies in the
        // image, marks the word as a stored address.
        let mut join = |base: u64, (pool, value): (u64, u32)| {
            let address = base.wrapping_add(i64::from(value as i32) as u64);
            distances.insert(pool);
            if space.contains_formed(address) {
                addresses.push(address);
                formed[index] = Some(address);
                if let Ok(index) = body.binary_search_by_key(&pool, |insn| insn.address) {
                    kinds[index] = ConstantKind::StoredAddress;
                }
            }
            address
        };

        // The two registers an `add` reads: T32 writes `add rX, rY` for
        // `add rX, rX, rY`.
        let sources = match (opcode, rest) {
            (Some(Opcode::ADD), [il::Operand::Reg(right)]) => Some((destination, *right)),
            (Some(Opcode::ADD), [il::Operand::Reg(left), il::Operand::Reg(right)]) => {
                Some((*left, *right))
            }
            _ => None,
        };
        // A plain access: through a base, plus a constant or a register.
        let reference = match (opcode, rest) {
            (
                Some(Opcode::LDR),
                [
                    il::Operand::Memory {
                        base: Some(base),
                        offset,
                        index,
                        update: il::Update::None,
                    },
                ],
            ) => match (offset, index) {
                (Some(offset), None) => Some((*base, Ok(*offset))),
                (None, Some((index, 0))) => Some((*base, Err(*index))),
                _ => None,
            },
            _ => None,
        };
        match (opcode, rest, reference, sources) {
            // `ldr rX, [pc, imm]`: load a pool word.
            (Some(Opcode::LDR), _, Some((il::Reg::ProgramCounter, Ok(offset))), _) => {
                let pool = pc_model.of_literal_load(insn.address).wrapping_add(offset as u64);
                forget(&mut literal, &mut relative, destination);
                if let Some(value) = word_at(pool) {
                    if space.contains(u64::from(value)) {
                        whole.push((pool, u64::from(value), index));
                    }
                    literal.push((destination, pool, value));
                }
                continue;
            }
            // `mov rY, rX`: a copy holds what its source holds. GCC
            // copies the address of the global offset table so before it
            // reads a slot through it.
            (Some(Opcode::MOV), [il::Operand::Reg(source)], ..) => {
                let copied_address =
                    base_of(*source).filter(|_| *source != il::Reg::ProgramCounter);
                let copied_word = literal_of(*source);
                forget(&mut literal, &mut relative, destination);
                if let Some(address) = copied_address {
                    relative.push((destination, address));
                }
                if let Some((pool, value)) = copied_word {
                    literal.push((destination, pool, value));
                }
                continue;
            }
            // `ldr rY, [base, rX]`: read at a distance from a base.
            (Some(Opcode::LDR), _, Some((base, Err(index))), _) => {
                if let (Some(base), Some(word)) = (base_of(base), literal_of(index)) {
                    join(base, word);
                }
            }
            // `add rY, base, rX`, either order: build an address.
            (Some(Opcode::ADD), _, _, Some((left, right))) => {
                let joined =
                    match (base_of(left), literal_of(right), base_of(right), literal_of(left)) {
                        (Some(base), Some(word), ..) | (.., Some(base), Some(word)) => {
                            Some((base, word))
                        }
                        _ => None,
                    };
                if let Some((base, word)) = joined {
                    let address = join(base, word);
                    forget(&mut literal, &mut relative, destination);
                    relative.push((destination, address));
                    continue;
                }
            }
            _ => {}
        }

        if writes_first_operand(insn) {
            forget(&mut literal, &mut relative, destination);
        }
    }

    let stored: Vec<(u64, u64, usize)> =
        whole.into_iter().filter(|(pool, ..)| !distances.contains(pool)).collect();
    // In an image linked high, a pool word that holds an address in the image
    // is that address, and so is the load of it. Cortex-M firmware loads its
    // globals this way. In a PIC library linked at zero, such a word is more
    // likely a number.
    if space.starts_high() {
        for &(pool, value, load) in &stored {
            if let Ok(index) = body.binary_search_by_key(&pool, |insn| insn.address) {
                kinds[index] = ConstantKind::StoredAddress;
            }
            formed[load] = Some(value);
        }
    }
    addresses.extend(stored.into_iter().map(|(_, value, _)| value));
    PoolWords { kinds, addresses, formed, distances }
}

/// Stop following a register the instruction writes.
fn forget(
    literal: &mut Vec<(il::Reg, u64, u32)>,
    relative: &mut Vec<(il::Reg, u64)>,
    register: il::Reg,
) {
    literal.retain(|(held, ..)| *held != register);
    relative.retain(|(held, _)| *held != register);
}

/// Report whether `insn` writes its first operand. Stores, compares and
/// branches read it.
fn writes_first_operand(insn: &Insn) -> bool {
    !matches!(
        core_opcode(insn),
        Some(
            Opcode::STR
                | Opcode::STRB
                | Opcode::STRH
                | Opcode::STRD
                | Opcode::PUSH
                | Opcode::STM(true, false, ..)
                | Opcode::STM(false, true, ..)
                | Opcode::CMP
                | Opcode::CMN
                | Opcode::TST
                | Opcode::TEQ
                | Opcode::B
                | Opcode::BL
                | Opcode::BX
                | Opcode::BLX
        )
    )
}

#[cfg(test)]
mod go_tests {
    use super::*;
    use crate::arch::decode_all;

    /// Go checks its stack first: `ldr r1, [r10, 8]` and `cmp sp, r1`.
    #[rstest::rstest]
    #[case::go(0xe59a_1008, 0xe15d_0001, true)]
    #[case::another_base(0xe59b_1008, 0xe15d_0001, false)] // ldr r1, [r11, 8]
    #[case::another_offset(0xe59a_100c, 0xe15d_0001, false)] // ldr r1, [r10, 12]
    #[case::another_compare(0xe59a_1008, 0xe150_0001, false)] // cmp r0, r1
    fn the_go_stack_check_opens_a_function(
        #[case] load: u32,
        #[case] compare: u32,
        #[case] opens: bool,
    ) {
        let code: Vec<u8> = [load, compare].iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x1000);
        assert_eq!(Arm32.is_function_entry(&insns), opens);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::arch::decode_all;
    use hereticus_il::arch::DecodeError;

    /// Decode one instruction from raw bytes at address 0.
    fn decode_one(bytes: [u8; 4]) -> Insn {
        Arm32.decode(&bytes, 0, 0).expect("bytes must decode")
    }

    #[test]
    fn a_pop_of_pc_pops_the_return_address() {
        use hereticus_il::arch::thumb::Thumb2;
        let a32 = |word: u32| decode_one(word.to_le_bytes());
        // pop {r4, pc}, and pop {pc}, which lifts as the register alone.
        assert!(Arm32.pops_return_address(&a32(0xe8bd_8010)));
        assert!(Arm32.pops_return_address(&a32(0xe49d_f004)));
        // bx lr, and pop {r4}.
        assert!(!Arm32.pops_return_address(&a32(0xe12f_ff1e)));
        assert!(!Arm32.pops_return_address(&a32(0xe8bd_0010)));
        let t16 = |half: u16| Thumb2.decode(&half.to_le_bytes(), 0, 0).expect("decodes");
        // pop {r4, pc}, and bx lr.
        assert!(Thumb2.pops_return_address(&t16(0xbd10)));
        assert!(!Thumb2.pops_return_address(&t16(0x4770)));
    }

    /// Encodings from `llvm-mc --triple=armv7a --show-encoding`.
    mod words {
        pub const PUSH_R4_LR: [u8; 4] = [0x10, 0x40, 0x2d, 0xe9];
        pub const ADDEQ_R0: [u8; 4] = [0x01, 0x00, 0x80, 0x02];
    }

    /// In BE8, LLD writes the padding after a pool big endian, as the pool.
    #[test]
    fn be8_pads_with_a_big_endian_nop_too() {
        use hereticus_il::arch::arm32::ARM32_BE8;
        let insn = ARM32_BE8.decode(&NOP_BYTES_BIG, 0, 0x1000).expect("bytes must decode");
        assert!(ARM32_BE8.is_padding(&insn));
        assert!(!Arm32.is_padding(&insn), "little endian, these bytes are work");
        let code = [&words::PUSH_R4_LR[..], &NOP_BYTES_BIG].concat();
        assert_eq!(ARM32_BE8.trim_padding(&code), &code[..4]);
        assert_eq!(Arm32.trim_padding(&code), &code[..]);
    }

    /// A pool word of BE8 is big endian, so the address it holds reads so.
    #[test]
    fn a_pool_word_of_be8_reads_big_endian() {
        use hereticus_il::arch::arm32::ARM32_BE8;
        let pool = PcModel::A32.with_data(ByteOrder::Big);
        assert_eq!(pool.read_word(&[0x00, 0x01, 0x02, 0x03]), Some(0x0001_0203));
        assert_eq!(PcModel::A32.read_word(&[0x00, 0x01, 0x02, 0x03]), Some(0x0302_0100));
        assert_eq!(pool.read_word(&[0x00]), None, "cut short");
        assert_eq!(ARM32_BE8.data_order(), ByteOrder::Big);
    }

    #[test]
    fn mov_r0_r0_is_padding_as_a_core_before_armv6k_pads() {
        let filler = decode_one(0xe1a0_0000u32.to_le_bytes());
        assert_eq!(filler.to_string(), "mov r0, r0");
        assert!(Arm32.is_padding(&filler));
        let copy = decode_one(0xe1a0_0001u32.to_le_bytes());
        assert!(!Arm32.is_padding(&copy), "mov r0, r1 does work");
    }

    #[test]
    fn an_a32_thunk_is_an_entry_and_names_where_it_jumps() {
        // movw ip, 0xb3b; movt ip, 0xffff; add ip, ip, pc; bx ip
        let words = [0xe300_cb3bu32, 0xe34f_cfff, 0xe08c_c00f, 0xe12f_ff1c];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = decode_all(&Arm32, &code, 0x2f6c8);
        assert!(Arm32.is_function_entry(&insns));
        // `pc` at the `add` is 0x2f6d0 + 8, and 0xffff_0b3b, without the
        // T32 bit, takes it back before the thunk.
        let target = 0x2f6d8u32.wrapping_add(0xffff_0b3b) & !1;
        assert_eq!(
            Arm32.call_targets(&insns),
            [(3, Some(crate::arch::CallTarget::Address(u64::from(target))))]
        );
    }

    #[test]
    fn an_undefined_neon_load_stays_unknown() {
        let insn = decode_one(0xf420_0b0fu32.to_le_bytes());
        assert_eq!(
            (hereticus_il::arch::printed_name(&insn).as_str(), insn.kind),
            (UNKNOWN_TEXT, InsnKind::Unknown)
        );
        assert!(!Arm32.is_unread_extension(&insn));
    }

    #[test]
    fn undefined_neon_data_processing_stays_opaque_but_is_code() {
        // `vadd.i32` of an odd `q` register.
        let insn = decode_one(0xf260_1844u32.to_le_bytes());
        assert_eq!(
            (hereticus_il::arch::printed_name(&insn).as_str(), insn.kind),
            (NEON_TEXT, InsnKind::Unknown)
        );
        assert_eq!(
            hereticus_il::arch::printed_operands(&insn),
            "0xf2601844",
            "the word keeps an edit visible"
        );
        assert!(Arm32.is_unread_extension(&insn));
    }

    /// `bx` through a register other than `lr` is a tail call. A write of the
    /// pc through a table is not.
    #[test]
    fn only_bx_is_a_tail_call() {
        assert!(Arm32.is_tail_call(&decode_one(0xe12f_ff13_u32.to_le_bytes())), "bx r3");
        assert!(!Arm32.is_tail_call(&decode_one(0xe12f_ff1e_u32.to_le_bytes())), "bx lr");
        assert!(!Arm32.is_tail_call(&decode_one(0xe08f_f100_u32.to_le_bytes())), "add pc");
    }

    /// Code with a `switch` table as GCC emits it, at address 0: `adr`,
    /// `ldr`, `add pc`, then the table, then the cases.
    fn switch_code(entries: &[i32]) -> Vec<u8> {
        let mut words = vec![
            0xe28f_1004_u32, // 0x00 adr r1, pc, 0x4: the table is at 0x0c
            0xe791_0100,     // 0x04 ldr r0, [r1, r0, lsl 2]
            0xe081_f000,     // 0x08 add pc, r1, r0
        ];
        words.extend(entries.iter().map(|&entry| entry as u32));
        words.extend([0xe3a0_0001, 0xe12f_ff1e, 0xe3a0_0002, 0xe12f_ff1e]); // mov r0, n; bx lr
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    fn tables_of(code: &[u8]) -> Vec<JumpTable> {
        let (insns, _) = crate::arch::decode_all(&Arm32, code, 0);
        let regions = [(0, code)];
        Arm32.jump_tables(&Memory::new(&regions), 0..code.len() as u64, &insns)
    }

    /// Each entry is an offset from the table, and the cases follow it.
    #[test]
    fn reads_a_switch_table() {
        // Two entries end at 0x14, where the first case starts.
        let code = switch_code(&[0x08, 0x10]);
        assert_eq!(
            tables_of(&code),
            [JumpTable { jump: 0x08, words: 0x0c..0x14, targets: vec![0x14, 0x1c] }]
        );
    }

    /// A case can lead back before the table, to a shared exit.
    #[test]
    fn a_case_can_lie_before_the_table() {
        // Three entries end at 0x18, and the second leads back to 0x00.
        let code = switch_code(&[0x0c, -0x0c, 0x10]);
        assert_eq!(tables_of(&code)[0].targets, [0x18, 0x00, 0x1c]);
    }

    /// An entry that points into the table, or past the code, ends it.
    #[test]
    fn an_entry_that_is_no_case_ends_the_table() {
        assert_eq!(tables_of(&switch_code(&[0x10, 0x04]))[0].targets, [0x1c]);
        assert_eq!(tables_of(&switch_code(&[0x10, 0x1000]))[0].targets, [0x1c]);
        assert_eq!(tables_of(&switch_code(&[0x11]))[..], [], "not on a whole word");
    }

    /// GCC's table is a run of `b` after `add pc, pc, rX, lsl 2`.
    #[test]
    fn reads_a_table_of_branches() {
        let words = [
            0xe353_0002_u32, // 0x00 cmp r3, 2
            0x908f_f103,     // 0x04 addls pc, pc, r3, lsl 2
            0xea00_0003,     // 0x08 b 0x1c: the default
            0xea00_0002,     // 0x0c b 0x1c
            0xea00_0002,     // 0x10 b 0x20
            0xea00_0002,     // 0x14 b 0x24
            0xe12f_ff1e,     // 0x18 bx lr
            0xe3a0_0000,     // 0x1c mov r0, 0
            0xe3a0_0001,     // 0x20 mov r0, 1
            0xe3a0_0002,     // 0x24 mov r0, 2
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let tables = tables_of(&code);
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].jump, 0x04);
        assert_eq!(tables[0].targets, [0x1c, 0x1c, 0x20, 0x24]);
        assert!(tables[0].words.is_empty(), "the table is code");
    }

    /// A `switch` whose table of addresses follows the jump, where the word
    /// of the last case is `last_case`.
    fn address_table_code(last_case: u32) -> Vec<u8> {
        [
            0xe353_0002_u32, // 0x00 cmp r3, 2
            0x979f_f103,     // 0x04 ldrls pc, [pc, r3, lsl 2]
            0xea00_0004,     // 0x08 b 0x20: the default
            0x0000_0018,     // 0x0c the table
            0x0000_0020,     // 0x10
            last_case,       // 0x14
            0xe3a0_0000,     // 0x18 mov r0, 0
            0xe12f_ff1e,     // 0x1c bx lr
            0xe3a0_0001,     // 0x20 mov r0, 1
            0xe12f_ff1e,     // 0x24 bx lr
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect()
    }

    #[test]
    fn reads_a_table_of_addresses() {
        let tables = tables_of(&address_table_code(0x18));
        assert_eq!(
            tables,
            [JumpTable { jump: 0x04, words: 0x0c..0x18, targets: vec![0x18, 0x20, 0x18] }]
        );
    }

    /// An image read at a wrong address has no such table: its words point
    /// past the code, between two instructions, or into the table.
    #[rstest::rstest]
    #[case::past_the_code(0x28)]
    #[case::between_instructions(0x1a)]
    #[case::into_the_table(0x10)]
    fn a_word_that_is_no_case_gives_no_table(#[case] last_case: u32) {
        assert_eq!(tables_of(&address_table_code(last_case)), []);
    }

    /// Code at a fixed address jumps through halfwords: `add r3, r3, r3`
    /// scales the case number, and `ldr` or `movw` gives the whole address of
    /// the table, at 0x24.
    #[rstest::rstest]
    #[case::from_the_pool(0xe59f_2014)]
    #[case::from_movw(0xe300_2024)]
    fn reads_a_table_of_halfwords_at_a_whole_address(#[case] make: u32) {
        let code: Vec<u8> = [
            0xe353_0002_u32, // 0x00 cmp r3, 2
            make,            // 0x04 r2 = 0x24
            0xe083_3003,     // 0x08 add r3, r3, r3
            0xe192_30b3,     // 0x0c ldrh r3, [r2, r3]
            0xe08f_f103,     // 0x10 add pc, pc, r3, lsl 2
            0xe320_f000,     // 0x14 nop
            0xe12f_ff1e,     // 0x18 bx lr
            0xe12f_ff1e,     // 0x1c bx lr
            0x0000_0024,     // 0x20 the address of the table
            0x0001_0000,     // 0x24 cases at +0, +1, +0 words
            0x0000_0000,     // 0x28
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let tables = tables_of(&code);
        assert_eq!(
            tables,
            [JumpTable { jump: 0x10, words: 0x24..0x2a, targets: vec![0x18, 0x1c, 0x18] }]
        );
    }

    /// The pool word 0xc0cf96d0 decodes as `ldrdgt r9, [pc]`, and loads no
    /// words.
    #[test]
    fn a_pool_word_that_decodes_as_a_load_loads_nothing() {
        let code: Vec<u8> = [
            0xe51f_0004_u32.wrapping_add(0x0080_0000), // 0x00 ldr r0, [pc, 4]: the word at 0x0c
            0xe12f_ff1e,                               // 0x04 bx lr
            0xe320_f000,                               // 0x08 nop
            0xc0cf_96d0,                               // 0x0c
            0xe1a0_c00d,                               // 0x10 mov ip, sp
            0xe92d_d800,                               // 0x14 push {fp, ip, lr, pc}
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
        let (insns, _) = crate::arch::decode_all(&Arm32, &code, 0);
        assert_eq!(Arm32.literal_pool_words(&insns), [0x0c]);
    }

    /// GCC's compressed table: a byte for each case, in `.rodata`.
    #[test]
    fn reads_a_table_of_byte_offsets() {
        let words = [
            0xe59f_c010_u32, // 0x00 ldr ip, [pc, 0x10]: the word at 0x18
            0xe08f_c00c,     // 0x04 add ip, pc, ip: ip = 0x0c + 0x14 = 0x20
            0xe353_0002,     // 0x08 cmp r3, 2
            0xe7dc_3003,     // 0x0c ldrb r3, [ip, r3]
            0xe08f_f103,     // 0x10 add pc, pc, r3, lsl 2
            0xe12f_ff1e,     // 0x14 bx lr
            0x0000_0014,     // 0x18 the distance to the table
            0xe12f_ff1e,     // 0x1c bx lr
            0x0001_0100,     // 0x20 the table: cases at +0, +1, +1 words
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let tables = tables_of(&code);
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].targets, [0x18, 0x1c, 0x1c]);
        assert_eq!(tables[0].words, 0x20..0x23);
    }

    /// Code that jumps through a table of signed bytes at 0x24, whose
    /// address `make` builds in `ip`: two instructions, then `add ip, pc,
    /// ip` at 0x08, and `last` before the compare.
    fn signed_table_code(make: [u32; 2], last: [u32; 2]) -> Vec<u8> {
        let words = [
            make[0],     // 0x00
            make[1],     // 0x04
            0xe08f_c00c, // 0x08 add ip, pc, ip: pc = 0x10
            last[0],     // 0x0c
            last[1],     // 0x10
            0xe353_0002, // 0x14 cmp r3, 2
            0xe19c_30d3, // 0x18 ldrsb r3, [ip, r3]
            0xe08f_f103, // 0x1c add pc, pc, r3, lsl 2: pc = 0x24
            0xe12f_ff1e, // 0x20 bx lr
            0x00fb_ffff, // 0x24 the table: cases at -1, -1, -5 words
        ];
        words.iter().flat_map(|word: &u32| word.to_le_bytes()).collect()
    }

    const NOP: u32 = 0xe1a0_0000; // mov r0, r0
    const MOVW: u32 = 0xe300_c014; // movw ip, 0x14: ip = 0x24 after the add

    /// GCC at -Os makes the address of the table with `movw`, and the
    /// signed entries of `gz_open` of zlib reach back over the jump.
    #[test]
    fn reads_a_table_of_signed_offsets_whose_address_movw_makes() {
        let movt = 0xe340_c000; // movt ip, 0
        for make in [[NOP, MOVW], [MOVW, movt]] {
            let tables = tables_of(&signed_table_code(make, [NOP, NOP]));
            assert_eq!(tables.len(), 1, "{make:x?}");
            assert_eq!(tables[0].targets, [0x20, 0x20, 0x10]);
            assert_eq!(tables[0].words, 0x24..0x27);
        }
        // `movt` with no `movw` before it leaves the low half unknown.
        assert!(tables_of(&signed_table_code([NOP, movt], [NOP, NOP])).is_empty());
    }

    /// A write of the register of the table on another path does not hide
    /// the table, and a write on the path to the load does.
    #[test]
    fn a_write_that_a_return_cuts_off_does_not_hide_a_table() {
        let mov = 0xe3a0_c00c; // mov ip, 12
        let return_ = 0xe12f_ff1e; // bx lr
        assert_eq!(tables_of(&signed_table_code([NOP, MOVW], [mov, return_])).len(), 1);
        assert!(tables_of(&signed_table_code([NOP, MOVW], [return_, mov])).is_empty());
    }

    /// Code where the address of a table of byte offsets goes through the
    /// stack slot `[sp, 0x10]`, as in zlib's `inflateBack` for ARM.
    fn spilled_table_code(spill: u32) -> Vec<u8> {
        let words = [
            0xe59f_c018_u32, // 0x00 ldr ip, [pc, 0x18]: the word at 0x20
            0xe08f_c00c,     // 0x04 add ip, pc, ip: ip = 0x0c + 0x20 = 0x2c
            spill,           // 0x08 str ip, [sp, 0x10]
            0xe3a0_c000,     // 0x0c mov ip, 0
            0xe59d_c010,     // 0x10 ldr ip, [sp, 0x10]
            0xe353_0002,     // 0x14 cmp r3, 2
            0xe7dc_3003,     // 0x18 ldrb r3, [ip, r3]
            0xe08f_f103,     // 0x1c add pc, pc, r3, lsl 2
            0x0000_0020,     // 0x20 the distance to the table
            0xe12f_ff1e,     // 0x24 bx lr
            0xe12f_ff1e,     // 0x28 bx lr
            0x0001_0100,     // 0x2c the table: cases at +0, +1, +1 words
        ];
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    #[test]
    fn reads_a_table_whose_address_goes_through_the_stack() {
        let tables = tables_of(&spilled_table_code(0xe58d_c010));
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].targets, [0x24, 0x28, 0x28]);
        assert_eq!(tables[0].words, 0x2c..0x2f);
    }

    /// A store to another slot gives no address for `[sp, 0x10]`.
    #[test]
    fn a_stack_slot_with_no_store_gives_no_table() {
        // str ip, [sp, 0x14]
        assert!(tables_of(&spilled_table_code(0xe58d_c014)).is_empty());
    }

    /// Without the `adr` and the scaled `ldr`, the jump is not through a
    /// table this can read.
    #[test]
    fn a_computed_jump_without_its_table_is_left_alone() {
        let mut code = switch_code(&[0x08, 0x10]);
        code[..4].copy_from_slice(&0xe1a0_1000_u32.to_le_bytes()); // mov r1, r0
        assert!(tables_of(&code).is_empty());

        let mut code = switch_code(&[0x08, 0x10]);
        code[4..8].copy_from_slice(&0xe591_0000_u32.to_le_bytes()); // ldr r0, [r1]
        assert!(tables_of(&code).is_empty());
    }

    /// `vldr d16, [pc, 0x90]`, as GCC loads a double from its pool, and the
    /// hints `yaxpeax` leaves unread.
    #[test]
    fn reads_vfp_loads_and_hints() {
        let text = |word: u32| decode_one(word.to_le_bytes()).to_string();
        assert_eq!(text(0xeddf_0b24), "vldr d16, [pc, 0x90]");
        assert_eq!(text(0xed1f_0a01), "vldr s0, [pc, -0x4]");
        assert_eq!(text(0x0d8d_1b00), "vstreq d1, [sp]");
        assert_eq!(text(0xe320_f000), "nop");
        assert_eq!(text(0xe320_f003), "wfi");
        assert_eq!(decode_one(0xeddf_0b24_u32.to_le_bytes()).kind, InsnKind::Normal);
    }

    /// A pool a VFP load reads is data, one word for a single and two for a
    /// double.
    #[test]
    fn a_vfp_load_names_its_pool_words() {
        let words = [0xeddf_0b00_u32, 0xed9f_0a00]; // vldr d16, [pc]; vldr s0, [pc]
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = crate::arch::decode_all(&Arm32, &code, 0);
        assert_eq!(Arm32.literal_pool_words(&insns), [0x08, 0x0c, 0x0c]);
    }

    /// A double load just after address 0 reaches back past it, as
    /// random bytes read at base 0 can. The pool address wraps and does not
    /// overflow.
    #[test]
    fn a_pool_before_address_zero_wraps() {
        let code = 0xed5f_0b03_u32.to_le_bytes(); // vldr d16, [pc, -0xc]
        let (insns, _) = crate::arch::decode_all(&Arm32, &code, 0);
        assert_eq!(Arm32.literal_pool_words(&insns), [u64::MAX - 3, 0]);
    }

    /// PIC code adds a pool word to `pc`, and other code keeps the whole
    /// address in the pool. Both are data the function points at.
    #[test]
    fn data_addresses_are_formed_or_loaded_whole() {
        let words = [
            0xe59f_0004_u32, // 0x8000 ldr r0, [pc, 0x4]: the word at 0x800c
            0xe08f_0000,     // 0x8004 add r0, pc, r0: 0x800c + 0x40
            0xe59f_1000,     // 0x8008 ldr r1, [pc]: the word at 0x8010
            0x0000_0040,     // 0x800c a distance
            0x0000_8080,     // 0x8010 an address
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = crate::arch::decode_all(&Arm32, &code, 0x8000);
        let space = AddressSpace::of_raw_image(0x8000, 0x100);
        let memory = Memory::new(&[]);
        assert_eq!(Arm32.data_addresses(&code, &insns, &space, &memory), [0x804c, 0x8080]);
        let outside = AddressSpace::of_raw_image(0x9000, 0x100);
        assert!(Arm32.data_addresses(&code, &insns, &outside, &memory).is_empty());
    }

    /// A pool word that `pc` is added to is a distance, even where its
    /// value happens to lie in the image as well.
    #[test]
    fn a_distance_is_no_whole_address() {
        let words = [
            0xe59f_0000_u32, // 0x8000 ldr r0, [pc]: the word at 0x8008
            0xe08f_0000,     // 0x8004 add r0, pc, r0: 0x8008 + 0x8040, outside
            0x0000_8040,     // 0x8008 a distance that reads as an address
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = crate::arch::decode_all(&Arm32, &code, 0x8000);
        let space = AddressSpace::of_raw_image(0x8000, 0x100);
        assert!(Arm32.data_addresses(&code, &insns, &space, &Memory::new(&[])).is_empty());
    }

    /// GCC for PIC reads a byte table in `.rodata` and adds it to `pc`. The
    /// table's address can be made long before the jump, before a loop, and
    /// the load can write the register that held it.
    #[test]
    fn reads_a_byte_table_whose_address_was_made_long_before() {
        let mut words = vec![
            0xe59f_e070_u32, // 0x1000 ldr lr, [pc, 0x70]: the word at 0x1078
            0xe08f_e00e,     // 0x1004 add lr, pc, lr: the table at 0x2000
        ];
        words.extend([0xe1a0_0000; 20]); // 0x1008 mov r0, r0, twenty times
        words.extend([
            0xe351_0002, // 0x1058 cmp r1, 2
            0x8a00_0003, // 0x105c bhi 0x1070
            0xe7de_e001, // 0x1060 ldrb lr, [lr, r1]
            0xe08f_f10e, // 0x1064 add pc, pc, lr, lsl 2
            0xe1a0_0000, // 0x1068 nop
            0xe12f_ff1e, // 0x106c case 0: bx lr
            0xe12f_ff1e, // 0x1070 case 1: bx lr
            0xe12f_ff1e, // 0x1074 case 2: bx lr
            0x0000_0ff4, // 0x1078 the distance from 0x100c to the table
        ]);
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = crate::arch::decode_all(&Arm32, &code, 0x1000);
        let table = [0_u8, 1, 2];
        let regions = [(0x1000, code.as_slice()), (0x2000, table.as_slice())];
        assert_eq!(
            Arm32.jump_tables(&Memory::new(&regions), 0x1000..0x107c, &insns),
            [JumpTable {
                jump: 0x1064,
                words: 0x2000..0x2003,
                targets: vec![0x106c, 0x1070, 0x1074]
            }]
        );
    }

    /// A compare prints `r0` first but writes nothing, so it does not hide
    /// where a table in `r0` was made.
    #[test]
    fn a_compare_does_not_hide_a_table_in_r0() {
        let words = [
            0xe59f_0020_u32, // 0x1000 ldr r0, [pc, 0x20]: the word at 0x1028
            0xe08f_0000,     // 0x1004 add r0, pc, r0: the table at 0x2000
            0xe351_0002,     // 0x1008 cmp r1, 2
            0x8a00_0004,     // 0x100c bhi 0x1024
            0xe7d0_1001,     // 0x1010 ldrb r1, [r0, r1]
            0xe08f_f101,     // 0x1014 add pc, pc, r1, lsl 2
            0xe1a0_0000,     // 0x1018 nop
            0xe12f_ff1e,     // 0x101c case 0: bx lr
            0xe12f_ff1e,     // 0x1020 case 1: bx lr
            0xe12f_ff1e,     // 0x1024 case 2: bx lr
            0x0000_0ff4,     // 0x1028 the distance from 0x100c to the table
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = crate::arch::decode_all(&Arm32, &code, 0x1000);
        let table = [0_u8, 1, 2];
        let regions = [(0x1000, code.as_slice()), (0x2000, table.as_slice())];
        assert_eq!(
            Arm32.jump_tables(&Memory::new(&regions), 0x1000..0x102c, &insns),
            [JumpTable {
                jump: 0x1014,
                words: 0x2000..0x2003,
                targets: vec![0x101c, 0x1020, 0x1024]
            }]
        );
    }

    /// The PLT stub of `StrPair::Reset` in tinyxml2 for ARM, as LLD wrote
    /// it, jumps through the slot at 0x3ea34.
    #[test]
    fn reads_the_slot_a_plt_stub_jumps_through() {
        let stub: Vec<u8> = [0xe28f_c600_u32, 0xe28c_ca20, 0xe5bc_fccc]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        assert_eq!(Arm32.stub_slot(&stub, 0x1dd60), Some(0x3ea34));
        assert_eq!(Arm32.stub_slot(&stub[..8], 0x1dd60), None, "too short");

        let mut other = stub.clone();
        other[8..].copy_from_slice(&0xe59c_f000_u32.to_le_bytes()); // ldr pc, [ip]
        assert_eq!(Arm32.stub_slot(&other, 0x1dd60), None);

        // `ldr pc, [ip]!`: a slot at the offset of zero prints no offset,
        // as Lua's stub of `lua_setupvalue` for ARM does.
        let mut zero = stub.clone();
        zero[8..].copy_from_slice(&0xe5bc_f000_u32.to_le_bytes());
        assert_eq!(Arm32.stub_slot(&zero, 0x1dd60), Some(0x3dd68));
    }

    /// The PLT of zlib for ARM, as GNU `ld` wrote it: the first entry,
    /// then stubs of three words, and as LLD wrote it, with a first entry
    /// of eight words and a word that traps after each stub.
    #[test]
    fn finds_each_entry_of_a_plt() {
        let words = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        let first = [0xe52d_e004, 0xe59f_e004, 0xe08f_e00e, 0xe5be_f008, 0x0002_eb70];
        let stub = [0xe28f_c600, 0xe28c_ca2e, 0xe5bc_fb70];
        let gnu = words(&[&first[..], &stub, &stub].concat());
        assert_eq!(Arm32.plt_entries(&gnu, 0x1480), [0x1494..0x14a0, 0x14a0..0x14ac]);
        assert_eq!(Arm32.plt_header(&gnu, 0x1480, 0x1494), Some(0x1480));

        let trap = 0xd4d4_d4d4;
        let lld = words(&[&first[..1], &[trap; 7], &stub, &[trap], &stub, &[trap]].concat());
        assert_eq!(Arm32.plt_entries(&lld, 0x24980), [0x249a0..0x249b0, 0x249b0..0x249c0]);
        assert_eq!(Arm32.plt_header(&lld, 0x24980, 0x249a0), Some(0x24980));

        assert!(Arm32.plt_entries(&words(&first), 0x1480).is_empty(), "no stub");
        assert!(Arm32.plt_entries(&[], 0x1480).is_empty());
        let cut = Arm32.plt_entries(&gnu[..gnu.len() - 2], 0x1480);
        assert_eq!(
            cut.iter().map(|stub| (stub.start, stub.end)).collect::<Vec<_>>(),
            [(0x1494, 0x14a0)]
        );
        assert_eq!(Arm32.plt_header(&gnu, 0x1480, 0x14ac), None, "no first entry before");
        assert_eq!(Arm32.plt_header(&gnu, 0x1490, 0x1494), None, "before the code");
    }

    /// The checks of raw words read them in the order of the image: a
    /// `push {r4, lr}` can open a function in BE32 stored big endian, and
    /// the `nop` that pads it is trimmed so, but neither the other way.
    #[test]
    fn be32_words_open_functions_and_pad_in_big_endian() {
        let push = 0xe92d_4010_u32;
        let nop = 0xe320_f000_u32;
        assert!(ARM32_BE32.can_open_function(&push.to_be_bytes()));
        assert!(ARM32_BE32.may_open_function(&push.to_be_bytes()));
        assert!(!ARM32_BE32.can_open_function(&push.to_le_bytes()));
        assert!(!ARM32_BE32.may_open_function(&push.to_le_bytes()));
        assert!(!ARM32_BE32.can_open_function(&push.to_be_bytes()[..3]), "a partial word");
        let code = [push.to_be_bytes(), nop.to_be_bytes(), [0; 4]].concat();
        assert_eq!(ARM32_BE32.trim_padding(&code), &code[..4]);
        let code = [push.to_be_bytes(), nop.to_le_bytes()].concat();
        assert_eq!(ARM32_BE32.trim_padding(&code), &code[..], "a nop stored little endian");
        let insn = ARM32_BE32.decode(&nop.to_be_bytes(), 0, 0x1000).expect("bytes must decode");
        assert!(ARM32_BE32.is_padding(&insn));
    }

    /// BE32 stores each word of the PLT big endian, and its entries are
    /// found as those of little endian are.
    #[test]
    fn finds_each_entry_of_a_be32_plt() {
        let first = [0xe52d_e004_u32, 0xe59f_e004, 0xe08f_e00e, 0xe5be_f008, 0x0002_eb70];
        let stub = [0xe28f_c600, 0xe28c_ca2e, 0xe5bc_fb70];
        let gnu: Vec<u8> = [&first[..], &stub, &stub]
            .concat()
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect();
        assert_eq!(ARM32_BE32.plt_entries(&gnu, 0x1480), [0x1494..0x14a0, 0x14a0..0x14ac]);
        assert_eq!(ARM32_BE32.plt_header(&gnu, 0x1480, 0x1494), Some(0x1480));
        assert!(ARM32_BE8.plt_entries(&gnu, 0x1480).is_empty(), "read as BE8");
        assert_eq!(ARM32_BE8.plt_header(&gnu, 0x1480, 0x1494), None, "read as BE8");
    }

    /// `sub sp, sp, 0xc` before a `push` opens a variadic function.
    #[test]
    fn a_stack_reservation_before_the_prologue_opens_the_function() {
        let reserve = decode_one(0xe24d_d00c_u32.to_le_bytes()); // sub sp, sp, 0xc
        let work = decode_one(0xe080_0001_u32.to_le_bytes()); // add r0, r0, r1
        assert_eq!(Arm32.preamble_before_prologue(&[work.clone(), reserve]), 1);
        assert_eq!(Arm32.preamble_before_prologue(&[work]), 0);
        assert_eq!(Arm32.preamble_before_prologue(&[]), 0);
    }

    /// Addresses must advance by 4 per instruction, not by 1. This is the
    /// regression test for the word-versus-byte offset trap.
    #[test]
    fn decode_all_advances_by_instruction_width() {
        // add, bx lr, add
        let code = [0x00, 0x00, 0x81, 0xe0, 0x1e, 0xff, 0x2f, 0xe1, 0x00, 0x00, 0x81, 0xe0];
        let (insns, err) = decode_all(&Arm32, &code, 0x1000);
        assert_eq!(err, None);
        let addresses: Vec<u64> = insns.iter().map(|i| i.address).collect();
        assert_eq!(addresses, vec![0x1000, 0x1004, 0x1008]);
    }

    /// Stepping over an unreadable word must keep the instructions after it
    /// aligned, which is the whole reason for the opaque kind.
    #[test]
    fn decoding_continues_past_unknown_bytes() {
        // add, an undefined NEON word, bx lr
        let code = [0x00, 0x00, 0x81, 0xe0, 0x44, 0x18, 0x60, 0xf2, 0x1e, 0xff, 0x2f, 0xe1];
        let (insns, err) = decode_all(&Arm32, &code, 0x1000);

        assert_eq!(err, None, "unreadable bytes must not stop the decode");
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[1].kind, InsnKind::Unknown);

        // The instruction after the opaque word must still be read correctly.
        assert_eq!(insns[2].kind, InsnKind::Return);
        assert_eq!(insns[2].address, 0x1008);
    }

    #[test]
    fn decode_all_reports_trailing_partial_bytes() {
        let code = [0x00, 0x00, 0x81, 0xe0, 0xff];
        let (insns, err) = decode_all(&Arm32, &code, 0);
        assert_eq!(insns.len(), 1);
        assert_eq!(err, Some(DecodeError::Truncated));
    }

    #[test]
    fn decode_all_handles_empty_input() {
        let (insns, err) = decode_all(&Arm32, &[], 0);
        assert!(insns.is_empty());
        assert_eq!(err, None);
    }

    #[test]
    fn trailing_padding_is_removed() {
        // add, then a nop the linker used to align the next function.
        let code = [0x00, 0x00, 0x81, 0xe0, 0x00, 0xf0, 0x20, 0xe3];
        assert_eq!(Arm32.trim_padding(&code), &code[..4]);
    }

    #[test]
    fn trailing_zero_words_are_removed() {
        let code = [0x00, 0x00, 0x81, 0xe0, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(Arm32.trim_padding(&code), &code[..4]);
    }

    /// Padding inside a function is not padding, so it must stay.
    #[test]
    fn padding_before_real_code_is_kept() {
        let code = [0x00, 0xf0, 0x20, 0xe3, 0x00, 0x00, 0x81, 0xe0];
        assert_eq!(Arm32.trim_padding(&code), &code[..], "only the end is trimmed");
    }

    #[test]
    fn trimming_leaves_a_function_of_only_padding_empty() {
        assert!(Arm32.trim_padding(&[0x00, 0xf0, 0x20, 0xe3]).is_empty());
    }

    #[test]
    fn trimming_keeps_code_that_needs_no_trimming() {
        let code = [0x00, 0x00, 0x81, 0xe0, 0x1e, 0xff, 0x2f, 0xe1];
        assert_eq!(Arm32.trim_padding(&code), &code[..]);
    }

    #[test]
    fn a_prologue_is_recognized_by_its_saved_link_register() {
        let push_lr = Arm32.decode(&[0x10, 0x40, 0x2d, 0xe9], 0, 0).unwrap();
        assert!(Arm32.is_prologue(&push_lr), "push {{r4, lr}} opens a function");

        // `push {r4, r5}` saves no link register, so it calls nothing and is
        // not the start of a non-leaf function.
        let push_plain = Arm32.decode(&[0x30, 0x00, 0x2d, 0xe9], 0, 0).unwrap();
        assert!(!Arm32.is_prologue(&push_plain));

        let add = Arm32.decode(&[0x00, 0x00, 0x81, 0xe0], 0, 0).unwrap();
        assert!(!Arm32.is_prologue(&add));
    }

    /// The `nop` the linker pads with is padding, by its name now that the
    /// fallback reads it.
    #[test]
    fn the_nop_encoding_is_padding() {
        let nop = decode_one(NOP_BYTES);
        assert!(Arm32.is_padding(&nop), "the A32 nop encoding is padding");

        let add = decode_one([0x00, 0x00, 0x81, 0xe0]);
        assert!(!Arm32.is_padding(&add), "real work is not padding");
    }

    /// A zero word decodes as `andeq r0, r0, r0`, a real instruction, so the
    /// instruction-level test does not claim it. Only [`Recovery::trim_padding`],
    /// which reads the bytes, removes a run of zeros from the end of a
    /// function. The two tests differ on purpose: mistaking a zero word inside
    /// a function for padding would drop real code.
    #[test]
    fn a_zero_word_is_padding_only_to_the_byte_level_test() {
        let zero = decode_one(ZERO_BYTES);
        assert_eq!(zero.kind, InsnKind::Normal, "a zero word decodes as andeq");
        assert!(!Arm32.is_padding(&zero));
        assert!(Arm32.trim_padding(&ZERO_BYTES).is_empty());
    }

    #[test]
    fn a_neon_load_writes_its_list_and_steps_its_base() {
        // `vld1.8 {d16, d17}, [r0]!`
        let load = lift_fallback(0xf460_0a0d, Encoding::A32).expect("vld1 lifts");
        assert_eq!(load.op, il::Op::Load);
        assert_eq!(load.memory.and_then(|access| access.width), Some(il::Width::Bits8));
        let base = il::Operand::Memory {
            base: Some(il::Reg::General(0)),
            offset: Some(0),
            index: None,
            update: il::Update::After,
        };
        let list = [il::Reg::Vector(16), il::Reg::Vector(17)].into_iter().collect();
        assert_eq!(load.operands.as_slice(), [il::Operand::RegisterList(list), base]);
        let written = [il::Reg::General(0), il::Reg::Vector(16), il::Reg::Vector(17)];
        assert_eq!(load.writes, written.into_iter().collect());
    }

    #[rstest::rstest]
    #[case::pop_r4_lr(0xe8bd_4010, true)]
    #[case::pop_r4_pc(0xe8bd_8010, false)]
    #[case::push_r4_lr(0xe92d_4010, false)]
    fn only_a_pop_of_lr_restores_the_return_address(#[case] word: u32, #[case] expected: bool) {
        assert_eq!(Arm32.restores_return_address(&decode_one(word.to_le_bytes())), expected);
    }

    /// The word of the `BUG` macro in an ARM kernel.
    #[test]
    fn udf_traps() {
        assert!(Arm32.is_trap(&decode_one(0xe7f0_01f2_u32.to_le_bytes())));
        assert!(!Arm32.is_trap(&decode_one(0xe12f_ff1e_u32.to_le_bytes())));
    }

    /// `blne` after `mov` is doubtful, and after `cmp` it is not.
    #[rstest::rstest]
    #[case::blne(0xe3a0_0000, 0x1b00_0002, true)]
    #[case::blne_after_cmp(0xe350_0000, 0x1b00_0002, false)]
    #[case::blne_after_cmpne(0x1350_0000, 0x1b00_0002, true)]
    #[case::bl(0xe3a0_0000, 0xeb00_0002, false)]
    #[case::blx(0xe3a0_0000, 0xfa00_0002, false)]
    #[case::bne(0xe3a0_0000, 0x1a00_0002, false)]
    fn a_call_on_a_condition_nothing_tests_is_doubtful(
        #[case] before: u32,
        #[case] call: u32,
        #[case] expected: bool,
    ) {
        let little = [before, call].map(|word| decode_one(word.to_le_bytes()));
        assert_eq!(Arm32.is_doubtful_call(&little, 1), expected);
        let big = [before, call].map(|word| ARM32_BE32.decode(&word.to_be_bytes(), 0, 0).unwrap());
        assert_eq!(ARM32_BE32.is_doubtful_call(&big, 1), expected);
        assert_eq!(Arm32.is_doubtful_call(&little[1..], 0), expected || before == 0xe350_0000);
    }

    #[test]
    fn a_function_opens_with_a_word_that_runs_always() {
        assert!(Arm32.can_open_function(&words::PUSH_R4_LR));
        assert!(!Arm32.can_open_function(&words::ADDEQ_R0), "conditional");
        assert!(!Arm32.can_open_function(&[0, 0]), "short");
    }
}
