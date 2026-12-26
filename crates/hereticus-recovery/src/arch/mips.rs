//! The rules that find functions in MIPS32 and MIPS64 code.
//!
//! Position-independent MIPS code reaches its data and its callees through
//! the global offset table, by the global pointer `gp` that each function
//! sets up from `t9`. A `switch` jumps by `jr` through a table of addresses,
//! or of offsets from `gp`. A branch has a delay slot, so the word after a
//! return still belongs to the function.
//!
//! The n32 and n64 ABIs of MIPS64 make `gp` in another way than o32, which
//! [`GlobalPointers`] reads: `lui` and `addiu` hold the distance from the
//! start of the function, and can lie anywhere in its prologue.

use super::{
    AbsoluteCall, CallTarget, Decoder, Insn, InsnKind, JumpTable, LazyStub, Memory,
    PointerEvidence, Recovery,
};
use crate::dynamic::Dynamic;
use core::cell::LazyCell;
use hereticus_il as il;
use hereticus_il::arch::mips::*;
use hereticus_il::arch::mips16::Mips16;
use hereticus_il::arch::mips64::Op as Op64;
use hereticus_memory::AddressSpace;
use rabbitizer::opcodes::Opcode;
use std::collections::BTreeMap;

/// The operands of `insn`, lifted: see [`lifted`].
pub fn operands_of(insn: &Insn) -> il::Operands {
    lifted(insn).map(|lifted| lifted.operands).unwrap_or_default()
}

/// The register the ABI calls through, `t9`.
pub const T9: il::Reg = il::Reg::General(25);

/// The global pointer, `gp`.
pub const GP: il::Reg = il::Reg::General(28);

/// The stack pointer, `sp`.
pub const SP_REG: il::Reg = il::Reg::General(SP);

/// The register the first operand of `insn` names.
pub fn first_register(insn: &Insn) -> Option<il::Reg> {
    operands_of(insn).first().and_then(register)
}

/// The rules that read data through the global offset table.
pub trait TableRules {
    fn slot_of(&self, pointers: &GlobalPointers<'_>, load_index: usize, load: &Insn)
    -> Option<u64>;
    fn addresses_by_index(
        &self,
        body: &[Insn],
        space: &AddressSpace,
        memory: &Memory<'_>,
    ) -> Vec<(usize, u64)>;
}

impl TableRules for Mips32 {
    /// The slot of the global offset table that `load`, at `load_index` of
    /// the body of `pointers`, reads through the global pointer.
    fn slot_of(
        &self,
        pointers: &GlobalPointers<'_>,
        load_index: usize,
        load: &Insn,
    ) -> Option<u64> {
        let (offset, base) = load_operands(load)?;
        let (global_pointer, register) = pointers.before(load_index)?;
        if base != register && base != GP {
            return None;
        }
        Some(self.mode().address(global_pointer.wrapping_add(offset)))
    }

    /// Each address `body` forms, with the index of the instruction that
    /// joins its lower half: see [`Recovery::data_addresses`].
    fn addresses_by_index(
        &self,
        body: &[Insn],
        space: &AddressSpace,
        memory: &Memory<'_>,
    ) -> Vec<(usize, u64)> {
        let pointers = GlobalPointers::of(body);
        // A raw image holds a load for each few words, and code that is not
        // PIC has no preamble, so each search for one would run its full
        // length.
        let preambles = LazyCell::new(|| -> Vec<usize> {
            (0..body.len()).filter(|&at| is_gp_disp_preamble(&body[at..])).collect()
        });
        let follows_a_preamble = |index: usize| {
            if self.is_64() {
                return true;
            }
            let before = preambles.partition_point(|&at| at < index);
            before > 0 && index - preambles[before - 1] <= MOST_WORDS_TO_START
        };
        let slot_value = |load_index: usize, load: &Insn| {
            if !follows_a_preamble(load_index) {
                return None;
            }
            let slot = self.slot_of(&pointers, load_index, load)?;
            Some(self.read_pointer(memory.bytes(slot, self.pointer_width())?))
        };

        body.iter()
            .enumerate()
            .filter(|(_, insn)| adds_to_pointer(insn) || is(insn, Opcode::core_ori))
            .filter_map(|(index, insn)| {
                let operands = operands_of(insn);
                let [destination, il::Operand::Reg(source), low] = operands.as_slice() else {
                    return None;
                };
                // `t9` receives a callee, not data.
                if register(destination) == Some(T9) {
                    return None;
                }
                let (source, low) = (*source, constant(low)?);
                let (at, written) = last_write(body, index, source)?;
                let high = match rabbitizer_opcode(written)? {
                    // The `_gp_disp` halves are a distance, not an address.
                    Opcode::core_lui if is_gp_disp_preamble(&body[at..]) => return None,
                    Opcode::core_lui => upper_half(written)?.1,
                    _ if loads_pointer(written) => slot_value(at, written)?,
                    _ => return None,
                };
                Some((index, join_halves(self.mode(), LowerHalf::of(insn), high, low)))
            })
            .chain(long_addresses(body).into_iter().map(|long| (long.last(), long.address)))
            .filter(|&(_, address)| space.contains_formed(address))
            .collect()
    }
}

/// The symbol each global slot of the global offset table that `dynamic`
/// names holds: the slots after the first `DT_MIPS_LOCAL_GOTNO` hold the
/// dynamic symbols from `DT_MIPS_GOTSYM` to `DT_MIPS_SYMTABNO`, one each,
/// in order.
pub(super) fn global_slot_names(dynamic: &Dynamic<'_>) -> BTreeMap<u64, String> {
    const DT_PLTGOT: u64 = 3;
    const DT_MIPS_LOCAL_GOTNO: u64 = 0x7000_000a;
    const DT_MIPS_SYMTABNO: u64 = 0x7000_0011;
    const DT_MIPS_GOTSYM: u64 = 0x7000_0013;
    let (Some(got), Some(local), Some(first), Some(count)) = (
        dynamic.value(DT_PLTGOT),
        dynamic.value(DT_MIPS_LOCAL_GOTNO),
        dynamic.value(DT_MIPS_GOTSYM),
        dynamic.value(DT_MIPS_SYMTABNO),
    ) else {
        return BTreeMap::new();
    };
    let slot_width = dynamic.field_width();
    (first..count.min(dynamic.symbol_count()))
        .filter_map(|index| {
            let name = dynamic.symbol_name(index)?;
            Some((got + (local + index - first) * slot_width, name.to_string()))
        })
        .collect()
}

/// How much more `word` looks like two halfwords of MIPS16e than like MIPS32,
/// by its top six bits: see [`Recovery::set_weight`]. MIPS32 keeps its opcode
/// there.
///
/// Counted on zlib, Lua and tinyxml2 by clang and GCC: 445,576 words of MIPS32
/// and 82,814 of MIPS16e. A zero word is a `nop` in one and fill in both, and
/// a small negative one is data.
pub(super) fn weight_of_mips16(word: u32) -> i16 {
    const WEIGHTS: [i16; 64] = [
        -40, -22, 60, 34, -36, -5, -31, 5, 60, -38, 11, -10, 13, 4, -25, -37, 60, -3, 60, 60, 55,
        50, 55, 43, 60, 60, 60, 60, 28, 47, 17, -5, 2, 21, 2, -60, 8, 28, 57, 60, -2, 0, 14, -47,
        48, 44, -22, 17, 57, 35, 47, 43, 60, 18, 60, 60, 60, 60, 60, 60, 60, 37, 17, 54,
    ];
    match word {
        0 | 0xff00_0000.. => 0,
        _ => WEIGHTS[word as usize >> 26],
    }
}

impl Recovery for Mips32 {
    fn global_slot_names(&self, dynamic: &Dynamic<'_>) -> BTreeMap<u64, String> {
        global_slot_names(dynamic)
    }

    fn lazy_stubs(&self, base: u64, code: &[u8]) -> Vec<LazyStub> {
        super::mips_stubs::lazy_stubs(base, code, *self)
    }

    /// `jr t9`: the ABI calls through `t9`, and a `switch` jumps through
    /// another register.
    fn is_tail_call(&self, insn: &Insn) -> bool {
        is(insn, Opcode::core_jr) && operands_of(insn).as_slice() == [il::Operand::Reg(T9)]
    }

    /// A function that needs a frame opens by making room for it, so
    /// `addiu sp, sp, -N` is the first instruction of almost every one.
    ///
    /// Saving the return address was tried first and reports the start late.
    /// A prologue saves several registers and `sw ra` can be any of them: on
    /// a stripped MIPS kernel, 2593 of 13362 saved return addresses follow
    /// another register save, so the function had already begun. Allocating
    /// the frame cannot be preceded that way, and it appears 13426 times
    /// against 13362, so it also catches a leaf that makes room without
    /// calling anything.
    /// `addiu sp, sp, imm`: opcode 9, with `sp`, 29, in both `rs` and `rt`.
    /// `daddiu` of n64 has opcode 25.
    fn may_be_prologue(&self, word: &[u8]) -> bool {
        const ADDIU_SP_SP: u32 = 0x27bd_0000;
        const DADDIU_SP_SP: u32 = 0x67bd_0000;
        let expected = if self.mode() == Mode::N64 { DADDIU_SP_SP } else { ADDIU_SP_SP };
        let Some(&[a, b, c, d]) = word.get(..INSN_WIDTH) else { return false };
        self.order().read_word([a, b, c, d]) & 0xffff_0000 == expected
    }

    fn is_prologue(&self, insn: &Insn) -> bool {
        if !adds_to_pointer(insn) {
            return false;
        }

        // `addiu sp, sp, -N`: the stack pointer is both the destination and
        // the source, and the immediate is negative. A positive immediate is
        // the matching unwind at the end of a function.
        matches!(
            operands_of(insn).as_slice(),
            [il::Operand::Reg(SP_REG), il::Operand::Reg(SP_REG), il::Operand::Const(immediate)]
                if (*immediate as i64) < 0
        )
    }

    fn other_set(&self) -> Option<&'static dyn Recovery> {
        Some(if self.is_big() { &Mips16::BIG } else { &Mips16::LITTLE })
    }

    fn set_weight(&self, word: [u8; INSN_WIDTH]) -> i16 {
        -weight_of_mips16(self.order().read_word(word))
    }

    /// `lui gp; addiu gp, gp; addu gp, gp, t9`, the preamble of
    /// [`Recovery::is_function_entry`].
    fn entry_sequences(&self, code: &[u8], base: u64) -> Vec<u64> {
        const LUI_GP: u32 = 0x3c1c;
        const ADDIU_GP_GP: u32 = 0x279c;
        const ADDU_GP_GP_T9: u32 = 0x0399_e021;
        let (words, _) = code.as_chunks::<INSN_WIDTH>();
        (base..)
            .step_by(INSN_WIDTH)
            .zip(words.windows(3))
            .filter(|(_, window)| {
                let [high, low, add] = [0, 1, 2].map(|at| self.order().read_word(window[at]));
                high >> 16 == LUI_GP && low >> 16 == ADDIU_GP_GP && add == ADDU_GP_GP_T9
            })
            .map(|(address, _)| address)
            .collect()
    }

    /// `jalx` is `011101`, then 26 bits of words in the 256 MB around the
    /// delay slot.
    fn switching_calls(&self, code: &[u8], base: u64) -> Vec<u64> {
        const JALX: u32 = 0b01_1101;
        const REGION: u64 = 0x0fff_ffff;
        let (words, _) = code.as_chunks::<INSN_WIDTH>();
        (base..)
            .step_by(INSN_WIDTH)
            .zip(words)
            .map(|(address, &word)| (address, self.order().read_word(word)))
            .filter(|(_, word)| word >> 26 == JALX)
            .map(|(address, word)| {
                (address + INSN_WIDTH as u64) & !REGION | u64::from(word << 6 >> 4)
            })
            .collect()
    }

    /// PIC code forms the global pointer from `t9`, which holds the address
    /// of the function only on entry. So the `_gp_disp` preamble opens a
    /// function whether or not the function has a frame, and wherever the
    /// code before it ends.
    fn is_function_entry(&self, body: &[Insn]) -> bool {
        is_gp_disp_preamble(body)
            || is_go_stack_check(body)
            || is_mcount_call(self, body)
            || mcount_call_after_a_frame(self, body).is_some()
    }

    /// Older GCC makes the frame before the call to `_mcount`, and newer GCC
    /// after it. The call alone opens a function only where no frame comes
    /// before it.
    ///
    /// In n32 and n64 code, the making of the global pointer gives the start
    /// of its function: see [`GlobalPointers::starts`].
    fn function_entries(&self, insns: &[Insn]) -> Vec<u64> {
        let pointers = GlobalPointers::of(insns);
        // The next call to `_mcount` that opens nothing, as its frame did.
        let mut in_a_frame = None;
        // The slot of the last such call, which moves the stack pointer.
        let mut pushed = None;
        (0..insns.len())
            .filter(|&index| {
                if pushed == Some(index) {
                    return false;
                }
                let body = &insns[index..];
                if is_mcount_call(self, body) {
                    pushed = Some(index + MCOUNT_CALL_LEN - 1);
                    return in_a_frame != Some(index);
                }
                match mcount_call_after_a_frame(self, body) {
                    Some(call) => {
                        in_a_frame = Some(index + call);
                        true
                    }
                    None => self.is_function_entry(body),
                }
            })
            .map(|index| insns[index].address)
            .chain(pointers.starts())
            .collect()
    }

    /// Under PIC the `_gp_disp` pair sits before the frame allocation, so the
    /// function starts two words earlier than its prologue.
    ///
    /// Measured on a stripped PIC object: without this, five of eight function
    /// starts land 8 bytes late, because `lui`/`addiu` open the function and
    /// the frame allocation follows them.
    ///
    /// The pair's shape is enough here, with no need to find the `addu` that
    /// `is_gp_disp_preamble` insists on. This is asked only about the two
    /// words immediately before a frame prologue, and code that loads the
    /// address of a global does so to use it, not to open a frame. Either
    /// reading also names a start inside the same function, so the cost of
    /// being wrong is a boundary 8 bytes out rather than a dropped
    /// instruction.
    fn preamble_before_prologue(&self, earlier: &[Insn]) -> usize {
        let [.., high, low] = earlier else { return 0 };

        if constant_pair_register(high, low).is_some() { 2 } else { 0 }
    }

    /// Code that loads the address of a global has the shape of the preamble
    /// too: taken alone, it invented one start in the garbled Go releases.
    fn preamble_proof(&self) -> super::PreambleProof {
        super::PreambleProof::NextToPrologue
    }

    /// No data sits among MIPS code, so what follows the end of a function and
    /// is named by a word starts one.
    fn pointer_evidence(&self) -> PointerEvidence {
        PointerEvidence::LoneWords
    }

    /// `BUG()` in the kernel is `break 12`. A warning uses `tne`, which runs
    /// on.
    fn is_dead_end(&self, insn: &Insn) -> bool {
        const BREAK_BUG: u32 = 0x000c_000d;
        word_of(self, insn) == Some(BREAK_BUG)
    }

    /// `lw ra, N(sp)`, or `ld ra, N(sp)` in MIPS64 code.
    fn restores_return_address(&self, insn: &Insn) -> bool {
        const LW_RA_SP: u32 = 0x8fbf;
        const LD_RA_SP: u32 = 0xdfbf;
        let expected = if self.is_64() { LD_RA_SP } else { LW_RA_SP };
        word_of(self, insn).is_some_and(|word| word >> 16 == expected)
    }

    fn is_padding(&self, insn: &Insn) -> bool {
        // A zero word decodes as `nop` on MIPS, so unlike ARM one test covers
        // both the encoding a linker pads with and the named instruction.
        // LLD pads with a trap instead. Binutils built for the Loongson 2F
        // writes `move at, at` for each `nop`, as in the kernels of Debian 8.
        is(insn, Opcode::core_nop)
            || word_of(self, insn) == Some(MOVE_AT_AT)
            || decoded(insn) == Some(Decoded::Mips32(super::mips32::Op::Sigrie))
    }

    fn trim_padding<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        /// `nop` and zero are the same word on MIPS: `sll zero, zero, 0`. Zero
        /// reads the same in either byte order.
        const NOP: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

        // A word that does not decode is not code. MIPS keeps no data among its
        // instructions, so such a word is the gap before the next function. The
        // gap can move, which made an unedited function of zlib read as
        // changed.
        //
        // Decode only whole words. The last bytes of a partial word read
        // differently in each byte order.
        let aligned = bytes.len().is_multiple_of(INSN_WIDTH);
        let is_filler = |end: usize| {
            bytes[end - INSN_WIDTH..end] == NOP
                || (aligned
                    && self
                        .decode(bytes, end - INSN_WIDTH, 0)
                        .is_ok_and(|insn| insn.kind == InsnKind::Unknown || self.is_padding(&insn)))
        };

        let mut end = bytes.len();
        while end >= INSN_WIDTH && is_filler(end) {
            end -= INSN_WIDTH;
        }

        // The word in the delay slot of the last branch is part of the
        // function, not padding. The symbol table includes it, so a scan must
        // too, or a scanned function differs from the same function read from
        // its symbol by one word.
        let trimmed_a_slot = end < bytes.len()
            && end >= INSN_WIDTH
            && self.decode(bytes, end - INSN_WIDTH, 0).is_ok_and(|insn| {
                insn.kind != InsnKind::Normal
                    && insn.kind != InsnKind::Unknown
                    && self.delay_slots(&insn) > 0
            });
        if trimmed_a_slot {
            end += INSN_WIDTH;
        }

        &bytes[..end]
    }

    /// A `switch` compiles to a load from a table and a `jr`, in one of two
    /// shapes. Code that is not PIC holds the address of each case:
    ///
    /// ```text
    /// lui   v0, %hi(table)
    /// addiu v0, v0, %lo(table)
    /// addu  v0, v0, s1          ; s1 = the case number times four
    /// lw    v0, 0(v0)
    /// jr    v0
    /// ```
    ///
    /// PIC code finds the table through the global offset table, and holds
    /// the distance from the global pointer to each case:
    ///
    /// ```text
    /// lw    v0, %got(table)(gp)
    /// addu  at, at, v0          ; at = the case number times four
    /// lw    at, %lo(table)(at)
    /// addu  at, gp, at
    /// jr    at
    /// ```
    ///
    /// Only a raw image holds the global offset table among its code, so only
    /// there is the second shape read.
    fn jump_tables(
        &self,
        memory: &Memory<'_>,
        code: core::ops::Range<u64>,
        insns: &[Insn],
    ) -> Vec<JumpTable> {
        let pointers = GlobalPointers::of(insns);
        let image = Image { memory, code, arch: *self, pointers };
        (0..insns.len()).filter_map(|index| read_jump_table(&image, insns, index)).collect()
    }

    /// PIC code calls a function it does not reach with `bal` through a slot
    /// of the global offset table:
    ///
    /// ```text
    /// lw   t9, %call16(callee)(gp)
    /// jalr t9
    /// ```
    ///
    /// The global pointer comes from the `_gp_disp` preamble of the function,
    /// so `insns` must be one whole function for a slot to be found.
    fn call_targets(&self, insns: &[Insn]) -> Vec<(usize, Option<CallTarget>)> {
        let pointers = GlobalPointers::of(insns);
        let slot = |index: usize, load: &Insn| {
            if !loads_pointer(load) {
                return None;
            }
            let (offset, base) = load_operands(load)?;
            let (global_pointer, register) = pointers.before(index)?;
            (base == register || base == GP)
                .then(|| self.mode().address(global_pointer.wrapping_add(offset)))
        };
        let through_slot = |index: usize| {
            let (at, written) = last_write(insns, index, T9)?;
            // n32 and n64 code reaches a local function by a page of the
            // table and an offset, `%got_page` and `%got_ofst`.
            if self.is_64()
                && adds_to_pointer(written)
                && let [_, il::Operand::Reg(page), offset] = operands_of(written).as_slice()
            {
                let (load_at, load) = last_write(insns, at, *page)?;
                let slot = slot(load_at, load)?;
                return Some(CallTarget::PageOffset { slot, offset: constant(offset)? });
            }
            slot(index, written).map(CallTarget::Slot)
        };
        let calls_through_t9 =
            |insn: &Insn| operands_of(insn).last().and_then(register) == Some(T9);

        insns
            .iter()
            .enumerate()
            .filter_map(|(index, insn)| match insn.kind {
                InsnKind::Call { target: Some(target) } => {
                    Some((index, Some(CallTarget::Address(target))))
                }
                InsnKind::Call { target: None } if calls_through_t9(insn) => {
                    Some((index, through_slot(index)))
                }
                InsnKind::Call { target: None } => Some((index, None)),
                // A tail call jumps through `t9` as a call does.
                InsnKind::Jump { target: None }
                    if operands_of(insn).as_slice() == [il::Operand::Reg(T9)] =>
                {
                    Some((index, through_slot(index)))
                }
                InsnKind::Jump { target: Some(target) } if super::leaves(insns, target) => {
                    Some((index, Some(CallTarget::Address(target))))
                }
                InsnKind::Normal
                | InsnKind::Unknown
                | InsnKind::Jump { .. }
                | InsnKind::Branch { .. }
                | InsnKind::Return => None,
            })
            .collect()
    }

    /// A lower half joined to what its source register holds, where that
    /// is an upper half, or an address PIC code read from the global offset
    /// table:
    ///
    /// ```text
    /// lui   a1, %hi(text)          lw    a1, %got(text)(gp)
    /// addiu a1, a1, %lo(text)      addiu a1, a1, %lo(text)
    /// ```
    ///
    /// Only these two shapes are read. Unlike `Arch::constant_kinds` of
    /// `hereticus-arch`, this asks for the data, and a pair far apart is
    /// rare where a function passes a string on.
    fn data_addresses(
        &self,
        _code: &[u8],
        body: &[Insn],
        space: &AddressSpace,
        memory: &Memory<'_>,
    ) -> Vec<u64> {
        /// The kernel passes on where it runs as `_THIS_IP_`, the address of
        /// a label at the code that forms it. `jr.hb` reaches the next
        /// instruction by its address too.
        const NEAR: u64 = 64;
        self.addresses_by_index(body, space, memory)
            .into_iter()
            .filter(|&(index, address)| body[index].address.abs_diff(address) > NEAR)
            .map(|(_, address)| address)
            .collect()
    }

    fn absolute_call(&self, word: &[u8]) -> Option<AbsoluteCall> {
        /// The primary opcode of `jal`, in the top 6 bits.
        const JAL: u32 = 0b00_0011;
        /// `jal` holds a word index, so the region is 2^26 words.
        const JAL_REGION: u64 = 1 << 28;

        let raw = self.order().read_word([word[0], word[1], word[2], word[3]]);
        (raw >> 26 == JAL)
            .then(|| AbsoluteCall { offset: u64::from(raw & 0x03ff_ffff) << 2, region: JAL_REGION })
    }
}

/// The register a `lui`/`addiu` pair builds a link-time constant in, if the two
/// instructions are such a pair.
///
/// ```text
/// lui   v0, 0x4          ; 0x0 in an object the linker has not seen yet
/// addiu v0, v0, -0x6ff8
/// ```
///
/// Both words name one register. The immediates are the distance from the
/// function to its global offset table, which a linked file holds and an
/// unlinked object leaves as zero, so they say nothing either way. Measured
/// on zlib and Lua built as MIPS shared libraries: requiring zero missed every
/// preamble, and every function that moved read as changed.
///
/// That shape alone does **not** mean PIC: a non-PIC build loads the address
/// of a global exactly this way, so the caller must confirm what consumes the
/// result. See [`is_gp_disp_preamble`].
fn constant_pair_register(high: &Insn, low: &Insn) -> Option<il::Reg> {
    if !is(high, Opcode::core_lui) || !is(low, Opcode::core_addiu) {
        return None;
    }
    let loaded = match operands_of(high).as_slice() {
        [il::Operand::Reg(loaded), _] => *loaded,
        _ => return None,
    };
    // `addiu rX, rX, lo` must add into the very register `lui` just wrote,
    // or the two words are unrelated.
    match operands_of(low).as_slice() {
        [il::Operand::Reg(destination), il::Operand::Reg(source), _]
            if *destination == loaded && *source == loaded =>
        {
            Some(loaded)
        }
        _ => None,
    }
}

/// Report whether `body` opens with the `_gp_disp` preamble of a PIC function.
///
/// The `lui`/`addiu` pair by itself is ambiguous. Compiled without PIC,
///
/// ```c
/// extern int table[64];
/// int read_global(int i) { return table[i & 63]; }
/// ```
///
/// opens with `lui at, 0x0` then `addiu at, at, 0x0` — the same two words, the
/// same zero immediates, loading the address of `table`. Dropping the pair on
/// its shape alone therefore deletes a real memory reference from ordinary
/// code, and a function that reads one global would compare equal to one that
/// reads another.
///
/// What separates them is the consumer. A PIC preamble exists to be joined to
/// the callee address the ABI leaves in `t9`:
///
/// ```text
/// lui   v0, 0x0
/// addiu v0, v0, 0x0
/// addu  gp, v0, t9     ; only PIC does this
/// ```
///
/// A data load instead indexes or dereferences the address it built. So the
/// pair counts as PIC only when an `addu` that reads both the loaded register
/// and `t9` follows it. The two need not be adjacent: a compiler puts the frame
/// prologue between them, which is why a window is searched rather than the
/// next word alone.
/// Whether `body` opens with the check of its stack that Go puts first in
/// each function that makes a frame:
///
/// ```text
/// lw   $1, 8($30)     ; the stack bound of the goroutine, which $30 holds
/// sltu $1, $1, $sp
/// ```
///
/// Go makes the frame after the check, so no prologue opens such a
/// function, and a call that never returns, as to `runtime.gopanic`, can
/// end the one before it.
pub fn is_go_stack_check(body: &[Insn]) -> bool {
    let is_wide = body.first().is_some_and(|insn| mode_of(insn) == Mode::N64);
    /// Go keeps the current goroutine in $30.
    const GOROUTINE: il::Reg = il::Reg::General(30);
    /// The lift names `$sp` by its number.
    const STACK: il::Reg = il::Reg::General(29);
    // The offset of the stack bound in a goroutine: two pointers.
    let stack_guard = if is_wide { 16 } else { 8 };
    let [load, compare, ..] = body else { return false };
    // The opcodes are cheap to read, and rule out almost every word before
    // the lift reads the operands.
    if !loads_pointer(load) || !is(compare, Opcode::core_sltu) {
        return false;
    }
    let bound = match operands_of(load).as_slice() {
        [
            il::Operand::Reg(bound),
            il::Operand::Memory {
                base: Some(GOROUTINE),
                offset: Some(offset),
                index: None,
                update: il::Update::None,
            },
        ] if *offset == stack_guard => *bound,
        _ => return false,
    };
    matches!(
        operands_of(compare).as_slice(),
        [_, il::Operand::Reg(left), il::Operand::Reg(STACK)] if *left == bound
    )
}

pub fn is_gp_disp_preamble(body: &[Insn]) -> bool {
    gp_disp_consumer(body).is_some()
}

/// The index in `body` of the `addu` that joins the pair of
/// [`is_gp_disp_preamble`] to `t9`.
pub fn gp_disp_consumer(body: &[Insn]) -> Option<usize> {
    /// How far to look for the `addu` that consumes the pair. The frame
    /// prologue sits between them: an allocation and up to eleven register
    /// saves. Measured on zlib linked as a shared library, `compress2` puts
    /// ten words between them, so the eight first measured on the fixtures
    /// missed it.
    const MOST_WORDS_TO_CONSUMER: usize = 16;

    let [high, low, rest @ ..] = body else { return None };
    if mode_of(high) != Mode::Bits32 {
        return None;
    }
    let loaded = constant_pair_register(high, low)?;

    // A write to the loaded register ends the search: past it an `addu`
    // with `t9` joins some other value. A branch does not, because a function
    // can test an argument and return early before it needs the pointer, as
    // `gzclose` does.
    for (index, insn) in rest.iter().enumerate().take(MOST_WORDS_TO_CONSUMER) {
        if joins_to_callee_address(insn, loaded) {
            return Some(index + 2);
        }
        let writes_loaded = !is_store(insn) && first_register(insn) == Some(loaded);
        if writes_loaded {
            return None;
        }
    }
    None
}

/// An address of 64 bits that n64 code that is not PIC builds from four
/// halves, as in `lui`, `daddiu`, `dsll`, `daddiu`, `dsll`, `daddiu`. A
/// compiler can also build the upper and the lower word apart, and add them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LongAddress {
    /// The index of each instruction that builds it, in order. The last one
    /// adds the lowest half, or adds the two words.
    pub parts: Vec<usize>,
    pub address: u64,
}

impl LongAddress {
    /// The index of the instruction that completes the address.
    pub fn last(&self) -> usize {
        self.parts.last().copied().unwrap_or_default()
    }
}

/// The addresses that `body` builds from four halves.
///
/// Each block is read alone: a register holds nothing known after a branch
/// and its delay slot.
pub fn long_addresses(body: &[Insn]) -> Vec<LongAddress> {
    /// What a register holds, and which instructions built it.
    #[derive(Clone)]
    struct Built {
        value: u64,
        parts: Vec<usize>,
        /// How far the `lui` at the top was shifted up.
        shifted: u64,
    }
    /// The shift that puts the highest half in place.
    const FULL_SHIFT: u64 = 32;

    let shifts = |insn: &Insn| is(insn, Opcode::core_dsll) || is(insn, Opcode::core_dsll32);
    if !body.iter().any(|insn| mode_of(insn) == Mode::N64 && shifts(insn)) {
        return Vec::new();
    }
    let mut held: BTreeMap<il::Reg, Built> = BTreeMap::new();
    let mut found = Vec::new();
    let mut in_delay_slot = false;
    for (index, insn) in body.iter().enumerate() {
        let operands = operands_of(insn);
        let source = |at: usize| match operands.get(at) {
            Some(il::Operand::Reg(register)) => held.get(register).cloned(),
            _ => None,
        };
        let immediate = operands.last().and_then(constant);
        let built = if let Some((_, value)) = upper_half(insn) {
            Some(Built { value, parts: vec![index], shifted: 0 })
        } else if shifts(insn) {
            let high = if is(insn, Opcode::core_dsll32) { 32 } else { 0 };
            source(1).zip(immediate).map(|(mut built, amount)| {
                let amount = (amount & 0x1f) + high;
                built.value = built.value.wrapping_shl(amount as u32);
                built.shifted += amount;
                built.parts.push(index);
                built
            })
        } else if is(insn, Opcode::core_daddiu) {
            source(1).zip(immediate).map(|(mut built, low)| {
                built.value = built.value.wrapping_add(low);
                built.parts.push(index);
                built
            })
        } else if is(insn, Opcode::core_daddu) {
            source(1).zip(source(2)).map(|(left, right)| {
                let mut parts = [left.parts, right.parts].concat();
                parts.sort_unstable();
                parts.dedup();
                parts.push(index);
                Built {
                    value: left.value.wrapping_add(right.value),
                    parts,
                    shifted: left.shifted.max(right.shifted),
                }
            })
        } else {
            None
        };
        if let Some(built) = &built
            && built.shifted == FULL_SHIFT
            && !shifts(insn)
        {
            found.push(LongAddress { parts: built.parts.clone(), address: built.value });
        }
        if !is_store(insn)
            && let Some(register) = first_register(insn)
        {
            match built {
                Some(built) => held.insert(register, built),
                None => held.remove(&register),
            };
        }
        if core::mem::replace(&mut in_delay_slot, ends_block(insn)) {
            held.clear();
        }
    }
    // An address that a longer one goes on from is a step on the way, as the
    // upper halves are before the last.
    let steps: std::collections::BTreeSet<usize> =
        found.iter().flat_map(|long| long.parts.iter().rev().skip(1).copied()).collect();
    found.retain(|long| !steps.contains(&long.last()));
    found
}

/// Whether control can leave the straight line at `insn`.
fn ends_block(insn: &Insn) -> bool {
    !matches!(insn.kind, InsnKind::Normal | InsnKind::Unknown)
}

/// The making of the global pointer in n32 or n64 code:
///
/// ```text
/// lui    gp, %hi(%neg(%gp_rel(function)))
/// daddu  gp, gp, t9
/// daddiu gp, gp, %lo(%neg(%gp_rel(function)))
/// ```
///
/// The two halves are the distance from the start of the function, which
/// `t9` holds on entry, to the global pointer. Other work can lie between
/// the parts, and before them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerSetup {
    /// The index of the `lui`.
    pub high: usize,
    /// The index of the instruction that adds `t9`.
    pub join: usize,
    /// The index of each instruction that adds the lower half. A compiler
    /// can move it into each branch that uses the pointer.
    pub lows: Vec<usize>,
    /// The distance from the start of the function to the pointer.
    distance: u64,
    /// The register the first of `lows` leaves the pointer in.
    pub register: il::Reg,
}

impl PointerSetup {
    /// How many instructions a compiler puts between two of the parts, at
    /// most. It fills the way with the saves of registers, and moves the
    /// last part past the tests that open a function: measured on zlib for
    /// n64 by clang at `-O2`, `deflateParams` has 60 before it.
    const MOST_BETWEEN: usize = 128;

    /// The setup whose `lui` is `body[at]`, where one starts there.
    pub fn at(body: &[Insn], at: usize) -> Option<Self> {
        let lui = body.get(at)?;
        if mode_of(lui) == Mode::Bits32 {
            return None;
        }
        let (high_register, high) = upper_half(lui)?;
        // The instructions from `from` on that still find in `register` what
        // it holds there.
        let while_kept = |from: usize, register: il::Reg| {
            let writes = move |insn: &Insn| {
                may_name(insn, register)
                    && !is_store(insn)
                    && first_register(insn) == Some(register)
            };
            let window = body.iter().enumerate().skip(from).take(Self::MOST_BETWEEN);
            let mut kept = true;
            window.take_while(move |(_, insn)| core::mem::replace(&mut kept, !writes(insn)))
        };
        let (join, sum) = while_kept(at + 1, high_register)
            .find(|(_, insn)| joins_to_callee_address(insn, high_register))?;
        let joined = first_register(sum)?;
        let adds = while_kept(join + 1, joined).filter_map(|(index, insn)| {
            if !adds_to_pointer(insn) {
                return None;
            }
            match operands_of(insn).as_slice() {
                [il::Operand::Reg(register), il::Operand::Reg(source), low]
                    if *source == joined =>
                {
                    Some((index, *register, constant(low)?))
                }
                _ => None,
            }
        });
        let adds: Vec<(usize, il::Reg, u64)> = adds.collect();
        let &(_, register, low) = adds.first()?;
        let same = |&&(_, _, other): &&(usize, il::Reg, u64)| other == low;
        let lows = adds.iter().filter(same).map(|&(index, ..)| index).collect();
        Some(Self { high: at, join, lows, distance: high.wrapping_add(low), register })
    }

    /// The index of the first instruction that holds the whole pointer.
    fn made(&self) -> usize {
        self.lows.first().copied().unwrap_or(self.join)
    }

    /// The indexes where the function that makes this pointer can start,
    /// the likeliest first: after the code before it ends, and at the
    /// frame it makes. A function that no return ends, as one that calls
    /// `abort` last, leaves only the frame to go by.
    fn starts(&self, insns: &[Insn]) -> impl Iterator<Item = usize> {
        /// How far the prologue can put the `lui` from the start.
        const MOST_BEFORE: usize = 64;
        let lui = self.high;
        let from = lui.saturating_sub(MOST_BEFORE);
        let leaves =
            |index: usize| matches!(insns[index].kind, InsnKind::Return | InsnKind::Jump { .. });
        // The word after a jump is its delay slot, and padding can follow.
        let ended = (from..lui.saturating_sub(1)).rev().find(|&index| leaves(index));
        let after = match ended {
            Some(end) => {
                let filled = |index: &usize| {
                    *index < lui && matches!(insns[*index].kind, InsnKind::Unknown)
                        || is(&insns[*index], Opcode::core_nop)
                };
                Some((end + 2..=lui).find(|index| !filled(index)).unwrap_or(lui))
            }
            None => None,
        };
        let floor = after.unwrap_or(from);
        let frame = (floor..=lui).rev().find(|&index| makes_frame(&insns[index]));
        // Where `insns` is one function, it opens the code.
        (from == 0).then_some(0).into_iter().chain(after).chain(frame)
    }
}

/// Whether `insn` makes room for a frame: `daddiu sp, sp, -N`.
fn makes_frame(insn: &Insn) -> bool {
    adds_to_pointer(insn)
        && matches!(
            operands_of(insn).as_slice(),
            [il::Operand::Reg(SP_REG), il::Operand::Reg(SP_REG), il::Operand::Const(immediate)]
                if (*immediate as i64) < 0
        )
}

/// The global pointer that the code of a body holds at each place.
///
/// o32 code gives it alone: the preamble opens the function, so its own
/// address is the one that `t9` holds. In n32 and n64 code, the code before
/// the preamble leaves more than one place where the function can start.
/// Every function of a link that has one global offset table forms the same
/// pointer, so the start that gives the pointer most functions agree on is
/// the right one.
pub struct GlobalPointers<'a> {
    insns: &'a [Insn],
    /// Each making of the pointer in n32 and n64 code, with the index where
    /// its function starts and the pointer.
    setups: Vec<(PointerSetup, usize, u64)>,
}

impl<'a> GlobalPointers<'a> {
    /// How far into a function its `lui` can stand, in bytes, after an
    /// early return or in a late frame.
    const MOST_TO_HIGH: u64 = 0x1000;

    /// The global pointers of `insns`, one function or the code of a whole
    /// image.
    pub fn of(insns: &'a [Insn]) -> Self {
        let mode = insns.iter().map(mode_of).find(|&mode| mode != Mode::Bits32);
        let Some(mode) = mode else { return Self { insns, setups: Vec::new() } };
        let pointer = |setup: &PointerSetup, start: usize| {
            mode.address(insns[start].address.wrapping_add(setup.distance))
        };
        let found: Vec<PointerSetup> =
            (0..insns.len()).filter_map(|at| PointerSetup::at(insns, at)).collect();
        let mut votes: BTreeMap<u64, usize> = BTreeMap::new();
        for setup in &found {
            let named: std::collections::BTreeSet<u64> =
                setup.starts(insns).map(|start| pointer(setup, start)).collect();
            named.into_iter().for_each(|pointer| *votes.entry(pointer).or_default() += 1);
        }
        // The pointers that more than one function names, the likeliest
        // first. One of them less the distance is the exact start.
        let mut agreed: Vec<(u64, usize)> =
            votes.iter().map(|(&pointer, &count)| (pointer, count)).collect();
        agreed.retain(|&(_, count)| count > 1);
        agreed.sort_by_key(|&(pointer, count)| (core::cmp::Reverse(count), pointer));
        let named_start = |setup: &PointerSetup| {
            let lui = insns[setup.high].address;
            agreed.iter().find_map(|&(pointer, _)| {
                let start = mode.address(pointer.wrapping_sub(setup.distance));
                let reach = lui.checked_sub(start)?;
                let index = setup.high.checked_sub((reach / INSN_WIDTH as u64) as usize)?;
                (reach <= Self::MOST_TO_HIGH && insns[index].address == start)
                    .then_some((index, pointer))
            })
        };
        let mut setups: Vec<(PointerSetup, usize, u64)> = found
            .into_iter()
            .filter_map(|setup| {
                if let Some((start, pointer)) = named_start(&setup) {
                    return Some((setup, start, pointer));
                }
                // The first of the starts with the most votes.
                let start = setup
                    .starts(insns)
                    .rev_max_by_votes(|&start| votes.get(&pointer(&setup, start)).copied())?;
                let pointer = pointer(&setup, start);
                Some((setup, start, pointer))
            })
            .collect();
        setups.sort_by_key(|(setup, ..)| setup.made());
        Self { insns, setups }
    }

    /// The global pointer that the code at `index` holds, and the register
    /// it was made in.
    pub fn before(&self, index: usize) -> Option<(u64, il::Reg)> {
        if self.insns.get(index).is_none_or(|insn| mode_of(insn) == Mode::Bits32) {
            return global_pointer_before(self.insns, index);
        }
        let after = self.setups.partition_point(|(setup, ..)| setup.made() < index);
        let (setup, _, pointer) = self.setups.get(after.checked_sub(1)?)?;
        (index - setup.high <= MOST_WORDS_TO_START).then_some((*pointer, setup.register))
    }

    /// Each making of the pointer in n32 and n64 code.
    pub fn setups(&self) -> impl Iterator<Item = &PointerSetup> {
        self.setups.iter().map(|(setup, ..)| setup)
    }

    /// The start of each function of n32 or n64 code that makes the
    /// pointer, where a second function gives the same pointer from its own
    /// start.
    fn starts(&self) -> impl Iterator<Item = u64> {
        let agreed = |pointer: u64| {
            self.setups.iter().filter(|&&(_, _, other)| other == pointer).nth(1).is_some()
        };
        self.setups
            .iter()
            .filter(move |&&(_, _, pointer)| agreed(pointer))
            .map(|&(_, start, _)| self.insns[start].address)
            .collect::<Vec<_>>()
            .into_iter()
    }
}

/// The choice of the first item with the most votes.
trait MaxByVotes: Iterator + Sized {
    fn rev_max_by_votes<Votes: Fn(&Self::Item) -> Option<usize>>(
        self,
        votes: Votes,
    ) -> Option<Self::Item> {
        self.fold(None, |best: Option<(usize, Self::Item)>, item| {
            let count = votes(&item).unwrap_or(0);
            match best {
                Some((most, best)) if most >= count => Some((most, best)),
                _ => Some((count, item)),
            }
        })
        .map(|(_, item)| item)
    }
}

impl<I: Iterator> MaxByVotes for I {}

/// Code and where it lies, to read the words a table holds.
struct Image<'a> {
    memory: &'a Memory<'a>,
    code: core::ops::Range<u64>,
    arch: Mips32,
    /// The global pointers of the code whose tables are read.
    pointers: GlobalPointers<'a>,
}

impl Image<'_> {
    /// The pointer at `address`, or `None` where nothing loads.
    fn pointer(&self, address: u64) -> Option<u64> {
        Some(self.arch.read_pointer(self.memory.bytes(address, self.arch.pointer_width())?))
    }

    /// Report whether a case can start at `address`.
    fn holds_code_at(&self, address: u64) -> bool {
        address.is_multiple_of(INSN_WIDTH as u64) && self.code.contains(&address)
    }
}

/// What the words of a jump table hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entries {
    /// The address of each case.
    Addresses,
    /// The distance from the global pointer to each case.
    FromGlobalPointer { global_pointer: u64 },
}

/// How far back the parts of a table jump may lie. GCC puts them together
/// before the `jr`, but can move other work between them.
const TABLE_LOOK_BACK: usize = 16;

/// More cases than any `switch` a compiler turns into one table.
const MOST_CASES: usize = 1024;

/// How far from its jump a case may lie when no bound gives the number of
/// cases. A table is followed by other data, which this keeps from reading
/// as more cases.
const MOST_CASE_DISTANCE: u64 = 0x1_0000;

/// Read the table behind the `jr` at `insns[index]`.
fn read_jump_table(image: &Image<'_>, insns: &[Insn], index: usize) -> Option<JumpTable> {
    let jump = &insns[index];
    if !is(jump, Opcode::core_jr) || jump.kind != (InsnKind::Jump { target: None }) {
        return None;
    }
    let target_register = match operands_of(jump).as_slice() {
        [il::Operand::Reg(target)] => *target,
        _ => return None,
    };

    // The PIC shape adds the global pointer after the load.
    let (load_at, entries) = match last_write(insns, index, target_register)? {
        (at, insn) if loads_pointer(insn) => (at, Entries::Addresses),
        (at, insn) if adds_pointers(insn) => {
            let (global_pointer, pointer_register) = image.pointers.before(index)?;
            let (_, left, right) = three_registers(insn)?;
            let entry_register = match (left, right) {
                (left, entry) if left == pointer_register || left == GP => entry,
                (entry, right) if right == pointer_register || right == GP => entry,
                _ => return None,
            };
            let (load_at, load) = last_write(insns, at, entry_register)?;
            loads_pointer(load).then_some(())?;
            (load_at, Entries::FromGlobalPointer { global_pointer })
        }
        _ => return None,
    };

    // `lw rX, lo(rA)`, where `rA` is the table plus the case number.
    let (offset, indexed) = load_operands(&insns[load_at])?;
    let (sum_at, sum) = last_write(insns, load_at, indexed)?;
    if !adds_pointers(sum) {
        return None;
    }
    let (_, left, right) = three_registers(sum)?;
    let table_base = table_address(image, insns, sum_at, left, entries)
        .or_else(|| table_address(image, insns, sum_at, right, entries))?;
    let table = image.arch.mode().address(table_base.wrapping_add(offset));

    let bound = case_count(insns, index);
    let mut targets = Vec::new();
    let mut word = table;
    for _ in 0..bound.unwrap_or(MOST_CASES) {
        // The end of the section ends the table, as `Arith` in Lua for MIPS
        // ends `.rodata`.
        let Some(value) = image.pointer(word) else { break };
        let target = match entries {
            Entries::Addresses => value,
            Entries::FromGlobalPointer { global_pointer } => {
                image.arch.mode().address(global_pointer.wrapping_add(value))
            }
        };
        let near = target.abs_diff(jump.address) < MOST_CASE_DISTANCE;
        if !image.holds_code_at(target) || (bound.is_none() && !near) {
            break;
        }
        targets.push(target);
        word += image.arch.pointer_width() as u64;
    }

    (!targets.is_empty()).then_some(JumpTable { jump: jump.address, words: table..word, targets })
}

/// The address a register holds at `insns[before]`, when it is the base of
/// a table: a `lui` and `addiu` pair, a `lui` alone, or, in PIC code, a word
/// of the global offset table.
fn table_address(
    image: &Image<'_>,
    insns: &[Insn],
    before: usize,
    register: il::Reg,
    entries: Entries,
) -> Option<u64> {
    /// How far back the table's address may be made. A `switch` in a loop
    /// has it made once, before the loop: expat's `big2_attributeValueTok`
    /// for MIPS makes it 27 instructions before the jump.
    const BASE_LOOK_BACK: usize = 128;

    let (at, insn) = last_write_within(insns, before, register, BASE_LOOK_BACK)?;
    if let Some((_, high)) = upper_half(insn) {
        return Some(high);
    }
    match entries {
        // The upper half from `lui`, or, as GCC writes PIC code, the page
        // from a slot of the global offset table.
        _ if adds_to_pointer(insn) => {
            let operands = operands_of(insn);
            let [_, il::Operand::Reg(source), immediate] = operands.as_slice() else {
                return None;
            };
            let (source, low) = (*source, constant(immediate)?);
            let (source_at, _) = last_write(insns, at, source)?;
            let high = table_address(image, insns, source_at + 1, source, entries)?;
            Some(join_halves(image.arch.mode(), LowerHalf::Added, high, low))
        }
        Entries::FromGlobalPointer { global_pointer } if loads_pointer(insn) => {
            let (offset, _) = load_operands(insn)?;
            image.pointer(image.arch.mode().address(global_pointer.wrapping_add(offset)))
        }
        Entries::Addresses | Entries::FromGlobalPointer { .. } => None,
    }
}

/// The last instruction before `insns[before]` that writes `register`, with
/// its index, within [`TABLE_LOOK_BACK`] instructions.
///
/// A branch names a register it only reads, so it is stepped over.
fn last_write(insns: &[Insn], before: usize, register: il::Reg) -> Option<(usize, &Insn)> {
    last_write_within(insns, before, register, TABLE_LOOK_BACK)
}

/// [`last_write`], within `distance` instructions.
fn last_write_within(
    insns: &[Insn],
    before: usize,
    register: il::Reg,
    distance: usize,
) -> Option<(usize, &Insn)> {
    let from = before.saturating_sub(distance);
    (from..before).rev().map(|at| (at, &insns[at])).find(|(_, insn)| {
        insn.kind == InsnKind::Normal
            && may_name(insn, register)
            && !is_store(insn)
            && first_register(insn) == Some(register)
    })
}

/// Whether a register field of `insn` can hold `register`, without a lift,
/// which takes most of the time of a search.
fn may_name(insn: &Insn, register: il::Reg) -> bool {
    /// The low bit of the fields `rs`, `rt` and `rd`, of 5 bits each.
    const FIELDS: [u32; 3] = [21, 16, 11];
    let (il::Reg::General(number), hereticus_il::arch::Opcode::Mips(_, reader), Ok(word)) =
        (register, insn.opcode, insn.bytes().try_into())
    else {
        return true;
    };
    let word = reader.order().read_word(word);
    FIELDS.iter().any(|field| word >> field & 0x1f == u32::from(number))
}

/// Read `op rD, rS, rT` as its three registers.
pub fn three_registers(insn: &Insn) -> Option<(il::Reg, il::Reg, il::Reg)> {
    match operands_of(insn).as_slice() {
        [first, second, third] => Some((register(first)?, register(second)?, register(third)?)),
        _ => None,
    }
}

/// Read `lw rX, offset(rA)` as the offset and `rA`.
fn load_operands(insn: &Insn) -> Option<(u64, il::Reg)> {
    match operands_of(insn).as_slice() {
        [_, reference] => match access(reference)? {
            (Some(base), offset) => Some((offset, base)),
            _ => None,
        },
        _ => None,
    }
}

/// The number of cases, from the `sltiu rT, rX, n` that guards the table.
fn case_count(insns: &[Insn], index: usize) -> Option<usize> {
    insns[index.saturating_sub(TABLE_LOOK_BACK)..index].iter().rev().find_map(|insn| {
        if !is(insn, Opcode::core_sltiu) {
            return None;
        }
        let bound = match operands_of(insn).as_slice() {
            [_, _, bound] => constant(bound)?,
            _ => return None,
        };
        usize::try_from(bound).ok().filter(|&n| n <= MOST_CASES)
    })
}

/// How far back the start of a function may lie. A `switch` sits deep in a
/// long function more often than not.
const MOST_WORDS_TO_START: usize = 4096;

/// The global pointer of the function that holds `insns[index]`, and the
/// register it is in, from the `_gp_disp` preamble at its start.
///
/// The preamble adds the distance to the global pointer to `t9`, which holds
/// the address of the function, and that is the address of its `lui`.
fn global_pointer_before(insns: &[Insn], index: usize) -> Option<(u64, il::Reg)> {
    let from = index.saturating_sub(MOST_WORDS_TO_START);
    (from..index).rev().find_map(|at| {
        if !is_gp_disp_preamble(&insns[at..]) {
            return None;
        }
        let (high, low) = (&insns[at], &insns[at + 1]);
        let loaded = constant_pair_register(high, low)?;
        let (_, upper) = upper_half(high)?;
        let immediate = match operands_of(low).as_slice() {
            [_, _, immediate] => constant(immediate)?,
            _ => return None,
        };
        let distance = join_halves(Mode::Bits32, LowerHalf::Added, upper, immediate);
        let global_pointer = u64::from((high.address as u32).wrapping_add(distance as u32));
        let register = insns[at + 2..]
            .iter()
            .take(TABLE_LOOK_BACK)
            .find(|insn| joins_to_callee_address(insn, loaded))
            .and_then(first_register)?;
        Some((global_pointer, register))
    })
}

/// Read `lui rX, hi` as the register and the value it loads, as an address:
/// a register of 64 bits holds the sign of the word above it.
pub fn upper_half(insn: &Insn) -> Option<(il::Reg, u64)> {
    if !is(insn, Opcode::core_lui) {
        return None;
    }
    match operands_of(insn).as_slice() {
        [il::Operand::Reg(register), high] => {
            let word = (constant(high)? & 0xffff) << 16;
            let value = i64::from(word as u32 as i32) as u64;
            Some((*register, mode_of(insn).address(value)))
        }
        _ => None,
    }
}

/// How a lower half joins an upper half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LowerHalf {
    /// By `addiu`, which adds it signed.
    Added,
    /// By `ori`, which puts it in the low 16 bits.
    Ored,
}

impl LowerHalf {
    /// How `insn` joins its lower half: an `ori` puts it in, and anything
    /// else adds it.
    pub fn of(insn: &Insn) -> Self {
        if is(insn, Opcode::core_ori) { Self::Ored } else { Self::Added }
    }
}

/// Join an upper half and a lower half as `joined` says, in code of `mode`.
///
/// A negative `addiu` immediate reads as a 64-bit two's complement, so
/// wrapping arithmetic on the bits of a pointer gives the address the
/// processor forms.
pub fn join_halves(mode: Mode, joined: LowerHalf, high: u64, low: u64) -> u64 {
    match joined {
        LowerHalf::Ored => high | (low & 0xffff),
        LowerHalf::Added => mode.address(high.wrapping_add(low)),
    }
}

/// Report whether an instruction stores, which reads its first operand
/// rather than writing it.
pub fn is_store(insn: &Insn) -> bool {
    matches!(
        rabbitizer_opcode(insn),
        Some(
            Opcode::core_sb
                | Opcode::core_sh
                | Opcode::core_sw
                | Opcode::core_swl
                | Opcode::core_swr
                | Opcode::core_sc
                | Opcode::core_swc1
                | Opcode::core_sdc1
                | Opcode::core_swc2
                | Opcode::core_sdc2
                | Opcode::core_sd
                | Opcode::core_sdl
                | Opcode::core_sdr
                | Opcode::core_scd
        )
    ) || matches!(
        decoded(insn),
        Some(Decoded::Mips64(Op64::StoreIndexed(_) | Op64::Saa | Op64::Saad | Op64::Dmtc2))
    )
}

/// Report whether an instruction is `addu rD, loaded, t9` in either operand
/// order, which is what forms the PIC global pointer.
fn joins_to_callee_address(insn: &Insn, loaded: il::Reg) -> bool {
    if !adds_pointers(insn) {
        return false;
    }
    matches!(
        three_registers(insn),
        Some((_, left, right)) if (left == loaded && right == T9) || (left == T9 && right == loaded)
    )
}

/// `or at, at, zero`, which does nothing.
const MOVE_AT_AT: u32 = 0x0020_0825;

/// How many instructions a call to `_mcount` takes: see [`is_mcount_call`].
const MCOUNT_CALL_LEN: usize = 4;

/// How many instructions a function runs from the one that makes its frame to
/// its call to `_mcount`: a save of each register that the ABI preserves, and
/// a few that the compiler moved up.
const MOST_BEFORE_MCOUNT: usize = 16;

fn word_of(arch: &Mips32, insn: &Insn) -> Option<u32> {
    Some(arch.order().read_word(insn.bytes().try_into().ok()?))
}

/// Whether `body` opens with the call to `_mcount` that `gcc -pg` puts in
/// each function, as the Linux kernel does to trace them:
///
/// ```text
/// move  at, ra
/// move  t4, zero      ; or addiu t4, sp, N, where the function saved ra
/// jal   _mcount
/// addiu sp, sp, -8
/// ```
///
/// The calls of n32 and n64 move no stack pointer, so a `nop` fills the
/// delay slot.
fn is_mcount_call(arch: &Mips32, body: &[Insn]) -> bool {
    if arch.is_64() {
        return is_mcount_call_64(arch, body);
    }
    /// `addu at, ra, zero` and `or at, ra, zero`.
    const SAVES_RA: [u32; 2] = [0x03e0_0821, 0x03e0_0825];
    /// `addu t4, zero, zero` and `or t4, zero, zero`.
    const NO_SAVED_RA: [u32; 2] = [0x0000_6021, 0x0000_6025];
    /// `addiu t4, sp, N`, without N.
    const SAVED_RA: u32 = 0x27ac;
    /// `addiu sp, sp, -8`.
    const PUSHES_TWO_WORDS: u32 = 0x27bd_fff8;
    let [saves, slot, call, push, ..] = body else { return false };
    matches!(call.kind, InsnKind::Call { .. })
        && word_of(arch, saves).is_some_and(|word| SAVES_RA.contains(&word))
        && word_of(arch, slot)
            .is_some_and(|word| NO_SAVED_RA.contains(&word) || word >> 16 == SAVED_RA)
        && word_of(arch, push) == Some(PUSHES_TWO_WORDS)
}

/// [`is_mcount_call`] of MIPS64 code.
fn is_mcount_call_64(arch: &Mips32, body: &[Insn]) -> bool {
    /// `daddu at, ra, zero` and `or at, ra, zero`.
    const SAVES_RA: [u32; 2] = [0x03e0_082d, 0x03e0_0825];
    /// `daddu t0, zero, zero` and `or t0, zero, zero`: `t0` of n64 is
    /// register 12.
    const NO_SAVED_RA: [u32; 2] = [0x0000_602d, 0x0000_6025];
    /// `daddiu t0, sp, N`, without N.
    const SAVED_RA: u32 = 0x67ac;
    let [saves, slot, call, ..] = body else { return false };
    matches!(call.kind, InsnKind::Call { .. })
        && word_of(arch, saves).is_some_and(|word| SAVES_RA.contains(&word))
        && word_of(arch, slot)
            .is_some_and(|word| NO_SAVED_RA.contains(&word) || word >> 16 == SAVED_RA)
}

/// The index in `body` of the call to `_mcount` that follows the frame
/// `body` opens with, with no branch between.
fn mcount_call_after_a_frame(arch: &Mips32, body: &[Insn]) -> Option<usize> {
    if !arch.is_prologue(body.first()?) {
        return None;
    }
    (1..body.len().min(MOST_BEFORE_MCOUNT + 1))
        .take_while(|&index| body[index - 1].kind == InsnKind::Normal)
        .take_while(|&index| !arch.is_dead_end(&body[index - 1]))
        .find(|&index| is_mcount_call(arch, &body[index..]))
}

/// The stack and frame pointers.
pub const SP: u8 = 29;

#[cfg(test)]
mod tests {
    use super::*;

    use crate::arch::decode_all;
    use hereticus_il::arch::DecodeError;

    /// Decode one instruction from a little-endian word at address 0.
    fn decode_one(word: u32) -> Insn {
        Mips32::LITTLE.decode(&word.to_le_bytes(), 0, 0).expect("bytes must decode")
    }

    /// Encodings from `llvm-mc --triple=mips --show-encoding`, as words.
    mod words {}

    /// Go checks its stack first: `lw $1, 8($30)` and `sltu $1, $1, $sp`.
    #[rstest::rstest]
    #[case::go(0x8fc1_0008, 0x003d_082b, true)]
    #[case::another_base(0x8fa1_0008, 0x003d_082b, false)] // lw $1, 8($sp)
    #[case::another_offset(0x8fc1_000c, 0x003d_082b, false)] // lw $1, 12($30)
    #[case::another_compare(0x8fc1_0008, 0x0022_082b, false)] // sltu $1, $1, $2
    fn the_go_stack_check_opens_a_function(
        #[case] load: u32,
        #[case] compare: u32,
        #[case] opens: bool,
    ) {
        let body = [decode_one(load), decode_one(compare)];
        assert_eq!(Mips32::LITTLE.is_function_entry(&body), opens);
    }

    fn decoded_at(base: u64, words: &[u32]) -> Vec<Insn> {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        decode_all(&Mips32::LITTLE, &code, base).0
    }

    /// The code of n64 from `words` at 0x1_0000.
    fn n64(words: &[u32]) -> Vec<Insn> {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, error) = decode_all(&Mips32::BIG_N64, &code, 0x1_0000);
        assert_eq!(error, None);
        insns
    }

    const NOP: u32 = 0;
    const JR_RA: u32 = 0x03e0_0008;
    /// `daddiu sp, sp, -0x10`.
    const FRAME_64: u32 = 0x67bd_fff0;
    /// `lui gp, 3` and `daddu gp, gp, t9`.
    const GP_HIGH: [u32; 2] = [0x3c1c_0003, 0x0399_e02d];
    /// `daddiu gp, gp, low`.
    const fn gp_low(low: u16) -> u32 {
        0x679c_0000 | low as u32
    }

    /// Two functions name one pointer, 0x4_1000. The third makes its frame
    /// after an early return, and the pointer still names its start.
    #[test]
    fn a_late_frame_is_inside_the_function_that_the_pointer_names() {
        let words = [
            FRAME_64, // 0x1_0000
            GP_HIGH[0],
            GP_HIGH[1],
            gp_low(0x1000),
            JR_RA,
            NOP,
            FRAME_64, // 0x1_0018
            GP_HIGH[0],
            GP_HIGH[1],
            gp_low(0x0fe8),
            JR_RA,
            NOP,
            0x1085_0003, // 0x1_0030: beq a0, a1, to the frame
            NOP,
            JR_RA,
            NOP,
            FRAME_64,
            GP_HIGH[0],
            GP_HIGH[1],
            gp_low(0x0fd0),
            NOP,
        ];
        let insns = n64(&words);
        let pointers = GlobalPointers::of(&insns);
        assert_eq!(pointers.starts().collect::<Vec<_>>(), [0x1_0000, 0x1_0018, 0x1_0030]);
        assert_eq!(pointers.before(words.len() - 1), Some((0x4_1000, il::Reg::General(28))));
    }

    /// One making of the pointer that no other function agrees with names no
    /// start.
    #[test]
    fn a_lone_global_pointer_names_no_start() {
        let insns = n64(&[FRAME_64, GP_HIGH[0], GP_HIGH[1], gp_low(0x1000)]);
        assert_eq!(GlobalPointers::of(&insns).starts().count(), 0);
        assert_eq!(GlobalPointers::of(&n64(&[NOP])).setups().count(), 0);
        assert_eq!(GlobalPointers::of(&[]).setups().count(), 0);
    }

    /// `lui`, `daddiu`, `dsll`, `daddiu`, `dsll`, `daddiu` build one address
    /// of 64 bits, as a kernel for Octeon does.
    #[test]
    fn an_address_built_in_four_parts_is_found_with_its_parts() {
        let insns = n64(&[
            0x3c02_a800, // lui v0, 0xa800
            0x6442_0000, // daddiu v0, v0, 0
            0x0002_1438, // dsll v0, v0, 16
            0x6442_2061, // daddiu v0, v0, 0x2061
            0x0002_1438, // dsll v0, v0, 16
            0x6442_1230, // daddiu v0, v0, 0x1230
        ]);
        let found = long_addresses(&insns);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].address, 0xa800_0000_2061_1230);
        assert_eq!(found[0].last(), 5);
        // A 32-bit `lui` pair is no address of four parts.
        assert!(long_addresses(&n64(&[0x3c02_0001, 0x6442_0010])).is_empty());
    }

    /// `move at, ra`, `move t4, zero`, `jal`, `addiu sp, sp, -8`.
    const MCOUNT: [u32; 4] = [0x03e0_0825, 0x0000_6025, 0x0c04_5c3c, 0x27bd_fff8];
    /// The same, where `t4` holds where the function saved `ra`.
    const MCOUNT_IN_FRAME: [u32; 4] = [0x03e0_0821, 0x27ac_0014, 0x0c04_5c3c, 0x27bd_fff8];
    /// `addiu sp, sp, -0x18` and `sw ra, 0x14(sp)`.
    const FRAME: [u32; 2] = [0x27bd_ffe8, 0xafbf_0014];

    /// The call to `_mcount` opens a function, or the frame before it does.
    /// The stack pointer that the call itself moves opens none.
    #[rstest::rstest]
    #[case::first(&[&MCOUNT[..]], &[0])]
    #[case::after_a_frame(&[&FRAME[..], &MCOUNT_IN_FRAME], &[0])]
    #[case::two(&[&FRAME[..], &MCOUNT_IN_FRAME, &[0x000c_000d], &MCOUNT], &[0, 0x1c])]
    #[case::before_a_frame(&[&MCOUNT[..], &FRAME], &[0])]
    #[case::cut_short(&[&MCOUNT[..3]], &[])]
    #[case::another_push(&[&MCOUNT[..3], &[0x27bd_fff0]], &[])]
    #[case::no_call(&[&MCOUNT[..2], &[0, 0x27bd_fff8]], &[])]
    #[case::frame_alone(&[&FRAME[..]], &[])]
    #[case::empty(&[], &[])]
    fn a_call_to_mcount_opens_a_function(#[case] words: &[&[u32]], #[case] entries: &[u64]) {
        let body = decoded_at(0, &words.concat());
        assert_eq!(Mips32::LITTLE.function_entries(&body), entries);
    }

    #[test]
    fn a_far_frame_is_of_another_function() {
        let far = [0x0040_2025; MOST_BEFORE_MCOUNT + 1];
        let body = decoded_at(0, &[&FRAME[..], &far, &MCOUNT].concat());
        let start = 4 * (FRAME.len() + far.len()) as u64;
        assert_eq!(Mips32::LITTLE.function_entries(&body), [start]);
    }

    /// The kernel forms the address of a label where the code runs, as
    /// `_THIS_IP_`, and that names no function.
    #[test]
    fn code_that_forms_where_it_runs_names_no_data() {
        let space = AddressSpace::of_raw_image(0, 0x1_0000);
        // lui a0, 0; addiu a0, a0, 0x1000
        let named = |base| {
            let body = decoded_at(base, &[0x3c04_0000, 0x2484_1000]);
            Mips32::LITTLE.data_addresses(&[], &body, &space, &Memory::new(&[]))
        };
        assert_eq!(named(0x2000), [0x1000]);
        assert!(named(0x1000).is_empty());
        assert!(named(0x0ff0).is_empty());
    }

    /// The quick test never rules out a register that the lift names first.
    #[test]
    fn the_first_register_is_in_a_field_of_the_word() {
        bolero::check!().with_type::<u32>().for_each(|&word| {
            for arch in [Mips32::LITTLE, Mips32::BIG] {
                let bytes = arch.order().read_word(word.to_ne_bytes()).to_ne_bytes();
                let insn = arch.decode(&bytes, 0, 0).expect("bytes must decode");
                if insn.kind == InsnKind::Normal
                    && let Some(register) = first_register(&insn)
                {
                    assert!(may_name(&insn, register), "{word:#x} {insn:?}");
                }
            }
        });
    }

    #[test]
    fn only_a_bug_is_a_dead_end() {
        assert!(Mips32::LITTLE.is_dead_end(&decode_one(0x000c_000d)), "break 12");
        assert!(!Mips32::LITTLE.is_dead_end(&decode_one(0x0007_000d)), "break 7");
        assert!(!Mips32::LITTLE.is_dead_end(&decode_one(0x0000_0034)), "teq zero, zero");
    }

    #[test]
    fn a_move_of_at_to_itself_is_padding() {
        assert!(Mips32::LITTLE.is_padding(&decode_one(0x0020_0825)), "move at, at");
        assert!(!Mips32::LITTLE.is_padding(&decode_one(0x0040_0825)), "move at, v0");
    }

    /// `jr` through any other register is a tail call or a switch, which
    /// leaves the block but does not end the function the way a return does.
    #[test]
    fn jr_through_another_register_is_an_indirect_jump() {
        assert_eq!(decode_one(0x0320_0008).kind, InsnKind::Jump { target: None });
    }

    /// The ABI calls through `t9`, so `jr t9` is a tail call, and `jr` through
    /// another register dispatches a `switch`.
    #[test]
    fn only_jr_t9_is_a_tail_call() {
        assert!(Mips32::LITTLE.is_tail_call(&decode_one(0x0320_0008)), "jr t9");
        assert!(!Mips32::LITTLE.is_tail_call(&decode_one(0x0040_0008)), "jr v0");
        assert!(!Mips32::LITTLE.is_tail_call(&decode_one(0x03e0_0008)), "jr ra");
    }

    /// Read the jump tables of big-endian code at `base`.
    fn tables_in(words: &[u32], base: u64) -> Vec<JumpTable> {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, base);
        let regions = [(base, code.as_slice())];
        Mips32::BIG.jump_tables(&Memory::new(&regions), base..base + code.len() as u64, &insns)
    }

    /// Code that is not PIC holds the address of each case. The `sltiu`
    /// bound says how many there are.
    fn absolute_switch(bound: u32) -> Vec<u32> {
        vec![
            0x2c83_0000 | bound, // 0x00 sltiu v1, a0, bound
            0x1060_000a,         // 0x04 beqz v1, 0x30
            0x0004_1880,         // 0x08 sll v1, a0, 2
            0x3c02_8000,         // 0x0c lui v0, 0x8000
            0x2442_0040,         // 0x10 addiu v0, v0, 0x40
            0x0043_1021,         // 0x14 addu v0, v0, v1
            0x8c42_0000,         // 0x18 lw v0, 0(v0)
            0x0040_0008,         // 0x1c jr v0
            0,                   // 0x20 nop
            0x03e0_0008,         // 0x24 case 0: jr ra
            0,                   // 0x28 nop
            0x03e0_0008,         // 0x2c case 1: jr ra
            0,                   // 0x30 nop
            0x03e0_0008,         // 0x34 jr ra
            0,                   // 0x38 nop
            0,                   // 0x3c nop
            0x8000_0024,         // 0x40 the table
            0x8000_002c,         // 0x44
            0x8000_0030,         // 0x48
            0x8000_0024,         // 0x4c past the bound
        ]
    }

    #[test]
    fn reads_a_table_of_case_addresses() {
        assert_eq!(
            tables_in(&absolute_switch(3), 0x8000_0000),
            [JumpTable {
                jump: 0x8000_001c,
                words: 0x8000_0040..0x8000_004c,
                targets: vec![0x8000_0024, 0x8000_002c, 0x8000_0030],
            }]
        );
    }

    /// The end of what loads ends a table, even before its bound.
    #[test]
    fn the_end_of_memory_ends_the_table() {
        let words = absolute_switch(4);
        assert_eq!(
            tables_in(&words[..19], 0x8000_0000)[0].targets,
            [0x8000_0024, 0x8000_002c, 0x8000_0030]
        );
    }

    /// GCC's PIC table: the page from a GOT slot, plus a low half.
    #[test]
    fn reads_a_table_on_a_page_from_the_global_offset_table() {
        let words = [
            0x3c1c_0000_u32, // 0x00 lui gp, 0
            0x279c_7ff0,     // 0x04 addiu gp, gp, 0x7ff0: gp is 0x7ff0
            0x0399_e021,     // 0x08 addu gp, gp, t9
            0x2c62_0002,     // 0x0c sltiu v0, v1, 2
            0x0003_2080,     // 0x10 sll a0, v1, 2
            0x8f82_8050,     // 0x14 lw v0, -0x7fb0(gp): the slot at 0x40
            0x2442_0010,     // 0x18 addiu v0, v0, 0x10: the table at 0x58
            0x0044_1021,     // 0x1c addu v0, v0, a0
            0x8c42_0000,     // 0x20 lw v0, 0(v0)
            0x005c_1021,     // 0x24 addu v0, v0, gp
            0x0040_0008,     // 0x28 jr v0
            0,               // 0x2c nop
            0x03e0_0008,     // 0x30 case 0: jr ra
            0,               // 0x34 nop
            0x03e0_0008,     // 0x38 case 1: jr ra
            0,               // 0x3c nop
            0x0000_0048,     // 0x40 the slot: the page is 0x48
            0,               // 0x44
            0,               // 0x48
            0,               // 0x4c
            0,               // 0x50
            0,               // 0x54
            0xffff_8040,     // 0x58 the table: 0x30 - gp
            0xffff_8048,     // 0x5c 0x38 - gp
        ];
        assert_eq!(
            tables_in(&words, 0),
            [JumpTable { jump: 0x28, words: 0x58..0x60, targets: vec![0x30, 0x38] }]
        );
    }

    /// A word that is no address of code ends the table early.
    #[test]
    fn a_word_that_is_no_case_ends_the_table() {
        let mut words = absolute_switch(4);
        words[17] = 0x1234_5678;
        assert_eq!(tables_in(&words, 0x8000_0000)[0].targets, [0x8000_0024]);
    }

    /// A `jr` whose register is not loaded from a table is left alone.
    #[test]
    fn a_jump_through_a_pointer_is_no_table() {
        let mut words = absolute_switch(3);
        words[6] = 0x0080_1021; // addu v0, a0, zero
        assert!(tables_in(&words, 0x8000_0000).is_empty());
        let mut words = absolute_switch(3);
        words[7] = 0x03e0_0008; // jr ra
        assert!(tables_in(&words, 0x8000_0000).is_empty());
    }

    /// A `switch` in a loop has its table's page loaded once, before the
    /// loop, far from the jump.
    #[test]
    fn reads_a_table_whose_page_was_loaded_long_before() {
        let mut words = vec![
            0x3c02_0000_u32, // 0x00 lui v0, 0
            0x2442_7ff0,     // 0x04 addiu v0, v0, 0x7ff0: gp is 0x7ff0
            0x0059_0821,     // 0x08 addu at, v0, t9
            0x8c22_8098,     // 0x0c lw v0, -0x7f68(at): the slot at 0x88
        ];
        words.extend([0x0100_4025; 20]); // 0x10 or t0, t0, zero, twenty times
        words.extend([
            0x0004_1880, // 0x60 sll v1, a0, 2
            0x0062_1821, // 0x64 addu v1, v1, v0
            0x8c63_0010, // 0x68 lw v1, 0x10(v1)
            0x0023_1821, // 0x6c addu v1, at, v1
            0x0060_0008, // 0x70 jr v1
            0,           // 0x74 nop
            0x03e0_0008, // 0x78 case 0: jr ra
            0,           // 0x7c nop
            0x03e0_0008, // 0x80 case 1: jr ra
            0,           // 0x84 nop
            0x0000_0080, // 0x88 the slot: the table's page
            0,           // 0x8c
            0xffff_8088, // 0x90 the table: 0x78 - gp
            0xffff_8090, // 0x94 0x80 - gp
            0x1000_0000, // 0x98 no case
        ]);
        assert_eq!(
            tables_in(&words, 0),
            [JumpTable { jump: 0x70, words: 0x90..0x98, targets: vec![0x78, 0x80] }]
        );
    }

    /// PIC code finds the table through the global offset table, and holds
    /// the distance from the global pointer to each case. With no bound, the
    /// table ends at the first word that is not a case.
    #[test]
    fn reads_a_table_of_distances_from_the_global_pointer() {
        let words = [
            0x3c02_0000, // 0x00 lui v0, 0
            0x2442_7ff0, // 0x04 addiu v0, v0, 0x7ff0: gp is 0x7ff0
            0x0059_0821, // 0x08 addu at, v0, t9
            0x0004_1880, // 0x0c sll v1, a0, 2
            0x8c22_8050, // 0x10 lw v0, -0x7fb0(at): the slot at 0x40
            0x0062_1821, // 0x14 addu v1, v1, v0
            0x8c63_0010, // 0x18 lw v1, 0x10(v1)
            0x0023_1821, // 0x1c addu v1, at, v1
            0x0060_0008, // 0x20 jr v1
            0,           // 0x24 nop
            0x03e0_0008, // 0x28 case 0: jr ra
            0,           // 0x2c nop
            0x03e0_0008, // 0x30 case 1: jr ra
            0,           // 0x34 nop
            0,           // 0x38
            0,           // 0x3c
            0x0000_0048, // 0x40 the slot: the table's page
            0,           // 0x44
            0,           // 0x48
            0,           // 0x4c
            0,           // 0x50
            0,           // 0x54
            0xffff_8038, // 0x58 the table: 0x28 - gp
            0xffff_8040, // 0x5c 0x30 - gp
            0x1000_0000, // 0x60 no case
        ];
        assert_eq!(
            tables_in(&words, 0),
            [JumpTable { jump: 0x20, words: 0x58..0x60, targets: vec![0x28, 0x30] }]
        );
    }

    /// PIC code calls through a slot at the global pointer plus an offset,
    /// and the preamble gives the global pointer.
    #[test]
    fn a_call_through_the_global_offset_table_names_its_slot() {
        use crate::arch::CallTarget;

        let words = [
            0x3c02_0000_u32, // 0x00 lui v0, 0
            0x2442_7ff0,     // 0x04 addiu v0, v0, 0x7ff0: gp is 0x7ff0
            0x0059_8821,     // 0x08 addu s1, v0, t9
            0x8e39_8010,     // 0x0c lw t9, -0x7ff0(s1): the slot at 0x0
            0x0320_f809,     // 0x10 jalr t9
            0,               // 0x14 nop
            0x0c00_0010,     // 0x18 jal 0x40
            0,               // 0x1c nop
            0x0320_f809,     // 0x20 jalr t9: t9 still holds the slot's callee
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0);
        assert_eq!(
            Mips32::BIG.call_targets(&insns),
            [
                (4, Some(CallTarget::Slot(0))),
                (6, Some(CallTarget::Address(0x40))),
                (8, Some(CallTarget::Slot(0))),
            ]
        );
    }

    /// PIC code reads a local address from the global offset table and adds
    /// its lower half. Other code joins two halves. The `_gp_disp` pair and
    /// an address bound for `t9` are no data.
    #[test]
    fn data_addresses_come_from_the_table_or_from_two_halves() {
        let words = [
            0x3c02_0000_u32, // 0x00 lui v0, 0
            0x2442_7ff0,     // 0x04 addiu v0, v0, 0x7ff0: gp is 0x7ff0
            0x0059_8821,     // 0x08 addu s1, v0, t9
            0x8e25_9000,     // 0x0c lw a1, -0x7000(s1): the slot at 0xff0
            0x24a5_0010,     // 0x10 addiu a1, a1, 0x10
            0x3c04_8000,     // 0x14 lui a0, 0x8000
            0x2484_0040,     // 0x18 addiu a0, a0, 0x40
            0x2499_0008,     // 0x1c addiu t9, a0, 0x8
        ];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        let (insns, _) = decode_all(&Mips32::BIG, &code, 0);
        let table = 0x2000_u32.to_be_bytes();
        let regions = [(0xff0, table.as_slice())];
        let space = AddressSpace::from_ranges([0x0..0x1_0000, 0x8000_0000..0x8000_1000]);
        assert_eq!(
            Mips32::BIG.data_addresses(&code, &insns, &space, &Memory::new(&regions)),
            [0x2010, 0x8000_0040]
        );
        assert_eq!(
            Mips32::BIG.data_addresses(&code, &insns, &space, &Memory::new(&[])),
            [0x8000_0040],
            "an unread slot gives no address"
        );
    }

    /// `jal` holds the target's word index, which the region completes.
    #[test]
    fn jal_is_an_absolute_call_in_either_order() {
        let jal = 0x0c00_0800u32; // jal 0x2000
        let expected = Some(AbsoluteCall { offset: 0x2000, region: 1 << 28 });
        assert_eq!(Mips32::LITTLE.absolute_call(&jal.to_le_bytes()), expected);
        assert_eq!(Mips32::BIG.absolute_call(&jal.to_be_bytes()), expected);
    }

    /// Only `jal` names an absolute target of a call. `j` jumps, and `jalr`
    /// and `bal` do not hold one.
    #[test]
    fn other_words_are_not_absolute_calls() {
        for word in [0x0800_0800u32, 0x0320_f809, 0x0411_0004, 0x27bd_ffe8, 0] {
            assert_eq!(Mips32::LITTLE.absolute_call(&word.to_le_bytes()), None, "{word:#010x}");
        }
    }

    #[test]
    fn decode_all_advances_by_instruction_width() {
        let mut code = Vec::new();
        for word in [0x0085_1021u32, 0x03e0_0008, 0x0085_1021] {
            code.extend_from_slice(&word.to_le_bytes());
        }
        let (insns, err) = decode_all(&Mips32::LITTLE, &code, 0x1000);
        assert_eq!(err, None);
        let addresses: Vec<u64> = insns.iter().map(|insn| insn.address).collect();
        assert_eq!(addresses, vec![0x1000, 0x1004, 0x1008]);
    }

    #[test]
    fn decode_all_reports_trailing_partial_bytes() {
        let mut code = 0x0085_1021u32.to_le_bytes().to_vec();
        code.push(0xff);
        let (insns, err) = decode_all(&Mips32::LITTLE, &code, 0);
        assert_eq!(insns.len(), 1);
        assert_eq!(err, Some(DecodeError::Truncated));
    }

    #[test]
    fn decode_all_handles_empty_input() {
        let (insns, err) = decode_all(&Mips32::LITTLE, &[], 0);
        assert!(insns.is_empty());
        assert_eq!(err, None);
    }

    /// A zero word is `nop` on MIPS, so it is padding by name as well as by
    /// encoding.
    #[test]
    fn a_zero_word_is_padding() {
        let nop = decode_one(0x0000_0000);
        assert_eq!(hereticus_il::arch::printed_name(&nop), "nop");
        assert!(Mips32::LITTLE.is_padding(&nop));
        assert!(Mips32::LITTLE.trim_padding(&[0; 4]).is_empty());
    }

    #[test]
    fn trailing_padding_is_removed() {
        let mut code = 0x0085_1021u32.to_le_bytes().to_vec();
        code.extend_from_slice(&[0; 4]);
        assert_eq!(Mips32::LITTLE.trim_padding(&code), &code[..4]);
    }

    /// The `nop` in the delay slot of the last return belongs to the function.
    #[test]
    fn a_delay_slot_nop_is_kept() {
        // jr ra, nop in its slot, then two words of padding.
        let mut code = 0x03e0_0008u32.to_be_bytes().to_vec();
        code.extend_from_slice(&[0; 12]);
        assert_eq!(Mips32::BIG.trim_padding(&code), &code[..8]);
    }

    /// The same holds after a branch or a jump, and in either byte order.
    #[test]
    fn a_delay_slot_nop_is_kept_after_any_branch() {
        for word in [
            0x0800_0010u32, // j 0x40
            0x1000_ffff,    // b .
            0x1440_0003,    // bnez v0, . + 16
            0x0c00_0010,    // jal 0x40
            0x0320_f809,    // jalr t9
        ] {
            let mut little = word.to_le_bytes().to_vec();
            little.extend_from_slice(&[0; 8]);
            assert_eq!(Mips32::LITTLE.trim_padding(&little).len(), 8, "{word:#010x}");

            let mut big = word.to_be_bytes().to_vec();
            big.extend_from_slice(&[0; 8]);
            assert_eq!(Mips32::BIG.trim_padding(&big).len(), 8, "{word:#010x}");
        }
    }

    /// A branch whose slot holds real work loses only the padding after it.
    #[test]
    fn a_filled_delay_slot_is_not_padded_out() {
        let mut code = 0x03e0_0008u32.to_le_bytes().to_vec();
        code.extend_from_slice(&0x2402_0001u32.to_le_bytes()); // addiu v0, zero, 1
        code.extend_from_slice(&[0; 8]);
        assert_eq!(Mips32::LITTLE.trim_padding(&code), &code[..8]);
    }

    /// A word that does not decode after the last return is the gap before
    /// the next function, as the `nop` padding is.
    #[test]
    fn an_unreadable_word_after_the_return_is_trimmed() {
        let mut code = 0x03e0_0008u32.to_be_bytes().to_vec(); // jr ra
        code.extend_from_slice(&[0; 4]); // nop, in the delay slot
        code.extend_from_slice(&0xec00_0001u32.to_be_bytes()); // a reserved opcode
        assert_eq!(Mips32::BIG.trim_padding(&code), &code[..8]);
    }

    /// LLD fills the gap after a function with `sigrie 1`, which traps.
    #[test]
    fn the_padding_trap_after_the_return_is_trimmed() {
        let mut code = 0x03e0_0008u32.to_be_bytes().to_vec(); // jr ra
        code.extend_from_slice(&[0; 4]); // nop, in the delay slot
        code.extend_from_slice(&0x0417_0001u32.to_be_bytes());
        code.extend_from_slice(&0x0417_0001u32.to_be_bytes());
        assert_eq!(Mips32::BIG.trim_padding(&code), &code[..8]);
    }

    /// An unreadable word before real code is kept: only the end is trimmed.
    #[test]
    fn an_unreadable_word_inside_a_function_is_kept() {
        let mut code = 0xec00_0001u32.to_be_bytes().to_vec(); // a reserved opcode
        code.extend_from_slice(&0x2402_0001u32.to_be_bytes()); // addiu v0, zero, 1
        assert_eq!(Mips32::BIG.trim_padding(&code), &code[..]);
    }

    /// Code that ends without a branch keeps no `nop`.
    #[test]
    fn a_nop_after_plain_work_is_padding() {
        let mut code = 0x2402_0001u32.to_be_bytes().to_vec();
        code.extend_from_slice(&[0; 4]);
        assert_eq!(Mips32::BIG.trim_padding(&code), &code[..4]);
    }

    /// Padding inside a function is not padding, so it must stay.
    #[test]
    fn padding_before_real_code_is_kept() {
        let mut code = vec![0u8; 4];
        code.extend_from_slice(&0x0085_1021u32.to_le_bytes());
        assert_eq!(Mips32::LITTLE.trim_padding(&code), &code[..], "only the end is trimmed");
    }

    #[test]
    fn a_prologue_is_recognized_by_the_frame_it_makes() {
        // addiu sp, sp, -0x20
        let allocate = decode_one(0x27bd_ffe0);
        assert!(Mips32::LITTLE.is_prologue(&allocate));

        let add = decode_one(0x0085_1021);
        assert!(!Mips32::LITTLE.is_prologue(&add));
    }

    /// Releasing the frame ends a function; it must not be read as opening
    /// one, or every function start lands on the function before it.
    #[test]
    fn releasing_the_frame_is_not_a_prologue() {
        // addiu sp, sp, 0x28, the unwind that pairs with the allocation.
        let release = decode_one(0x27bd_0028);
        assert!(!Mips32::LITTLE.is_prologue(&release));
    }

    /// Saving the return address happens inside the prologue, not at its
    /// start, so it must not be taken for the start.
    #[test]
    fn saving_the_return_address_is_not_the_start() {
        // sw ra, 0x14(sp)
        let save_ra = decode_one(0xafbf_0014);
        assert_eq!(save_ra.to_string(), "sw ra, 0x14(sp)");
        assert!(!Mips32::LITTLE.is_prologue(&save_ra));
    }

    /// Adjusting another register, or adding to the stack pointer from
    /// somewhere else, is ordinary work.
    #[test]
    fn another_stack_adjustment_is_not_a_prologue() {
        // addiu a2, sp, 0x18, which takes the address of a frame slot.
        let address_of = decode_one(0x27a6_0018);
        assert!(!Mips32::LITTLE.is_prologue(&address_of));
    }

    /// The `_gp_disp` pair opens a PIC function, so the function starts two
    /// words before its prologue.
    #[test]
    fn the_global_pointer_pair_counts_as_a_preamble() {
        // lui v0, 0x0 then addiu v0, v0, 0x0.
        let pair = [decode_one(0x3c02_0000), decode_one(0x2442_0000)];
        assert_eq!(Mips32::LITTLE.preamble_before_prologue(&pair), 2);
    }

    /// The pair must share one register, or the two words are unrelated and
    /// the second is an ordinary add.
    #[test]
    fn a_pair_on_two_registers_is_not_a_preamble() {
        // lui v0, 0x0 then addiu v1, v1, 0x0: different registers.
        let pair = [decode_one(0x3c02_0000), decode_one(0x2463_0000)];
        assert_eq!(Mips32::LITTLE.preamble_before_prologue(&pair), 0);
    }

    /// A linked file holds the real distance to the global offset table, so
    /// the pair opens the function whatever its values.
    #[test]
    fn a_linked_pair_counts_as_a_preamble() {
        // lui v0, 0x4 then addiu v0, v0, -0x6ff8, as ld.lld links zlib.
        let pair = [decode_one(0x3c02_0004), decode_one(0x2442_9008)];
        assert_eq!(Mips32::LITTLE.preamble_before_prologue(&pair), 2);
    }

    /// Ordinary work before a prologue belongs to the function before it.
    #[test]
    fn plain_instructions_are_not_a_preamble() {
        let pair = [decode_one(0x0085_1021), decode_one(0x0085_1021)];
        assert_eq!(Mips32::LITTLE.preamble_before_prologue(&pair), 0);
    }

    /// A function at the very start of an image has nothing before it, and the
    /// slice length is what stops the rule reading past the front.
    #[test]
    fn a_preamble_cannot_reach_past_the_start() {
        assert_eq!(Mips32::LITTLE.preamble_before_prologue(&[]), 0);
        assert_eq!(Mips32::LITTLE.preamble_before_prologue(&[decode_one(0x2442_0000)]), 0);
    }

    /// The trait's default says this architecture has no unwind index, which
    /// makes function recovery fall back to calls and returns.
    #[test]
    fn there_is_no_unwind_section() {
        assert_eq!(Mips32::LITTLE.unwind_section(), None);
    }

    /// Padding after an `eret` is padding, not the slot of a branch.
    #[test]
    fn padding_after_an_exception_return_is_trimmed() {
        let code: Vec<u8> =
            [0x2402_0001u32, 0x4200_0018, 0, 0].into_iter().flat_map(u32::to_le_bytes).collect();
        assert_eq!(Mips32::LITTLE.trim_padding(&code).len(), 8);
    }

    /// The bits `may_be_prologue` tests reject no word that opens a frame.
    #[test]
    fn a_word_the_bits_reject_opens_no_frame() {
        bolero::check!().with_type::<u32>().for_each(|&word| {
            for arch in [Mips32::LITTLE, Mips32::BIG] {
                let bytes = match arch.order() {
                    ByteOrder::Little => word.to_le_bytes(),
                    ByteOrder::Big => word.to_be_bytes(),
                };
                if !arch.may_be_prologue(&bytes)
                    && let Ok(insn) = arch.decode(&bytes, 0, 0)
                {
                    assert!(!arch.is_prologue(&insn), "{insn}");
                }
            }
        });
        let addiu = 0x27bd_ffe0_u32.to_be_bytes(); // addiu sp, sp, -0x20
        assert!(Mips32::BIG.may_be_prologue(&addiu));
        assert!(Mips32::BIG.is_prologue(&Mips32::BIG.decode(&addiu, 0, 0).unwrap()));
    }
}
