//! Where a function ends in x86 code, and what jumps say of it.

use super::{Insn, InsnKind, MOST_BYTES, Memory, X86, instruction};
use crate::arch::Recovery as _;
use hereticus_il::arch::Decoder as _;
use iced_x86::Mnemonic;
use std::collections::BTreeSet;

/// Farther than this, a jump leaves its function, or the part of it that the
/// compiler keeps together.
const FAR: u64 = 0x1_0000;

/// The boundary that compilers align functions to.
pub(super) const FUNCTION_ALIGNMENT: u64 = 16;

/// Fewer calls than this say too little of their callee. With four, code that
/// Go built for x86-64 gave nine false starts.
const FEWEST_CALLS: usize = 8;

/// See [`crate::arch::Recovery::comes_back`].
///
/// Linux tests a feature of the processor with a jump to `.altinstr_aux`,
/// where a test and two branches back choose the way on. The cold part of a
/// function ends with a jump back too.
pub(super) fn comes_back(arch: &X86, jump: &Insn, memory: &Memory<'_>) -> bool {
    /// More than the parts that come back mostly hold.
    const MOST_INSTRUCTIONS: usize = 32;
    let InsnKind::Jump { target: Some(target) } = jump.kind else { return false };
    if target.abs_diff(jump.address) < FAR {
        return false;
    }
    if ends_a_feature_test(jump, memory) {
        return true;
    }
    let mut address = target;
    for _ in 0..MOST_INSTRUCTIONS {
        let bytes = (1..=MOST_BYTES).rev().find_map(|length| memory.bytes(address, length));
        let Some(insn) = bytes.and_then(|bytes| arch.decode(bytes, 0, address).ok()) else {
            return false;
        };
        address += insn.bytes_len as u64;
        let returns_near = |target: u64| target.abs_diff(jump.address) < FAR;
        match insn.kind {
            InsnKind::Branch { target: Some(target) } if returns_near(target) => return true,
            InsnKind::Jump { target } => return target.is_some_and(returns_near),
            InsnKind::Return => return false,
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Branch { .. }
            | InsnKind::Call { .. } => {}
        }
    }
    false
}

/// Whether `jump` is the last branch of a test in `.altinstr_aux`:
///
/// ```text
/// test byte ptr [rip + capability], 0x10
/// jne  yes
/// jmp  no
/// ```
fn ends_a_feature_test(jump: &Insn, memory: &Memory<'_>) -> bool {
    /// The bytes of the test and of the branch before the jump.
    const TEST_LEN: u64 = 13;
    let before = jump.address.checked_sub(TEST_LEN);
    before
        .and_then(|address| memory.bytes(address, TEST_LEN as usize))
        .is_some_and(|bytes| bytes.starts_with(&[0xf6, 0x05]) && bytes[7..9] == [0x0f, 0x85])
}

/// See [`crate::arch::Recovery::fits_alignment`].
///
/// Code built for speed aligns each function, but the cold parts and the
/// initial code of a kernel are packed. So the known starts next to `address`
/// say which of the two it lies in. Where they are aligned, code after a
/// return that is not is a block that a patched branch reaches.
pub(super) fn fits_alignment(address: u64, starts: &BTreeSet<u64>) -> bool {
    /// The known starts to ask on each side.
    const NEIGHBOURS: usize = 8;
    /// The most of them that can be out of line, as code by hand is.
    const MOST_UNALIGNED: usize = 2;
    let is_aligned = |address: u64| address.is_multiple_of(FUNCTION_ALIGNMENT);
    if is_aligned(address) {
        return true;
    }
    let before = starts.range(..address).rev().take(NEIGHBOURS);
    let around: Vec<u64> =
        before.chain(starts.range(address..).take(NEIGHBOURS)).copied().collect();
    let unaligned = around.iter().filter(|&&start| !is_aligned(start)).count();
    around.len() < NEIGHBOURS || unaligned > MOST_UNALIGNED
}

/// See [`crate::arch::Recovery::calls_that_end_functions`].
///
/// Nothing names `__stack_chk_fail` in the image of a kernel, but the padding
/// after its calls shows it: a compiler aligns the function that comes next.
/// After a call that returns, only the start of some loops is aligned.
pub(super) fn calls_that_end_functions(arch: &X86, insns: &[Insn]) -> Vec<u64> {
    let pads_to_a_function = |index: usize| {
        let mut after = insns[index + 1..].iter();
        let next = after.by_ref().find(|insn| !arch.is_padding(insn));
        next.is_some_and(|next| {
            let is_padded = next.address != insns[index].address + insns[index].bytes_len as u64;
            is_padded && next.address.is_multiple_of(FUNCTION_ALIGNMENT)
        })
    };
    // Each call, as (callee, address, whether padding follows).
    let mut calls: Vec<(u64, u64, bool)> = insns
        .iter()
        .enumerate()
        .filter_map(|(index, insn)| match insn.kind {
            InsnKind::Call { target: Some(target) } => {
                Some((target, insn.address, pads_to_a_function(index)))
            }
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Call { .. }
            | InsnKind::Return => None,
        })
        .collect();
    calls.sort_unstable();
    calls
        .chunk_by(|before, after| before.0 == after.0)
        .filter(|calls| {
            let padded = calls.iter().filter(|&&(_, _, is_padded)| is_padded).count();
            calls.len() >= FEWEST_CALLS && 2 * padded > calls.len()
        })
        .flatten()
        .map(|&(_, address, _)| address)
        .collect::<BTreeSet<u64>>()
        .into_iter()
        .collect()
}

/// See [`crate::arch::Recovery::far_jump_targets`].
///
/// GCC moves the cold part of a function to a section of its own, where a
/// branch from the function reaches it, and code built with
/// `-mfunction-return` ends each function with `jmp __x86_return_thunk`,
/// which nothing calls.
///
/// A far jump also goes from one cold part back into the middle of its
/// function, and from a function into the middle of its cold part. So what
/// jumps of one function alone reach counts only where the code before it
/// ends as a cold part does, and where that code is no cold part of the same
/// function.
pub(super) fn far_jump_targets(arch: &X86, insns: &[Insn]) -> Vec<u64> {
    /// Data that reads as jumps reaches any place, but seldom one place so
    /// often.
    const FEWEST_FUNCTIONS: usize = 16;
    let mut near = Vec::new();
    // Each far jump, as (target, source, whether it is conditional).
    let mut far = Vec::new();
    for insn in insns {
        match insn.kind {
            InsnKind::Branch { target: Some(target) } | InsnKind::Jump { target: Some(target) }
                if target.abs_diff(insn.address) >= FAR =>
            {
                let on_condition = matches!(insn.kind, InsnKind::Branch { .. });
                far.push((target, insn.address, on_condition));
            }
            InsnKind::Branch { target: Some(target) } => near.push(target),
            InsnKind::Normal
            | InsnKind::Unknown
            | InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Call { .. }
            | InsnKind::Return => {}
        }
    }
    near.sort_unstable();
    far.sort_unstable();
    let mut boundaries = padded_boundaries(arch, insns);
    boundaries.extend(insns.iter().filter_map(|insn| match insn.kind {
        InsnKind::Call { target } => target,
        InsnKind::Normal
        | InsnKind::Unknown
        | InsnKind::Jump { .. }
        | InsnKind::Branch { .. }
        | InsnKind::Return => None,
    }));
    boundaries.sort_unstable();
    let function_of = |address: u64| boundaries.partition_point(|&start| start <= address);
    let is_shared = |sources: &[(u64, u64, bool)]| {
        let first = function_of(sources[0].1);
        sources.iter().any(|&(_, source, _)| function_of(source) != first)
    };
    let shared: Vec<u64> = far
        .chunk_by(|before, after| before.0 == after.0)
        .filter(|sources| is_shared(sources))
        .map(|sources| sources[0].0)
        .collect();
    let never_returning = calls_that_end_functions(arch, insns);
    let ends_a_cold_part = |insn: &Insn| match insn.kind {
        InsnKind::Jump { target: Some(target) } => {
            target.abs_diff(insn.address) >= FAR && shared.binary_search(&target).is_err()
        }
        InsnKind::Call { .. } => never_returning.binary_search(&insn.address).is_ok(),
        InsnKind::Return => is_trap(insn),
        InsnKind::Normal | InsnKind::Unknown | InsnKind::Jump { .. } | InsnKind::Branch { .. } => {
            false
        }
    };

    let mut found = Vec::new();
    // The function whose cold part the last start opens.
    let mut last_function = None;
    for sources in far.chunk_by(|before, after| before.0 == after.0) {
        let target = sources[0].0;
        let Ok(index) = insns.binary_search_by_key(&target, |insn| insn.address) else {
            // Linux 6.2 hides the `ret` of `__x86_return_thunk` in a `test`
            // that runs before it, against a flaw of AMD Zen.
            let mut functions: Vec<usize> =
                sources.iter().map(|&(_, source, _)| function_of(source)).collect();
            functions.dedup();
            if functions.len() >= FEWEST_FUNCTIONS {
                found.push(target);
                last_function = None;
            }
            continue;
        };
        if arch.is_padding(&insns[index]) || near.binary_search(&target).is_ok() {
            continue;
        }
        let end = insns[..index].iter().rposition(|insn| !arch.is_padding(insn));
        let Some(end) = end.map(|end| &insns[end]) else {
            found.push(target);
            continue;
        };
        let is_padded = end.address + (end.bytes_len as u64) < target;
        let is_aligned = is_padded && target.is_multiple_of(FUNCTION_ALIGNMENT);
        let leaves = matches!(end.kind, InsnKind::Return | InsnKind::Jump { .. });
        if is_shared(sources) {
            if leaves || ends_a_cold_part(end) {
                found.push(target);
                last_function = None;
            }
            continue;
        }
        let function = function_of(sources[0].1);
        // A cold part goes back by an unconditional jump, and a function
        // mostly enters its cold part on a condition.
        let enters = sources.iter().any(|&(_, _, on_condition)| on_condition);
        if (is_aligned && leaves) || enters || ends_a_cold_part(end) {
            if last_function != Some(function) {
                found.push(target);
            }
            last_function = Some(function);
        }
    }
    found
}

/// The addresses in `insns` where the code before has ended, padding follows
/// it, and no branch near them crosses from one side to the other.
fn padded_boundaries(arch: &X86, insns: &[Insn]) -> Vec<u64> {
    let near = |insn: &Insn| match insn.kind {
        InsnKind::Branch { target: Some(target) } if target.abs_diff(insn.address) < FAR => {
            Some(target)
        }
        InsnKind::Normal
        | InsnKind::Unknown
        | InsnKind::Jump { .. }
        | InsnKind::Branch { .. }
        | InsnKind::Call { .. }
        | InsnKind::Return => None,
    };
    // The lowest target of the branches from each instruction on.
    let mut lowest: Vec<u64> = insns
        .iter()
        .rev()
        .scan(u64::MAX, |lowest, insn| {
            *lowest = near(insn).unwrap_or(u64::MAX).min(*lowest);
            Some(*lowest)
        })
        .collect();
    lowest.reverse();
    let mut furthest = 0;
    let mut boundaries = Vec::new();
    for (index, pair) in insns.windows(2).enumerate() {
        furthest = near(&pair[0]).unwrap_or(0).max(furthest);
        let address = pair[1].address;
        if arch.is_padding(&pair[0])
            && !arch.is_padding(&pair[1])
            && address.is_multiple_of(FUNCTION_ALIGNMENT)
            && furthest < address
            && lowest[index + 1] >= address
        {
            boundaries.push(address);
        }
    }
    boundaries
}

/// Whether `insn` is `ud2`.
pub(super) fn is_trap(insn: &Insn) -> bool {
    instruction(insn).is_some_and(|inst| inst.mnemonic() == Mnemonic::Ud2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::decode_all;

    const BASE: u64 = 0xffff_ffff_8100_0000;
    /// Two spans of code this far apart reach each other by far jumps only.
    const APART: usize = 2 * FAR as usize;

    /// An image of `nop`s, with each of `parts` written at its offset.
    fn image(length: usize, parts: &[(usize, &[u8])]) -> Vec<u8> {
        let mut image = vec![0x90; length];
        for (offset, bytes) in parts {
            image[*offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        image
    }

    fn decode(image: &[u8]) -> Vec<Insn> {
        decode_all(&X86::BITS64, image, BASE).0
    }

    /// `jmp`, or `call` or `jne`, at offset `from` to offset `to`.
    fn transfer(opcode: &[u8], from: usize, to: usize) -> Vec<u8> {
        let distance = to as i32 - (from + opcode.len() + 4) as i32;
        [opcode, &distance.to_le_bytes()].concat()
    }

    fn jmp(from: usize, to: usize) -> Vec<u8> {
        transfer(&[0xe9], from, to)
    }

    fn jne(from: usize, to: usize) -> Vec<u8> {
        transfer(&[0x0f, 0x85], from, to)
    }

    fn call(from: usize, to: usize) -> Vec<u8> {
        transfer(&[0xe8], from, to)
    }

    const RET: &[u8] = &[0xc3];

    #[test]
    fn a_thunk_that_many_functions_jump_to_starts_a_function() {
        let thunk = APART;
        let image = image(
            APART + 0x20,
            &[
                (0x00, &jmp(0x00, thunk)),
                (0x10, &jmp(0x10, thunk)),
                (thunk - 0x10, RET),
                (thunk, RET),
            ],
        );
        assert_eq!(far_jump_targets(&X86::BITS64, &decode(&image)), [BASE + thunk as u64]);
    }

    /// The thunk is the second byte of an instruction that starts before it.
    #[test]
    fn a_thunk_inside_an_instruction_takes_many_jumps_to_show() {
        let found = |jumps: usize| {
            let thunk = APART + 1;
            let parts: Vec<(usize, Vec<u8>)> = (0..jumps)
                .map(|index| (0x10 * index, jmp(0x10 * index, thunk)))
                .chain([(thunk - 1, vec![0xf6, 0xc3, 0xcc])]) // test bl, 0xcc
                .collect();
            let parts: Vec<(usize, &[u8])> =
                parts.iter().map(|(at, bytes)| (*at, bytes.as_slice())).collect();
            far_jump_targets(&X86::BITS64, &decode(&image(APART + 0x20, &parts)))
        };
        assert_eq!(found(32), [BASE + APART as u64 + 1]);
        assert!(found(4).is_empty());
    }

    /// The hot function enters its cold part twice, and the cold part goes
    /// back into the middle of it: only the first entry is a start.
    #[test]
    fn a_cold_part_starts_once() {
        let cold = APART;
        let image = image(
            APART + 0x20,
            &[
                (0x00, &jne(0x00, cold)),
                (0x06, &jne(0x06, cold + 5)),
                (0x0c, RET),
                (0x0d, RET), // where the cold part goes back to
                (cold - 1, RET),
                (cold, &jmp(cold, 0x0d)),
                (cold + 5, &jmp(cold + 5, 0x0d)),
            ],
        );
        assert_eq!(far_jump_targets(&X86::BITS64, &decode(&image)), [BASE + cold as u64]);
    }

    #[test]
    fn a_near_jump_reaches_no_start() {
        let image = image(0x40, &[(0x00, &jmp(0x00, 0x20)), (0x1f, RET), (0x20, RET)]);
        assert!(far_jump_targets(&X86::BITS64, &decode(&image)).is_empty());
    }

    #[test]
    fn padding_after_the_calls_of_a_function_shows_that_it_never_returns() {
        let never = 0x100;
        let returns = 0x120;
        let mut parts: Vec<(usize, Vec<u8>)> = Vec::new();
        for index in 0..FEWEST_CALLS {
            let at = 0x10 * index;
            // `never` ends each function, and `returns` goes on to it.
            parts.push((at, call(at, returns)));
            parts.push((at + 5, call(at + 5, never)));
        }
        parts.push((0x10 * FEWEST_CALLS, RET.to_vec()));
        let parts: Vec<(usize, &[u8])> =
            parts.iter().map(|(at, bytes)| (*at, bytes.as_slice())).collect();
        let found = calls_that_end_functions(&X86::BITS64, &decode(&image(0x140, &parts)));
        let expected: Vec<u64> =
            (0..FEWEST_CALLS as u64).map(|index| BASE + 0x10 * index + 5).collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn only_packed_code_starts_functions_out_of_line() {
        let aligned: BTreeSet<u64> = (0..32).map(|index| BASE + 0x40 * index).collect();
        let packed: BTreeSet<u64> = (0..32).map(|index| BASE + 0x35 * index).collect();
        assert!(!fits_alignment(BASE + 0x205, &aligned));
        assert!(fits_alignment(BASE + 0x210, &aligned));
        assert!(fits_alignment(BASE + 0x205, &packed));
        assert!(fits_alignment(BASE + 0x205, &BTreeSet::new()));
    }

    #[test]
    fn a_detour_comes_back_and_a_tail_call_does_not() {
        let detour = APART;
        let tail = APART + 0x10;
        let image = image(
            APART + 0x20,
            &[
                (0x00, &jmp(0x00, detour)),
                (0x08, &jmp(0x08, tail)),
                (detour, &jmp(detour, 0x05)),
                (tail, RET),
            ],
        );
        let regions = [(BASE, image.as_slice())];
        let memory = Memory::new(&regions);
        let insns = decode(&image);
        let at = |offset: u64| {
            insns.iter().find(|insn| insn.address == BASE + offset).expect("an instruction")
        };
        assert!(comes_back(&X86::BITS64, at(0x00), &memory));
        assert!(!comes_back(&X86::BITS64, at(0x08), &memory));
    }

    /// `.altinstr_aux` of Linux 6.1: the jump that ends the test of a feature
    /// goes back to the function, though the code there goes on.
    #[test]
    fn the_test_of_a_feature_ends_with_a_jump_back() {
        let test = [0xf6, 0x05, 0x00, 0x00, 0x00, 0x00, 0x10]; // test byte ptr [rip], 0x10
        let aux = APART;
        let image = image(
            APART + 0x20,
            &[
                (0x10, RET),
                (aux, &test),
                (aux + 7, &jne(aux + 7, 0)),
                (aux + 13, &jmp(aux + 13, 0x10)),
            ],
        );
        let regions = [(BASE, image.as_slice())];
        let insns = decode(&image);
        let jump = insns.iter().find(|insn| insn.address == BASE + aux as u64 + 13);
        assert!(comes_back(&X86::BITS64, jump.expect("the jump"), &Memory::new(&regions)));
    }

    #[test]
    fn any_bytes_give_starts_and_calls_among_the_instructions() {
        bolero::check!().with_type::<Vec<u8>>().for_each(|bytes| {
            for arch in [X86::BITS64, X86::BITS32] {
                let insns = decode_all(&arch, bytes, BASE & 0xffff_ffff).0;
                let holds = |address: &u64| {
                    insns.binary_search_by_key(address, |insn| insn.address).is_ok()
                };
                assert!(far_jump_targets(&arch, &insns).iter().all(holds));
                assert!(calls_that_end_functions(&arch, &insns).iter().all(holds));
            }
        });
    }
}
