//! What a register holds before each instruction of a function, on every
//! path that reaches it.
//!
//! A compiler loads a callee into a register that a call preserves, once,
//! and calls through it in a loop or on several paths. The register can
//! hold another callee on a path that comes before in the code but never
//! reaches the call, so the order of the code alone names the wrong one:
//! `procd` of OpenWrt 24.10.6 for AArch64 loads `avl_delete` into `x26` on
//! one path, and calls `strncmp` through `x26` on another.

use std::collections::HashMap;
use std::hash::Hash;

use crate::arch::{Insn, InsnKind};

/// The indices of the instructions that can run right after each
/// instruction of `insns`, which are one function.
///
/// `delay_slots` counts the instructions after a branch that still belong
/// to it. A delay slot runs before its branch goes, so the edges of a
/// branch leave from its last slot. A jump through a register, as to a case
/// of a `switch`, can reach each head that [`unreachable_heads`] gives.
pub fn successors<DelaySlots: Fn(&Insn) -> usize>(
    insns: &[Insn],
    delay_slots: DelaySlots,
) -> Vec<Vec<usize>> {
    successors_with(insns, delay_slots, |_| true)
}

/// [`successors`], where a jump through a register reaches only the heads
/// that `may_run` accepts, by index: the `nop`s that pad after a jump
/// lead into code that a path reaches, and never run.
pub fn successors_with<DelaySlots: Fn(&Insn) -> usize, MayRun: Fn(usize) -> bool>(
    insns: &[Insn],
    delay_slots: DelaySlots,
    may_run: MayRun,
) -> Vec<Vec<usize>> {
    let index_of = |target: u64| insns.binary_search_by_key(&target, |insn| insn.address).ok();
    let mut next: Vec<Vec<usize>> = vec![Vec::new(); insns.len()];
    let mut indirect = Vec::new();
    let mut index = 0;
    while index < insns.len() {
        let insn = &insns[index];
        let slots = match insn.kind {
            InsnKind::Normal | InsnKind::Unknown => 0,
            InsnKind::Jump { .. }
            | InsnKind::Branch { .. }
            | InsnKind::Call { .. }
            | InsnKind::Return => delay_slots(insn),
        };
        let after = index + slots + 1;
        let flow: Vec<usize> = match insn.kind {
            InsnKind::Normal | InsnKind::Unknown | InsnKind::Call { .. } => vec![after],
            InsnKind::Branch { target } => {
                core::iter::once(after).chain(target.and_then(index_of)).collect()
            }
            InsnKind::Jump { target: Some(target) } => index_of(target).into_iter().collect(),
            InsnKind::Jump { target: None } => {
                indirect.push(index + slots);
                Vec::new()
            }
            InsnKind::Return => Vec::new(),
        };
        let end = (index + slots).min(insns.len());
        for (slot, edges) in next[index..end].iter_mut().enumerate() {
            *edges = vec![index + slot + 1];
        }
        if let Some(last) = next.get_mut(index + slots) {
            *last = flow;
        }
        index = after;
    }
    for edges in &mut next {
        edges.retain(|&successor| successor < insns.len());
    }
    let heads = unreachable_heads(&next, may_run);
    for from in indirect {
        if let Some(edges) = next.get_mut(from) {
            edges.extend(&heads);
        }
    }
    next
}

/// The first instruction of each part of the code that no path of `next`
/// from the first instruction reaches, where `may_run` accepts it, in
/// order. Only a jump through a register can lead there.
///
/// The cases of a `switch` in a loop, as `for (;;) switch (state)`, jump
/// to each other, so each case has an edge into it, but no path from the
/// entry reaches one. The lowest instruction that no path reaches follows
/// a transfer, or no path would miss it, so it starts a part of the code.
/// What it reaches is then reached, and the search goes on above it.
pub fn unreachable_heads<MayRun: Fn(usize) -> bool>(
    next: &[Vec<usize>],
    may_run: MayRun,
) -> Vec<usize> {
    let mut reached = vec![false; next.len()];
    let reach = |from: usize, reached: &mut [bool]| {
        let mut work = vec![from];
        while let Some(index) = work.pop() {
            if !core::mem::replace(&mut reached[index], true) {
                work.extend(next[index].iter().filter(|&&successor| !reached[successor]));
            }
        }
    };
    if !next.is_empty() {
        reach(0, &mut reached);
    }
    let mut heads = Vec::new();
    for index in 1..next.len() {
        if !reached[index] && may_run(index) {
            heads.push(index);
            reach(index, &mut reached);
        }
    }
    heads
}

/// What each register holds before each instruction of `insns`, where
/// every path from the first instruction agrees on it.
///
/// `transfer` applies instruction `index` to what the registers hold.
/// A register missing from the map holds nothing known, as each does at the
/// start.
pub fn held_on_every_path<
    K,
    V,
    DelaySlots: Fn(&Insn) -> usize,
    Transfer: Fn(usize, &mut HashMap<K, V>),
>(
    insns: &[Insn],
    delay_slots: DelaySlots,
    transfer: Transfer,
) -> Vec<HashMap<K, V>>
where
    K: Clone + Eq + Hash,
    V: Clone + Eq,
{
    held_on_every_path_of(&successors(insns, delay_slots), transfer)
}

/// [`held_on_every_path`], over the instructions whose successors `next`
/// gives, as [`successors`] makes them, for a caller that knows more edges.
pub fn held_on_every_path_of<K, V, Transfer: Fn(usize, &mut HashMap<K, V>)>(
    next: &[Vec<usize>],
    transfer: Transfer,
) -> Vec<HashMap<K, V>>
where
    K: Clone + Eq + Hash,
    V: Clone + Eq,
{
    held_on_every_path_from(next, &[0], transfer)
}

/// [`held_on_every_path_of`], with a path from each of `entries`, where
/// nothing is known, as from the first instruction.
pub fn held_on_every_path_from<K, V, Transfer: Fn(usize, &mut HashMap<K, V>)>(
    next: &[Vec<usize>],
    entries: &[usize],
    transfer: Transfer,
) -> Vec<HashMap<K, V>>
where
    K: Clone + Eq + Hash,
    V: Clone + Eq,
{
    held_on_every_path_joined(next, entries, transfer, |a, b| (a == b).then(|| a.clone()))
}

/// [`held_on_every_path_from`], where `join` gives what a register holds
/// where two paths meet, from what each path holds, or `None` where the
/// two agree on nothing. A join must give a value that holds less than
/// each of the two, or one of them, so that the work ends: a value of
/// fewer bits holds less than a value of more.
pub fn held_on_every_path_joined<
    K,
    V,
    Transfer: Fn(usize, &mut HashMap<K, V>),
    Join: Fn(&V, &V) -> Option<V>,
>(
    next: &[Vec<usize>],
    entries: &[usize],
    transfer: Transfer,
    join: Join,
) -> Vec<HashMap<K, V>>
where
    K: Clone + Eq + Hash,
    V: Clone + Eq,
{
    // `None` until a path reaches the instruction.
    let mut held: Vec<Option<HashMap<K, V>>> = vec![None; next.len()];
    let entries: Vec<usize> = entries.iter().copied().filter(|&entry| entry < next.len()).collect();
    if entries.is_empty() {
        return Vec::new();
    }
    for &entry in &entries {
        held[entry] = Some(HashMap::new());
    }
    let mut work = entries;
    while let Some(index) = work.pop() {
        let mut out = held[index].clone().unwrap_or_default();
        transfer(index, &mut out);
        for &successor in &next[index] {
            // Each join drops entries or makes them hold less, so the work
            // ends.
            let joined = match &held[successor] {
                None => out.clone(),
                Some(before) => {
                    // If each entry joins to itself, the join gives `before` again, because
                    // it keeps only the keys of `before`. Most joins do this. To build each
                    // one took most of the time for a function with 1.3 million edges.
                    let unchanged = before.iter().all(|(register, value)| {
                        out.get(register).and_then(|other| join(value, other)).as_ref()
                            == Some(value)
                    });
                    if unchanged {
                        continue;
                    }
                    before
                        .iter()
                        .filter_map(|(register, value)| {
                            Some((register.clone(), join(value, out.get(register)?)?))
                        })
                        .collect()
                }
            };
            if held[successor].as_ref() != Some(&joined) {
                held[successor] = Some(joined);
                work.push(successor);
            }
        }
    }
    held.into_iter().map(Option::unwrap_or_default).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::Opcode;

    /// One instruction of `kind` at `address`, four bytes wide.
    fn insn(address: u64, kind: InsnKind) -> Insn {
        Insn::new(address, &[0; 4], kind, Opcode::default())
    }

    /// A load at 0 on one path, a different one at 8 on the other, and
    /// both meet at 0x10.
    fn diamond() -> Vec<Insn> {
        vec![
            insn(0x0, InsnKind::Branch { target: Some(0xc) }),
            insn(0x4, InsnKind::Normal),
            insn(0x8, InsnKind::Jump { target: Some(0x10) }),
            insn(0xc, InsnKind::Normal),
            insn(0x10, InsnKind::Return),
        ]
    }

    #[test]
    fn successors_follow_branches_jumps_and_returns() {
        assert_eq!(successors(&diamond(), |_| 0), [vec![1, 3], vec![2], vec![4], vec![4], vec![]]);
        assert!(successors(&[], |_| 0).is_empty());
    }

    #[test]
    fn a_delay_slot_runs_before_its_branch_goes() {
        let insns = [
            insn(0x0, InsnKind::Branch { target: Some(0xc) }),
            insn(0x4, InsnKind::Normal),
            insn(0x8, InsnKind::Normal),
            insn(0xc, InsnKind::Return),
        ];
        let next = successors(&insns, |insn| usize::from(insn.kind != InsnKind::Return));
        assert_eq!(next, [vec![1], vec![2, 3], vec![3], vec![]]);
        // A branch whose slot is past the end has no edge out of range.
        let last = [insn(0x0, InsnKind::Jump { target: Some(0x0) })];
        assert_eq!(successors(&last, |_| 1), [vec![1usize; 0]]);
    }

    #[test]
    fn a_jump_through_a_register_reaches_what_nothing_else_does() {
        let insns = [
            insn(0x0, InsnKind::Jump { target: None }),
            insn(0x4, InsnKind::Return),
            insn(0x8, InsnKind::Return),
        ];
        assert_eq!(successors(&insns, |_| 0), [vec![1, 2], vec![], vec![]]);
    }

    /// Padding after a jump never runs, so the first instruction past it
    /// that no path reaches is the head.
    #[test]
    fn a_jump_through_a_register_skips_the_heads_that_cannot_run() {
        // 0: a branch past the jump; 4: the jump; 8: padding into 0xc,
        // which the branch reaches; 0x10: a case.
        let insns = [
            insn(0x0, InsnKind::Branch { target: Some(0xc) }),
            insn(0x4, InsnKind::Jump { target: None }),
            insn(0x8, InsnKind::Normal),
            insn(0xc, InsnKind::Return),
            insn(0x10, InsnKind::Return),
        ];
        assert_eq!(successors(&insns, |_| 0)[1], [2, 4]);
        assert_eq!(successors_with(&insns, |_| 0, |index| index != 2)[1], [4]);
    }

    #[test]
    fn a_jump_through_a_register_reaches_cases_that_jump_to_each_other() {
        // 0: the jump of a `switch`; 4 and c: two cases, each of which
        // goes to the other or back to the jump.
        let insns = [
            insn(0x0, InsnKind::Jump { target: None }),
            insn(0x4, InsnKind::Branch { target: Some(0xc) }),
            insn(0x8, InsnKind::Jump { target: Some(0x0) }),
            insn(0xc, InsnKind::Branch { target: Some(0x4) }),
            insn(0x10, InsnKind::Return),
        ];
        let next = successors(&insns, |_| 0);
        assert_eq!(next[0], [1], "the case at 0xc is reached from the case at 4");
        let held = held_on_every_path_of(&next, |index, held: &mut HashMap<u8, u8>| {
            if index == 0 {
                held.insert(13, 1);
            }
        });
        assert!(held.iter().skip(1).all(|held| held == &HashMap::from([(13, 1)])), "{held:?}");
    }

    #[test]
    fn heads_are_what_no_path_reaches_and_may_run() {
        // 0 returns; 1 and 2 form a loop; 3 is data; 4 follows it.
        let next = [vec![], vec![2], vec![1], vec![4], vec![]];
        assert_eq!(unreachable_heads(&next, |_| true), [1, 3]);
        assert_eq!(unreachable_heads(&next, |index| index != 3), [1, 4]);
        assert_eq!(unreachable_heads(&[vec![0]], |_| true), Vec::<usize>::new());
        assert!(unreachable_heads(&[], |_| true).is_empty());
    }

    #[test]
    fn a_value_holds_only_where_every_path_agrees() {
        let insns = diamond();
        let held = held_on_every_path(
            &insns,
            |_| 0,
            |index, held: &mut HashMap<&str, u32>| match index {
                0 => drop(held.insert("same", 7)),
                1 => drop(held.insert("x", 1)),
                3 => drop(held.insert("x", 2)),
                _ => {}
            },
        );
        assert_eq!(held[2], HashMap::from([("same", 7), ("x", 1)]));
        assert_eq!(held[3], HashMap::from([("same", 7)]));
        assert_eq!(held[4], HashMap::from([("same", 7)]), "x is 1 on one path and 2 on the other");
    }

    #[test]
    fn a_join_can_keep_less_of_a_value_where_paths_differ() {
        // A value of fewer bits, as a width, holds less: the join keeps the
        // narrower of two.
        let insns = diamond();
        let held = held_on_every_path_joined(
            &successors(&insns, |_| 0),
            &[0],
            |index, held: &mut HashMap<&str, u32>| match index {
                0 => drop(held.insert("x", 64)),
                3 => drop(held.insert("x", 32)),
                _ => {}
            },
            |a, b| Some(*a.min(b)),
        );
        assert_eq!(held[2], HashMap::from([("x", 64)]));
        assert_eq!(held[4], HashMap::from([("x", 32)]));
    }

    #[test]
    fn a_loop_keeps_what_its_body_does_not_change() {
        // 0: load; 4: work; 8: back to 4 or on; c: return.
        let insns = [
            insn(0x0, InsnKind::Normal),
            insn(0x4, InsnKind::Call { target: None }),
            insn(0x8, InsnKind::Branch { target: Some(0x4) }),
            insn(0xc, InsnKind::Return),
        ];
        let held = held_on_every_path(
            &insns,
            |_| 0,
            |index, held: &mut HashMap<u8, u8>| {
                if index == 0 {
                    held.insert(26, 1);
                }
            },
        );
        assert_eq!(held[1], HashMap::from([(26, 1)]));
        assert_eq!(held[3], HashMap::from([(26, 1)]));
    }

    #[test]
    fn no_code_holds_nothing() {
        let held = held_on_every_path(&[], |_| 0, |_, _: &mut HashMap<u8, u8>| {});
        assert!(held.is_empty());
    }
}
