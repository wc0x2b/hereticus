use super::*;
use crate::tree::{ConditionCode, ShiftSpelling};
use hereticus_il::arch::arm32::Arm32;
use hereticus_il::arch::mips::Mips32;
use hereticus_il::arch::x86::X86;

/// Any inputs, where the result counts.
const ANY: Setup = Setup { inputs: Inputs::Any, returns: Returns::Value };

/// A program of one view, each line at the next address of 4 bytes.
fn program(lines: &[&str]) -> Program {
    let statements: Vec<Statement> = lines
        .iter()
        .zip((0x1000..).step_by(4))
        .map(|(text, address)| Statement { address, text: text.to_string() })
        .collect();
    Program::new(&statements, &[], Registers::aarch64())
}

/// A program whose lines name their own addresses, as the high IL keeps
/// the addresses of the lines it shows.
fn program_at(lines: &[(u64, &str)]) -> Program {
    let statements: Vec<Statement> = lines
        .iter()
        .map(|(address, text)| Statement { address: *address, text: text.to_string() })
        .collect();
    Program::new(&statements, &[], Registers::aarch64())
}

/// The verdict of each of the first `seeds` seeds.
fn verdicts(il: &Program, hil: &Program, seeds: u64) -> Vec<Verdict> {
    (0..seeds).map(|seed| check(il, hil, ANY, seed)).collect()
}

/// `luaZ_fill` of Lua on AArch64, as the two views show it.
fn lua_fill_il() -> Program {
    program_at(&[
        (0x23fc0, "store.64 [sp - 0x30] = x29, x30; sp = sp - 0x30"),
        (0x23fc4, "x29 = sp"),
        (0x23fc8, "x2 = sp + 0x28"),
        (0x23fcc, "store.64 [sp + 0x10] = x19"),
        (0x23fd0, "x19 = x0"),
        (0x23fd4, "x3, x1 = load.64 [x0 + 0x10]"),
        (0x23fd8, "x0 = load.64 [x0 + 0x20]"),
        (0x23fdc, "call x3"),
        (0x23fe0, "if (x0 == 0) goto $+0x28"),
        (0x23fe4, "x1 = load.64 [sp + 0x28]"),
        (0x23fe8, "if (x1 == 0) goto $+0x20"),
        (0x23fec, "x2 = x0 + 1"),
        (0x23ff0, "x1 = x1 - 1"),
        (0x23ff4, "store.64 [x19] = x1, x2"),
        (0x23ff8, "w0 = load.8 [x0]"),
        (0x23ffc, "x19 = load.64 [sp + 0x10]"),
        (0x24000, "x29, x30 = load.64 [sp]; sp = sp + 0x30"),
        (0x24004, "return"),
        (0x24008, "w0 = -0x1"),
        (0x2400c, "goto $-0x10"),
    ])
}

fn lua_fill_hil(lines: &[(u64, &str)]) -> Program {
    program_at(lines)
}

const LUA_FILL_HIL: [(u64, &str); 11] = [
    (0x23fd0, "x19 = arg1"),
    (0x23fd4, "x3, x1 = load.64 [arg1 + 0x10]"),
    (0x23fdc, "ret = x3(load.64 [arg1 + 0x20], x1, &var_8)"),
    (0x23fe0, "if (ret == 0) goto $+0x28"),
    (0x23fe4, "x1 = var_8"),
    (0x23fe8, "if (x1 == 0) goto $+0x20"),
    (0x23ff4, "store.64 [arg1] = (x1 - 1), (ret + 1)"),
    (0x23ff8, "w0 = load.8 [ret]"),
    (0x24004, "return"),
    (0x24008, "w0 = -0x1"),
    (0x2400c, "goto $-0x10"),
];

#[test]
fn the_high_il_of_a_real_function_agrees_with_its_il() {
    let (il, hil) = (lua_fill_il(), lua_fill_hil(&LUA_FILL_HIL));
    assert_eq!(il.unknown_lines() + hil.unknown_lines(), 0);
    for verdict in verdicts(&il, &hil, 64) {
        assert_eq!(verdict, Verdict::Agree);
    }
}

#[test]
fn a_fold_that_reads_the_wrong_value_differs() {
    // The store gives back `ret + 2` where the IL stores `x0 + 1`.
    let mut wrong = LUA_FILL_HIL;
    wrong[6].1 = "store.64 [arg1] = (x1 - 1), (ret + 2)";
    let (il, hil) = (lua_fill_il(), lua_fill_hil(&wrong));
    let differs = verdicts(&il, &hil, 64)
        .into_iter()
        .find(|verdict| matches!(verdict, Verdict::Differ { .. }))
        .expect("a seed reaches the store");
    let Verdict::Differ { il, hil } = differs else { unreachable!() };
    assert_eq!(il.line, "store.64 [x19] = x1, x2");
    assert_eq!(hil.line, wrong[6].1);
}

#[test]
fn a_load_moved_over_a_call_differs() {
    // The call can change memory, so a load after it reads anew.
    let il = program(&["x1 = load.64 [x0]", "call f", "x0 = load.64 [x19]", "return"]);
    let hil = program(&["f(arg1)", "x0 = load.64 [x19]", "return"]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
    let moved = program(&["x0 = load.64 [x19]", "f(arg1)", "return"]);
    assert!(
        verdicts(&il, &moved, 8).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_call_matches_the_arguments_the_high_il_shows() {
    let il = program(&["w1 = 5", "x0 = x19", "call g", "return"]);
    let shown = program(&["g(x19, 5)", "return"]);
    assert!(verdicts(&il, &shown, 16).iter().all(|verdict| *verdict == Verdict::Agree));
    let wrong = program(&["g(x19, 6)", "return"]);
    assert!(
        verdicts(&il, &wrong, 16).iter().all(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_write_of_a_w_register_clears_its_upper_half() {
    let il = program(&["w0 = w1", "return"]);
    let same = program(&["x0 = x1 & 0xffffffff", "return"]);
    assert!(verdicts(&il, &same, 32).iter().all(|verdict| *verdict == Verdict::Agree));
    let wide = program(&["x0 = x1", "return"]);
    assert!(
        verdicts(&il, &wide, 32).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_branch_on_flags_agrees_with_the_compare_it_names() {
    let il = program(&[
        "flags = compare(w0, w1)",
        "if (flags.SignedLess) goto $+0x8",
        "return",
        "return",
    ]);
    let hil =
        program_at(&[(0x1004, "if (w0 < w1) goto $+0x8"), (0x1008, "return"), (0x100c, "return")]);
    let verdicts = verdicts(&il, &hil, 64);
    assert!(verdicts.iter().all(|verdict| *verdict == Verdict::Agree), "{verdicts:?}");
}

#[test]
fn a_store_in_the_frame_is_no_event() {
    let il = program(&["store.64 [sp - 0x10] = x19", "return"]);
    let hil = program(&["return"]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
    let outside = program(&["store.64 [x0] = x19", "return"]);
    assert!(
        verdicts(&outside, &hil, 8).iter().all(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_line_the_parser_cannot_read_leaves_the_check_undecided() {
    let il = program(&["dmb ish", "return"]);
    assert_eq!(il.unknown_lines(), 1);
    assert_eq!(
        check(&il, &il, ANY, 0),
        Verdict::Undecided { view: ViewName::Il, line: "dmb ish".into(), stop: Stop::UnknownLine }
    );
}

#[test]
fn a_loop_that_does_not_end_stops_at_the_limit() {
    let looping = program(&["x0 = x0 + 1", "goto $-0x4"]);
    assert!(matches!(
        check(&looping, &looping, ANY, 0),
        Verdict::Undecided { stop: Stop::StepLimit, .. }
    ));
}

#[test]
fn a_view_that_ends_early_differs() {
    let il = program(&["call f", "return"]);
    let hil = program(&["return"]);
    let Verdict::Differ { il, hil } = check(&il, &hil, ANY, 0) else {
        panic!("the call is missing")
    };
    assert!(matches!(il.event, Some(Event::Call { .. })));
    assert!(matches!(hil.event, Some(Event::Return { .. })));
}

#[test]
fn the_flags_of_a_compare_hold_as_the_relation_does() {
    bolero::check!().with_type::<(u64, u64, bool)>().for_each(|&(left, right, narrow)| {
        let width = if narrow { Width::Bits32 } else { Width::Bits64 };
        let (left, right) = (Word::of_width(left, width), Word::of_width(right, width));
        let flags = Nzcv::of_compare(left, right, width);
        let relation = |relation| binary(BinaryOp::Compare(relation), left, right).bits == 1;
        let pairs = [
            (FlagCond::Equal, Relation::Equal),
            (FlagCond::NotEqual, Relation::NotEqual),
            (FlagCond::CarrySet, Relation::UnsignedGreaterOrEqual),
            (FlagCond::CarryClear, Relation::UnsignedLess),
            (FlagCond::UnsignedGreater, Relation::UnsignedGreater),
            (FlagCond::UnsignedLessOrEqual, Relation::UnsignedLessOrEqual),
            (FlagCond::SignedGreaterOrEqual, Relation::GreaterOrEqual),
            (FlagCond::SignedLess, Relation::Less),
            (FlagCond::SignedGreater, Relation::Greater),
            (FlagCond::SignedLessOrEqual, Relation::LessOrEqual),
        ];
        for (cond, related) in pairs {
            assert_eq!(flags.holds(cond), relation(related), "{cond:?} of {left:?}, {right:?}");
        }
    });
}

#[test]
fn bit_fields_move_the_bits_they_name() {
    let word = |bits| Word::of_width(bits, Width::Bits64);
    let run = |name, arguments: &[u64]| {
        let words: Vec<Word> = arguments.iter().map(|bits| word(*bits)).collect();
        match operation(name, &words, Width::Bits64) {
            Some(Ok(Value::Word(word))) => word.bits,
            other => panic!("{name}: {other:?}"),
        }
    };
    assert_eq!(run("ubfx", &[0xabcd, 4, 8]), 0xbc);
    assert_eq!(run("sbfx", &[0x80, 7, 1]), u64::MAX);
    assert_eq!(run("ubfiz", &[0xff, 4, 4]), 0xf0);
    assert_eq!(run("sbfiz", &[0xffff_ffff, 4, 32]), (-1_i64 << 4) as u64);
    assert_eq!(run("bfi", &[0xffff, 0, 4, 8]), 0xf00f);
    assert_eq!(run("bfxil", &[0xffff, 0xab0, 4, 8]), 0xffab);
    assert_eq!(run("sxtw", &[0x8000_0000]), 0xffff_ffff_8000_0000);
    assert!(matches!(
        operation("ubfx", &[word(1), word(60), word(8)], Width::Bits64),
        Some(Err(_))
    ));
    assert!(operation("strlen", &[word(1)], Width::Bits64).is_none());
}

#[test]
fn any_two_programs_check_without_a_panic() {
    bolero::check!().with_type::<(Vec<String>, Vec<String>, u64)>().for_each(|(il, hil, seed)| {
        let il: Vec<&str> = il.iter().map(String::as_str).collect();
        let hil: Vec<&str> = hil.iter().map(String::as_str).collect();
        let _ = check(&program(&il), &program(&hil), ANY, *seed);
    });
}

#[test]
fn a_load_from_the_slot_of_a_symbol_gives_its_address() {
    let il = program(&["x1 = load.64 [@luaopen_base]", "f(x1)", "return"]);
    let hil = program(&["x1 = &luaopen_base", "f(x1)", "return"]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_call_folded_into_a_later_line_moves_it_past_a_load() {
    // As `str_upper` of Lua: the call can change memory, so a load that the
    // IL makes after the call reads anew.
    let il = program(&["call f", "w3 = load.8 [x21]", "store.8 [x19] = w3", "return"]);
    let hil = program(&["w3 = load.8 [x21]", "x1 = f()", "store.8 [x19] = w3", "return"]);
    assert!(
        verdicts(&il, &hil, 16).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_jump_to_another_function_counts_only_its_callee() {
    let il = program(&["x4 = 7", "goto g"]);
    let hil = program(&["goto g"]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
    let other = program(&["goto h"]);
    assert!(
        verdicts(&il, &other, 8).iter().all(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn the_low_half_is_all_that_counts_with_sign_extended_inputs() {
    let narrow = Setup { inputs: Inputs::SignExtended32, returns: Returns::Value };
    let il = program(&["w0 = w1", "call f", "return"]);
    let hil = program(&["f(arg2)", "return"]);
    assert!(
        verdicts(&il, &hil, 16).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
    for seed in 0..16 {
        assert_eq!(check(&il, &hil, narrow, seed), Verdict::Agree);
    }
}

#[test]
fn the_result_of_a_function_that_returns_nothing_does_not_count() {
    let nothing = Setup { inputs: Inputs::Any, returns: Returns::Nothing };
    let il = program(&["x0 = 1", "return"]);
    let hil = program(&["return"]);
    assert_eq!(check(&il, &hil, nothing, 0), Verdict::Agree);
    assert!(matches!(check(&il, &hil, ANY, 0), Verdict::Differ { .. }));
}

#[test]
fn a_test_of_bits_sets_the_zero_flag() {
    let il = program(&["flags = x0 & 3", "if (flags.Equal) goto $+0x8", "return", "return"]);
    let hil = program_at(&[
        (0x1004, "if ((x0 & 3) == 0) goto $+0x8"),
        (0x1008, "return"),
        (0x100c, "return"),
    ]);
    let verdicts = verdicts(&il, &hil, 32);
    assert!(verdicts.iter().all(|verdict| *verdict == Verdict::Agree), "{verdicts:?}");
}

/// A program of `arch`, with the delay slots `slots`, each line at the
/// address it names.
fn program_of(arch: &dyn Arch, lines: &[(u64, &str)], slots: &[DelaySlot]) -> Program {
    let statements: Vec<Statement> = lines
        .iter()
        .map(|(address, text)| Statement { address: *address, text: text.to_string() })
        .collect();
    Program::new(&statements, slots, Registers::of(arch, Abi::Unix).expect("known registers"))
}

/// The delay slot of the instruction at `branch`, 4 bytes after it.
fn slot(branch: u64, kind: SlotKind) -> DelaySlot {
    DelaySlot { branch, slot: branch + 4, kind }
}

#[test]
fn a_delay_slot_runs_before_its_call_and_its_return() {
    let mips = &Mips32::BIG;
    let slots = [slot(0x1000, SlotKind::Always), slot(0x1008, SlotKind::Always)];
    let il = program_of(
        mips,
        &[(0x1000, "call f"), (0x1004, "a0 = s0"), (0x1008, "return"), (0x100c, "v0 = 1")],
        &slots,
    );
    // The high IL folds the slot of the call into it, and shows the slot of
    // the return before it.
    let hil =
        program_of(mips, &[(0x1000, "f(s0)"), (0x100c, "v0 = 1"), (0x1008, "return")], &slots);
    for seed in 0..16 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "{seed}");
    }
    let late = program_of(mips, &[(0x1000, "f(s0)"), (0x1008, "return")], &slots);
    assert!(matches!(check(&il, &late, ANY, 0), Verdict::Differ { .. }));
}

/// What `x0`, `v0` or `eax` held at the return of `program`, and which
/// way its first branch went.
fn result_and_way(program: &Program, seed: u64) -> (u64, Way) {
    let run = Machine::new(program, Inputs::Any, seed).run();
    let way = run.events.iter().find_map(|(_, event)| match event {
        Event::Branch { way, .. } => Some(*way),
        _ => None,
    });
    let result = run.events.iter().find_map(|(_, event)| match event {
        Event::Return { result } => Some(*result),
        _ => None,
    });
    (result.expect("a return"), way.expect("a branch"))
}

#[test]
fn a_branch_tests_before_its_delay_slot_writes() {
    // The slot runs whichever way the branch goes, but after the branch
    // read `v0`.
    let il = program_of(
        &Mips32::BIG,
        &[
            (0x1000, "if (v0 == 0) goto $+0xc"),
            (0x1004, "v0 = 1"),
            (0x1008, "v0 = 2"),
            (0x100c, "return"),
        ],
        &[slot(0x1000, SlotKind::Always)],
    );
    let ways: Vec<(u64, Way)> = (0..32).map(|seed| result_and_way(&il, seed)).collect();
    assert!(ways.contains(&(1, Way::Taken)), "{ways:?}");
    assert!(ways.contains(&(2, Way::NotTaken)), "{ways:?}");
    assert!(ways.iter().all(|pair| matches!(pair, (1, Way::Taken) | (2, Way::NotTaken))));
}

#[test]
fn the_slot_of_a_branch_likely_runs_only_where_it_is_taken() {
    let lines = [
        (0x1000, "if (v0 == 0) goto $+0xc"),
        (0x1004, "v0 = 0x1234"),
        (0x1008, "return"),
        (0x100c, "return"),
    ];
    let likely = program_of(&Mips32::BIG, &lines, &[slot(0x1000, SlotKind::IfTaken)]);
    let ways: Vec<(u64, Way)> = (0..32).map(|seed| result_and_way(&likely, seed)).collect();
    assert!(ways.iter().any(|(_, way)| *way == Way::NotTaken), "{ways:?}");
    for (result, way) in ways {
        match way {
            Way::Taken => assert_eq!(result, 0x1234),
            // `v0` keeps its input, which no seed makes 0x1234.
            Way::NotTaken => assert_ne!(result, 0x1234),
        }
    }
}

#[test]
fn a_write_of_part_of_an_x86_register_keeps_the_rest() {
    let x64 = &X86::BITS64;
    let il = program_of(x64, &[(0x10, "rax = -1"), (0x14, "al = 0"), (0x18, "return")], &[]);
    let hil = program_of(x64, &[(0x10, "rax = -0x100"), (0x18, "return")], &[]);
    assert_eq!(check(&il, &hil, ANY, 0), Verdict::Agree);
    let cleared =
        program_of(x64, &[(0x10, "rax = -1"), (0x14, "eax = eax"), (0x18, "return")], &[]);
    let wide = program_of(x64, &[(0x10, "rax = 0xffffffff"), (0x18, "return")], &[]);
    assert_eq!(check(&cleared, &wide, ANY, 0), Verdict::Agree);
}

#[test]
fn an_i686_call_takes_its_arguments_from_the_stack() {
    let x86 = &X86::BITS32;
    let il = program_of(
        x86,
        &[
            (0x10, "eax = load.32 [esp + 4]"),
            (0x14, "esp = esp - 0x10"),
            (0x18, "store.32 [esp] = eax"),
            (0x1c, "store.32 [esp + 4] = 7"),
            (0x20, "call f"),
            (0x24, "esp = esp + 0x10"),
            (0x28, "return"),
        ],
        &[],
    );
    let hil = program_of(x86, &[(0x20, "ret = f(arg1, 7)"), (0x28, "return")], &[]);
    for seed in 0..16 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "{seed}");
    }
    let wrong = program_of(x86, &[(0x20, "ret = f(arg1, 8)"), (0x28, "return")], &[]);
    assert!(matches!(check(&il, &wrong, ANY, 0), Verdict::Differ { .. }));
}

#[test]
fn a_load_of_pc_on_a32_returns() {
    let arm = &Arm32;
    let il = program_of(
        arm,
        &[
            (0x10, "store.32 [sp - 8] = r4, lr; sp = sp - 8"),
            (0x14, "r4, pc = load.32 [sp]; sp = sp + 8"),
        ],
        &[],
    );
    let hil = program_of(arm, &[(0x14, "return")], &[]);
    assert_eq!(check(&il, &hil, ANY, 0), Verdict::Agree);
}

#[test]
fn a_write_of_pc_that_reads_pc_on_a32_jumps() {
    // A table of branches: `pc` reads 8 bytes on, so case 1 is at 0x1c.
    let arm = &Arm32;
    let il = program_of(
        arm,
        &[
            (0x0c, "r0 = 1"),
            (0x10, "pc = pc + (r0 lsl 2)"),
            (0x14, "r0 = 3"),
            (0x18, "return"),
            (0x1c, "r0 = 9"),
            (0x20, "return"),
        ],
        &[],
    );
    let case_1 = program_of(arm, &[(0x1c, "r0 = 9"), (0x20, "return")], &[]);
    assert_eq!(check(&il, &case_1, ANY, 0), Verdict::Agree);
    let case_0 = program_of(arm, &[(0x14, "r0 = 3"), (0x18, "return")], &[]);
    assert!(matches!(check(&il, &case_0, ANY, 0), Verdict::Differ { .. }));
}

#[test]
fn a_shift_of_a_narrow_load_takes_the_width_of_the_register() {
    // The IL loads the byte into `r0` and then shifts all 32 bits of it.
    let arm = &Arm32;
    let il = program_of(
        arm,
        &[(0x10, "r0 = load.8 [r1]"), (0x14, "r0 = r0 lsl 2"), (0x18, "return")],
        &[],
    );
    let hil = program_of(arm, &[(0x10, "r0 = (load.8 [r1]) lsl 2"), (0x18, "return")], &[]);
    for seed in 0..64 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "seed {seed}");
    }
}

#[test]
fn a_narrow_load_folded_into_an_address_takes_the_width_of_a_pointer() {
    // `movzbl (%esi,%ebp,1),%ecx` and then `movzbl (%eax,%ecx,4),%eax`.
    let x86 = &X86::BITS32;
    let il = program_of(
        x86,
        &[
            (0x10, "ecx = load.8 [esi]"),
            (0x14, "eax = load.8 [eax + 4*ecx]"),
            (0x18, "store.8 [edi] = al"),
            (0x1c, "return"),
        ],
        &[],
    );
    let hil = program_of(
        x86,
        &[
            (0x14, "eax = load.8 [eax + 4*(load.8 [esi])]"),
            (0x18, "store.8 [edi] = al"),
            (0x1c, "return"),
        ],
        &[],
    );
    for seed in 0..64 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "seed {seed}");
    }
}

#[test]
fn a_load_added_to_a_register_takes_the_width_of_the_register() {
    // `ldrb w1, [x23, #0x4a]` and `add w0, w1, w2`: the sum wraps at 32 bits.
    let il = program(&[
        "w1 = load.8 [x23]",
        "w0 = w1 + w2",
        "if (w0 > 0xc7) goto $+0xc",
        "x0 = 1",
        "return",
        "x0 = 2",
        "return",
    ]);
    let hil = program_at(&[
        (0x1008, "if (((load.8 [x23]) + w2) > 0xc7) goto $+0xc"),
        (0x100c, "x0 = 1"),
        (0x1010, "return"),
        (0x1014, "x0 = 2"),
        (0x1018, "return"),
    ]);
    for seed in 0..64 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "seed {seed}");
    }
}

#[test]
fn a_load_of_32_bits_keeps_its_width() {
    // `ldr w0, [x0, #0x50]` and `sub w0, w0, #0x106`: the difference wraps
    // at 32 bits.
    let il = program(&[
        "w0 = load.32 [x0]",
        "w0 = w0 - 0x106",
        "if (w0 u<= w1) goto $+0xc",
        "x0 = 1",
        "return",
        "x0 = 2",
        "return",
    ]);
    let hil = program_at(&[
        (0x1008, "if (((load.32 [x0]) - 0x106) u<= w1) goto $+0xc"),
        (0x100c, "x0 = 1"),
        (0x1010, "return"),
        (0x1014, "x0 = 2"),
        (0x1018, "return"),
    ]);
    for seed in 0..64 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "seed {seed}");
    }
}

#[test]
fn a_compare_reads_a_load_at_its_own_width() {
    // 0x80 is negative as a byte, so the signed compare holds.
    let x86 = &X86::BITS32;
    let il = program_of(
        x86,
        &[(0x10, "store.8 [esi] = 0x80"), (0x14, "eax = (load.8 [esi]) < 0x1"), (0x18, "return")],
        &[],
    );
    let wide = program_of(
        x86,
        &[(0x10, "store.8 [esi] = 0x80"), (0x14, "eax = 1"), (0x18, "return")],
        &[],
    );
    assert_eq!(check(&il, &wide, ANY, 0), Verdict::Agree);
}

#[test]
fn a_run_ends_at_a_call_that_never_returns() {
    // After the call, the IL reads a place that the high IL names by a
    // path the code cannot take.
    let mut il = program(&["call panic", "x0 = load.64 [sp]", "return"]);
    let mut hil = program(&["panic()", "x0 = 7", "return"]);
    assert!(verdicts(&il, &hil, 8).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. })));
    il.ending_calls = HashSet::from([0x1000]);
    hil.ending_calls = HashSet::from([0x1000]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_load_from_a_table_of_cases_reads_its_bytes() {
    // The table at 0x2000 holds 1, so the jump goes to the case at 0x1c.
    let arm = &Arm32;
    let lines = [
        (0x08, "r3 = 0"),
        (0x0c, "r2 = load.8 [r3 + 0x2000]"),
        (0x10, "pc = pc + (r2 lsl 2)"),
        (0x14, "r0 = 3"),
        (0x18, "return"),
        (0x1c, "r0 = 9"),
        (0x20, "return"),
    ];
    let mut il = program_of(arm, &lines, &[]);
    let mut case_1 = program_of(arm, &[(0x1c, "r0 = 9"), (0x20, "return")], &[]);
    for program in [&mut il, &mut case_1] {
        program.tables = vec![(0x2000, vec![1; 0x100])];
    }
    for seed in 0..16 {
        assert_eq!(check(&il, &case_1, ANY, seed), Verdict::Agree, "seed {seed}");
    }
}

#[test]
fn a_jump_to_a_branch_whose_slot_shows_first_runs_the_slot() {
    let mips = &Mips32::BIG;
    let slots = [slot(0x1008, SlotKind::Always)];
    let il = program_of(
        mips,
        &[
            (0x1000, "if (a0 == 0) goto $+0x8"),
            (0x1004, "v0 = 1"),
            (0x1008, "return"),
            (0x100c, "v0 = 2"),
        ],
        &slots,
    );
    let hil = program_of(
        mips,
        &[
            (0x1000, "if (a0 == 0) goto $+0x8"),
            (0x1004, "v0 = 1"),
            (0x100c, "v0 = 2"),
            (0x1008, "return"),
        ],
        &slots,
    );
    for seed in 0..16 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "{seed}");
    }
}

#[test]
fn a_role_at_a_width_reads_the_low_bits_of_the_role() {
    let il = program(&["if (w1 <= 0) goto $+0x8", "return", "return"]);
    let narrow = program(&["if (arg2.32 <= 0) goto $+0x8", "return", "return"]);
    let wide = program(&["if (arg2 <= 0) goto $+0x8", "return", "return"]);
    assert!(verdicts(&il, &narrow, 32).iter().all(|verdict| *verdict == Verdict::Agree));
    assert!(
        verdicts(&il, &wide, 32).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_shift_has_the_width_of_what_it_shifts() {
    let byte = Word::of_width(4, Width::Bits8);
    let shifted =
        binary(BinaryOp::Shift(Shift::Left, ShiftSpelling::Operator), Word::new(1, None), byte);
    assert_eq!(shifted.width, None);
    let word = Word::of_width(1, Width::Bits32);
    let wide = binary(
        BinaryOp::Shift(Shift::Left, ShiftSpelling::Operator),
        word,
        Word::of_width(12, Width::Bits8),
    );
    assert_eq!(wide, Word::of_width(1 << 12, Width::Bits32));
}

/// The high IL of `if (f() > 0) goto $+0x8`, with the call at `width`
/// where `width` names one, as a fold into a read of `ret.32` gives.
fn narrow_test_of_call(width: Option<Width>) -> Program {
    let call = Expr::Apply(Box::new(Expr::Name("f".to_string())), Vec::new());
    let left = match width {
        Some(width) => Expr::AtWidth { width, value: Box::new(call) },
        None => call,
    };
    let cond = Expr::Binary(
        BinaryOp::Compare(Relation::Greater),
        Box::new(left),
        Box::new(Expr::Const(crate::tree::Constant { value: 0, radix: crate::tree::Radix::Hex })),
    );
    let branch = TreeStatement::Branch { cond, target: Expr::Relative(8) };
    let lines = vec![
        (0x1000, TreeLine::Statements(vec![branch])),
        (0x1004, TreeLine::Statements(vec![TreeStatement::Return])),
        (0x1008, TreeLine::Statements(vec![TreeStatement::Return])),
    ];
    Program::of_trees(lines, &[], Registers::aarch64())
}

#[test]
fn a_call_folded_into_a_narrow_test_reads_its_low_bits() {
    let il = program_at(&[
        (0x0ffc, "call f"),
        (0x1000, "if (w0 > 0) goto $+0x8"),
        (0x1004, "return"),
        (0x1008, "return"),
    ]);
    let narrow = narrow_test_of_call(Some(Width::Bits32));
    let whole = narrow_test_of_call(None);
    assert!(verdicts(&il, &narrow, 32).iter().all(|verdict| *verdict == Verdict::Agree));
    assert!(
        verdicts(&il, &whole, 32).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_value_at_a_width_fills_the_bits_of_a_register_of_that_width() {
    let il = program(&["return"]);
    let mut run = Machine::new(&il, Inputs::Any, 0);
    let value = |width, bits| Expr::AtWidth {
        width,
        value: Box::new(Expr::Const(crate::tree::Constant {
            value: bits,
            radix: crate::tree::Radix::Hex,
        })),
    };
    let word = |run: &mut Machine, expr| run.word(&expr, Width::Bits64).unwrap();
    assert_eq!(
        word(&mut run, value(Width::Bits32, 0x1_8000_0001)),
        Word::of_width(0x8000_0001, Width::Bits32)
    );
    assert_eq!(word(&mut run, value(Width::Bits64, 0xff)), Word::of_width(0xff, Width::Bits64));
}

#[test]
fn a_place_on_the_stack_takes_the_width_of_the_other_operand() {
    // As `str_format` of Lua on AArch64: the IL loads 32 bits of the place
    // that the high IL compares as `var_8`.
    let il = program_at(&[
        (0x1000, "store.32 [sp - 0x8] = w0"),
        (0x1004, "w3 = load.32 [sp - 0x8]"),
        (0x1008, "flags = compare(w1, w3)"),
        (0x100c, "if (flags.SignedLess) goto $+0x8"),
        (0x1010, "return"),
        (0x1014, "return"),
    ]);
    let hil = program_at(&[
        (0x1000, "var_8 = w0"),
        (0x1008, "flags = compare(w1, var_8)"),
        (0x100c, "if (flags.SignedLess) goto $+0x8"),
        (0x1010, "return"),
        (0x1014, "return"),
    ]);
    assert!(verdicts(&il, &hil, 32).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_place_on_the_stack_takes_no_width_from_a_load_or_a_shift_amount() {
    // As `new_localvar` of Lua on i686: the IL widens the load of a byte
    // before it adds the place to it.
    let il = program(&[
        "x3 = load.64 [sp - 0x8]",
        "w4 = load.8 [x0]",
        "x5 = x3 + x4",
        "store.64 [x1] = x5",
        "x6 = x3 >> x4",
        "store.64 [x2] = x6",
        "return",
    ]);
    let hil = program(&[
        "store.64 [x1] = var_8 + (load.8 [x0])",
        "store.64 [x2] = var_8 >> (load.8 [x0])",
        "return",
    ]);
    assert!(verdicts(&il, &hil, 32).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_conditional_line_runs_only_where_its_condition_holds() {
    let il = program(&["flags = compare(x0, 1)", "if (eq) x1 = 5", "store.64 [x2] = x1", "return"]);
    let select =
        program(&["flags = compare(x0, 1)", "x1 = eq ? 5 : x1", "store.64 [x2] = x1", "return"]);
    let always = program(&["flags = compare(x0, 1)", "x1 = 5", "store.64 [x2] = x1", "return"]);
    assert!(verdicts(&il, &select, 32).iter().all(|verdict| *verdict == Verdict::Agree));
    assert!(
        verdicts(&il, &always, 32).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
    // A return inside the condition ends the run where it holds.
    let returns = program(&["flags = compare(x0, 1)", "if (eq) return", "x0 = 7", "return"]);
    let otherwise = program(&["flags = compare(x0, 1)", "if (ne) x0 = 7", "return"]);
    assert!(verdicts(&returns, &otherwise, 32).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_call_by_distance_goes_that_far_from_its_line() {
    let il =
        program_at(&[(0x1000, "call $+0x100"), (0x1004, "store.64 [x1] = x0"), (0x1008, "return")]);
    // The high IL folds the call into the store, which names the callee by
    // its address.
    let folded = program_at(&[(0x1004, "store.64 [x1] = @0x1100()"), (0x1008, "return")]);
    let elsewhere = program_at(&[(0x1004, "store.64 [x1] = @0x1200()"), (0x1008, "return")]);
    assert!(verdicts(&il, &folded, 16).iter().all(|verdict| *verdict == Verdict::Agree));
    assert!(
        verdicts(&il, &elsewhere, 16)
            .iter()
            .any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

/// `program` with the line at `address` writing the flags where its text
/// does not say so, as `subs x0, x1, #5` shows as `x0 = x1 - 5`.
fn with_quiet_flags(mut program: Program, address: u64) -> Program {
    program.quiet_flags.insert(address);
    program
}

#[test]
fn a_quiet_subtract_leaves_the_flags_of_a_compare() {
    let quiet = with_quiet_flags(
        program_at(&[
            (0x1000, "x0 = x1 - 5"),
            (0x1004, "if (eq) x2 = 1"),
            (0x1008, "store.64 [x3] = x2"),
            (0x100c, "return"),
        ]),
        0x1000,
    );
    let said = program_at(&[
        (0x1000, "flags = compare(x1, 5); x0 = x1 - 5"),
        (0x1004, "if (eq) x2 = 1"),
        (0x1008, "store.64 [x3] = x2"),
        (0x100c, "return"),
    ]);
    assert!(verdicts(&quiet, &said, 32).iter().all(|verdict| *verdict == Verdict::Agree));
    // A call folded into the left side runs once, and the flags come from
    // its result.
    let il = with_quiet_flags(
        program_at(&[
            (0x0ffc, "call f"),
            (0x1000, "x0 = x0 - 0"),
            (0x1004, "if (ne) x0 = 1"),
            (0x1008, "return"),
        ]),
        0x1000,
    );
    let folded = with_quiet_flags(
        program_at(&[(0x1000, "x0 = f() - 0"), (0x1004, "if (ne) x0 = 1"), (0x1008, "return")]),
        0x1000,
    );
    assert!(verdicts(&il, &folded, 32).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_sum_sets_the_carry_as_the_architecture_reads_it() {
    let (max, one) = (Word::of_width(u64::from(u32::MAX), Width::Bits32), Word::new(1, None));
    let arm = Nzcv::of_sum(max, one, Width::Bits32, Carry::OnSum);
    assert!(arm.zero && arm.carry && !arm.overflow && !arm.negative);
    let x86 = Nzcv::of_sum(max, one, Width::Bits32, Carry::Borrow);
    assert!(x86.zero && !x86.carry);
    let top = Word::of_width(0x7fff_ffff, Width::Bits32);
    let overflow = Nzcv::of_sum(top, one, Width::Bits32, Carry::OnSum);
    assert!(overflow.overflow && overflow.negative && !overflow.carry);
}

#[test]
fn a_compare_inside_a_condition_sets_the_flags_in_its_text() {
    let compare = || Expr::Apply(Box::new(Expr::Name("compare".into())), Vec::new());
    let set = TreeStatement::Assign { places: vec![Place::named("flags")], value: compare() };
    let guarded = TreeStatement::Conditional { code: ConditionCode::Ne, body: vec![set.clone()] };
    assert!(sets_flags(&Step::Statement(guarded)));
    assert!(sets_flags(&Step::Statement(set)));
    assert!(!sets_flags(&Step::Statement(TreeStatement::Return)));
}

#[test]
fn an_operation_on_memory_writes_the_width_it_loads() {
    let x86 = |lines: &[&str]| {
        let statements: Vec<Statement> = lines
            .iter()
            .zip((0x1000..).step_by(4))
            .map(|(text, address)| Statement { address, text: text.to_string() })
            .collect();
        let registers = Registers::of(&X86::BITS32, hereticus_arch::Abi::Unix).expect("x86");
        Program::new(&statements, &[], registers)
    };
    let il = x86(&[
        "eax = load.32 [esi + 0x8]",
        "eax = eax + 1",
        "store.32 [esi + 0x8] = eax",
        "return",
    ]);
    let hil =
        x86(&["[esi + 0x8] = load.32 [esi + 0x8] + 1", "eax = load.32 [esi + 0x8]", "return"]);
    let narrow =
        x86(&["[esi + 0x8] = load.8 [esi + 0x8] + 1", "eax = load.32 [esi + 0x8]", "return"]);
    let returns_nothing = Setup { inputs: Inputs::Any, returns: Returns::Nothing };
    let verdicts = |hil: &Program| -> Vec<Verdict> {
        (0..16).map(|seed| check(&il, hil, returns_nothing, seed)).collect()
    };
    assert!(
        verdicts(&hil).iter().all(|verdict| *verdict == Verdict::Agree),
        "{:?}",
        verdicts(&hil)
    );
    assert!(verdicts(&narrow).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. })));
    let unknown = x86(&["[esi + 0x8] = eax", "return"]);
    assert!(matches!(check(&unknown, &unknown, ANY, 0), Verdict::Undecided { .. }));
}
