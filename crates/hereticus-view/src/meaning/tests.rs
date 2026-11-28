use super::*;

/// Any inputs, where the result counts.
const ANY: Setup = Setup { inputs: Inputs::Any, returns: Returns::Value };

/// A program of one view, each line at the next address of 4 bytes.
fn program(lines: &[&str]) -> Program {
    let statements: Vec<Statement> = lines
        .iter()
        .zip((0x1000..).step_by(4))
        .map(|(text, address)| Statement { address, text: text.to_string() })
        .collect();
    Program::new(&statements)
}

/// A program whose lines name their own addresses, as the high IL keeps
/// the addresses of the lines it shows.
fn program_at(lines: &[(u64, &str)]) -> Program {
    let statements: Vec<Statement> = lines
        .iter()
        .map(|(address, text)| Statement { address: *address, text: text.to_string() })
        .collect();
    Program::new(&statements)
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
    let il =
        program(&["flags = compare(w0, w1)", "if (flags.SignedLess) goto $+8", "return", "return"]);
    let hil =
        program_at(&[(0x1004, "if (w0 < w1) goto $+8"), (0x1008, "return"), (0x100c, "return")]);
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
fn registers_take_only_the_names_aarch64_gives_them() {
    assert!(matches!(register("x30"), Some(Register::General(30, Width::Bits64))));
    assert!(matches!(register("w0"), Some(Register::General(0, Width::Bits32))));
    for name in ["x31", "x01", "w", "q0", "d15", "xzr1"] {
        assert!(register(name).is_none(), "{name}");
    }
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
        match operation(name, &words) {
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
    assert!(matches!(operation("ubfx", &[word(1), word(60), word(8)]), Some(Err(_))));
    assert!(operation("strlen", &[word(1)]).is_none());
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
    let il = program(&["flags = x0 & 3", "if (flags.Equal) goto $+8", "return", "return"]);
    let hil = program_at(&[
        (0x1004, "if ((x0 & 3) == 0) goto $+8"),
        (0x1008, "return"),
        (0x100c, "return"),
    ]);
    let verdicts = verdicts(&il, &hil, 32);
    assert!(verdicts.iter().all(|verdict| *verdict == Verdict::Agree), "{verdicts:?}");
}
