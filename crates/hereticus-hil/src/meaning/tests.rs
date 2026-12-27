use super::*;
use crate::make::*;
use crate::tree::{ConditionCode, Line as TreeLine, Relation, Shift, ShiftSpelling};
use hereticus_il::Cond;
use hereticus_il::arch::aarch64::Aarch64;
use hereticus_il::arch::arm32::Arm32;
use hereticus_il::arch::mips::Mips32;
use hereticus_il::arch::x86::X86;

/// Any inputs, where the result counts.
const ANY: Setup = Setup { inputs: Inputs::Any, returns: Returns::Value };

/// A program of one view, each line at the next address of 4 bytes.
fn program(lines: &[TreeLine]) -> Program {
    let trees = (0x1000..).step_by(4).zip(lines.iter().cloned()).collect();
    Program::of_trees(trees, &[], Registers::aarch64())
}

/// A program whose lines name their own addresses, as the high IL keeps
/// the addresses of the lines it shows.
fn program_at(lines: &[(u64, TreeLine)]) -> Program {
    Program::of_trees(lines.to_vec(), &[], Registers::aarch64())
}

/// `program` as the high IL, where a name applied to values is a call.
fn as_hil(mut program: Program) -> Program {
    program.view = ViewName::Hil;
    program
}

/// The verdict of each of the first `seeds` seeds.
fn verdicts(il: &Program, hil: &Program, seeds: u64) -> Vec<Verdict> {
    (0..seeds).map(|seed| check(il, hil, ANY, seed)).collect()
}

/// `luaZ_fill` of Lua on AArch64, as the two views show it.
fn lua_fill_il() -> Program {
    program_at(&[
        (
            0x23fc0,
            line(vec![
                store(64, sub(n("sp"), hex(0x30)), vec![n("x29"), n("x30")]),
                set("sp", sub(n("sp"), hex(0x30))),
            ]),
        ),
        (0x23fc4, one(set("x29", n("sp")))),
        (0x23fc8, one(set("x2", add(n("sp"), hex(0x28))))),
        (0x23fcc, one(store(64, add(n("sp"), hex(0x10)), vec![n("x19")]))),
        (0x23fd0, one(set("x19", n("x0")))),
        (0x23fd4, one(set_all(&["x3", "x1"], load(64, add(n("x0"), hex(0x10)))))),
        (0x23fd8, one(set("x0", load(64, add(n("x0"), hex(0x20)))))),
        (0x23fdc, one(call_reg(n("x3")))),
        (0x23fe0, one(branch(cmp(Relation::Equal, n("x0"), dec(0)), rel(0x28)))),
        (0x23fe4, one(set("x1", load(64, add(n("sp"), hex(0x28)))))),
        (0x23fe8, one(branch(cmp(Relation::Equal, n("x1"), dec(0)), rel(0x20)))),
        (0x23fec, one(set("x2", add(n("x0"), dec(1))))),
        (0x23ff0, one(set("x1", sub(n("x1"), dec(1))))),
        (0x23ff4, one(store(64, n("x19"), vec![n("x1"), n("x2")]))),
        (0x23ff8, one(set("w0", load(8, n("x0"))))),
        (0x23ffc, one(set("x19", load(64, add(n("sp"), hex(0x10)))))),
        (
            0x24000,
            line(vec![
                set_all(&["x29", "x30"], load(64, n("sp"))),
                set("sp", add(n("sp"), hex(0x30))),
            ]),
        ),
        (0x24004, one(ret())),
        (0x24008, one(set("w0", neg(hex(0x1))))),
        (0x2400c, one(goto(rel(-0x10)))),
    ])
}

fn lua_fill_hil(lines: &[(u64, TreeLine)]) -> Program {
    program_at(lines)
}

/// The lines of the high IL of `luaZ_fill`.
fn lua_fill_hil_lines() -> [(u64, TreeLine); 11] {
    [
        (0x23fd0, one(set("x19", n("arg1")))),
        (0x23fd4, one(set_all(&["x3", "x1"], load(64, add(n("arg1"), hex(0x10)))))),
        (
            0x23fdc,
            one(ret_call(
                n("x3"),
                vec![load(64, add(n("arg1"), hex(0x20))), n("x1"), addr("var_8")],
            )),
        ),
        (0x23fe0, one(branch(cmp(Relation::Equal, n("ret"), dec(0)), rel(0x28)))),
        (0x23fe4, one(set("x1", n("var_8")))),
        (0x23fe8, one(branch(cmp(Relation::Equal, n("x1"), dec(0)), rel(0x20)))),
        (
            0x23ff4,
            one(store(
                64,
                n("arg1"),
                vec![group(sub(n("x1"), dec(1))), group(add(n("ret"), dec(1)))],
            )),
        ),
        (0x23ff8, one(set("w0", load(8, n("ret"))))),
        (0x24004, one(ret())),
        (0x24008, one(set("w0", neg(hex(0x1))))),
        (0x2400c, one(goto(rel(-0x10)))),
    ]
}

#[test]
fn the_high_il_of_a_real_function_agrees_with_its_il() {
    let (il, hil) = (lua_fill_il(), lua_fill_hil(&lua_fill_hil_lines()));
    assert_eq!(il.unknown_lines() + hil.unknown_lines(), 0);
    for verdict in verdicts(&il, &hil, 64) {
        assert_eq!(verdict, Verdict::Agree);
    }
}

#[test]
fn a_fold_that_reads_the_wrong_value_differs() {
    // The store gives back `ret + 2` where the IL stores `x0 + 1`.
    let mut wrong = lua_fill_hil_lines();
    wrong[6].1 =
        one(store(64, n("arg1"), vec![group(sub(n("x1"), dec(1))), group(add(n("ret"), dec(2)))]));
    let (il, hil) = (lua_fill_il(), lua_fill_hil(&wrong));
    let differs = verdicts(&il, &hil, 64)
        .into_iter()
        .find(|verdict| matches!(verdict, Verdict::Differ { .. }))
        .expect("a seed reaches the store");
    let Verdict::Differ { il, hil } = differs else { unreachable!() };
    assert_eq!(il.line, "store.64 [x19] = x1, x2");
    assert_eq!(hil.line, wrong[6].1.to_string());
}

#[test]
fn a_load_moved_over_a_call_differs() {
    // The call can change memory, so a load after it reads anew.
    let il = program(&[
        one(set("x1", load(64, n("x0")))),
        one(call_reg(n("f"))),
        one(set("x0", load(64, n("x19")))),
        one(ret()),
    ]);
    let hil = program(&[
        one(call(n("f"), vec![n("arg1")])),
        one(set("x0", load(64, n("x19")))),
        one(ret()),
    ]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
    let moved = program(&[
        one(set("x0", load(64, n("x19")))),
        one(call(n("f"), vec![n("arg1")])),
        one(ret()),
    ]);
    assert!(
        verdicts(&il, &moved, 8).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_call_matches_the_arguments_the_high_il_shows() {
    let il = program(&[
        one(set("w1", dec(5))),
        one(set("x0", n("x19"))),
        one(call_reg(n("g"))),
        one(ret()),
    ]);
    let shown = program(&[one(call(n("g"), vec![n("x19"), dec(5)])), one(ret())]);
    assert!(verdicts(&il, &shown, 16).iter().all(|verdict| *verdict == Verdict::Agree));
    let wrong = program(&[one(call(n("g"), vec![n("x19"), dec(6)])), one(ret())]);
    assert!(
        verdicts(&il, &wrong, 16).iter().all(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_write_of_a_w_register_clears_its_upper_half() {
    let il = program(&[one(set("w0", n("w1"))), one(ret())]);
    let same = program(&[one(set("x0", and(n("x1"), hex(0xffffffff)))), one(ret())]);
    assert!(verdicts(&il, &same, 32).iter().all(|verdict| *verdict == Verdict::Agree));
    let wide = program(&[one(set("x0", n("x1"))), one(ret())]);
    assert!(
        verdicts(&il, &wide, 32).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_branch_on_flags_agrees_with_the_compare_it_names() {
    let il = program(&[
        one(set("flags", apply("compare", vec![n("w0"), n("w1")]))),
        one(branch(flags(Cond::SignedLess), rel(0x8))),
        one(ret()),
        one(ret()),
    ]);
    let hil = program_at(&[
        (0x1004, one(branch(cmp(Relation::Less, n("w0"), n("w1")), rel(0x8)))),
        (0x1008, one(ret())),
        (0x100c, one(ret())),
    ]);
    let verdicts = verdicts(&il, &hil, 64);
    assert!(verdicts.iter().all(|verdict| *verdict == Verdict::Agree), "{verdicts:?}");
}

#[test]
fn a_store_in_the_frame_is_no_event() {
    let il = program(&[one(store(64, sub(n("sp"), hex(0x10)), vec![n("x19")])), one(ret())]);
    let hil = program(&[one(ret())]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
    let outside = program(&[one(store(64, n("x0"), vec![n("x19")])), one(ret())]);
    assert!(
        verdicts(&outside, &hil, 8).iter().all(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_line_the_parser_cannot_read_leaves_the_check_undecided() {
    let il = program(&[raw_line("cpuid"), one(ret())]);
    assert_eq!(il.unknown_lines(), 1);
    assert_eq!(
        check(&il, &il, ANY, 0),
        Verdict::Undecided { view: ViewName::Il, line: "cpuid".into(), stop: Stop::UnknownLine }
    );
}

#[test]
fn a_loop_that_does_not_end_stops_at_the_limit() {
    let looping = program(&[one(set("x0", add(n("x0"), dec(1)))), one(goto(rel(-0x4)))]);
    assert!(matches!(
        check(&looping, &looping, ANY, 0),
        Verdict::Undecided { stop: Stop::StepLimit, .. }
    ));
}

/// A jump below the first instruction goes to another function, as the
/// x86-64 `jne` to the throw of `operator new[]`, so the run ends there.
#[test]
fn a_jump_below_the_function_leaves_it() {
    let il = program_at(&[
        (0x1000, one(store(64, n("x1"), vec![n("x2")]))),
        (0x1004, one(goto(rel(-0x100)))),
        (0x1008, one(ret())),
    ]);
    let hil = program_at(&[
        (0x1000, one(store(64, n("x1"), vec![n("x2")]))),
        (0x1004, one(goto(rel(-0x100)))),
    ]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
}

/// A constant shifted into a narrow store shifts in a register of 32 bits,
/// as `luaT_gettm` of Lua sets a bit of a byte, so the amount is not cut
/// to the width of the store.
#[test]
fn a_constant_shifted_into_a_byte_shifts_at_32_bits() {
    let il = program(&[
        one(set("w1", dec(1))),
        one(set("w1", shift(Shift::Left, n("w1"), n("w2")))),
        one(store(8, n("x0"), vec![n("w1")])),
        one(ret()),
    ]);
    let hil = program(&[
        one(store(8, n("arg1"), vec![shift(Shift::Left, dec(1), n("arg3"))])),
        one(ret()),
    ]);
    let setup = Setup { inputs: Inputs::Any, returns: Returns::Nothing };
    assert!((0..32).all(|seed| check(&il, &hil, setup, seed) == Verdict::Agree));
}

#[test]
fn a_view_that_ends_early_differs() {
    let il = program(&[one(call_reg(n("f"))), one(ret())]);
    let hil = program(&[one(ret())]);
    let Verdict::Differ { il, hil } = check(&il, &hil, ANY, 0) else {
        panic!("the call is missing")
    };
    assert!(matches!(il.event, Some(Event::Call { .. })));
    assert!(matches!(hil.event, Some(Event::Return { .. })));
}

/// An unsigned divide and its remainder put the dividend back together,
/// as MIPS `divu` leaves them in `lo` and `hi`, and a divide by zero gives
/// zero for both.
#[test]
fn a_divide_and_its_remainder_give_back_the_dividend() {
    bolero::check!().with_type::<(u32, u32)>().for_each(|&(left, right)| {
        let width = Width::Bits32;
        let (a, b) = (Word::of_width(left.into(), width), Word::of_width(right.into(), width));
        let of = |op| binary(op, a, b).bits;
        let (quotient, remainder) = (of(BinaryOp::UnsignedDivide), of(BinaryOp::UnsignedRemainder));
        match right {
            0 => assert_eq!((quotient, remainder), (0, 0)),
            _ => assert_eq!(quotient * u64::from(right) + remainder, u64::from(left)),
        }
        // The remainder of a signed divide takes the sign of the dividend.
        let expected = (left as i32).checked_rem(right as i32).unwrap_or(0);
        assert_eq!(of(BinaryOp::Remainder), u64::from(expected as u32));
        assert_eq!(of(BinaryOp::UnsignedMultiply), u64::from(left.wrapping_mul(right)));
    });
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
fn the_bit_fields_of_mips_and_a32_compute_what_the_code_does() {
    let run = |name, arguments: &[u64]| {
        let words: Vec<Word> =
            arguments.iter().map(|bits| Word::of_width(*bits, Width::Bits32)).collect();
        match operation(name, &words, Width::Bits32) {
            Some(Ok(Value::Word(word))) => word.bits,
            other => panic!("{name}: {other:?}"),
        }
    };
    // ext a2, s1, 8, 8 and ins v0, a2, 8, 8
    assert_eq!(run("ext", &[0x1234_5678, 8, 8]), 0x56);
    assert_eq!(run("ins", &[0xffff_ffff, 0x12, 8, 8]), 0xffff_12ff);
    assert_eq!(run("ins", &[0, 0x1ff, 0, 8]), 0xff);
    // bfc r1, 31, 1
    assert_eq!(run("bfc", &[0xffff_ffff, 31, 1]), 0x7fff_ffff);
    assert_eq!(run("seb", &[0x80]), 0xffff_ff80);
    assert_eq!(run("seh", &[0x7fff]), 0x7fff);
    assert_eq!(run("seh", &[0x1_8000]), 0xffff_8000);
    assert_eq!(run("wsbh", &[0x1122_3344]), 0x2211_4433);
    // A field past bit 63 stops the run.
    let words = [
        Word::of_width(1, Width::Bits32),
        Word::of_width(60, Width::Bits32),
        Word::of_width(8, Width::Bits32),
    ];
    assert!(matches!(operation("ext", &words, Width::Bits32), Some(Err(_))));
}

#[test]
fn the_operations_of_powerpc_compute_what_the_code_does() {
    let run = |name, arguments: &[u64]| {
        let words: Vec<Word> =
            arguments.iter().map(|bits| Word::of_width(*bits, Width::Bits64)).collect();
        match operation(name, &words, Width::Bits64) {
            Some(Ok(Value::Word(word))) => word.bits,
            other => panic!("{name}: {other:?}"),
        }
    };
    assert_eq!(run("extsw", &[0x8000_0000]), 0xffff_ffff_8000_0000);
    assert_eq!(run("extsb", &[0x7f]), 0x7f);
    assert_eq!(run("extsh", &[0x8000]), 0xffff_ffff_ffff_8000);
    assert_eq!(run("cntlzw", &[1]), 31);
    assert_eq!(run("cntlzw", &[0xffff_ffff_0000_0000]), 32, "the low word only");
    assert_eq!(run("cntlzd", &[1]), 63);
    assert_eq!(run("mulhwu", &[0xffff_ffff, 2]), 1);
    assert_eq!(run("mulhw", &[0xffff_ffff, 2]), u64::MAX, "-1 * 2 is negative");
    assert_eq!(run("mulhdu", &[u64::MAX, 2]), 1);
    // clrlwi r3, r4, 24
    assert_eq!(run("rlwinm", &[0x1234_5678, 0, 24, 31]), 0x78);
    assert_eq!(run("rotlwi", &[0x8000_0001, 1]), 3);
    assert_eq!(run("extlwi", &[0x1234_5678, 8, 0]), 0x1200_0000);
    assert_eq!(run("rlwimi", &[0xffff_ffff, 0, 0, 24, 31]), 0xffff_ff00);
    // srdi, clrldi and sldi
    assert_eq!(run("rldicl", &[0x1234_5678_9abc_def0, 60, 4]), 0x0123_4567_89ab_cdef);
    assert_eq!(run("rldicl", &[0x1234_5678_9abc_def0, 0, 32]), 0x9abc_def0);
    assert_eq!(run("rldicr", &[0x1234_5678_9abc_def0, 4, 59]), 0x2345_6789_abcd_ef00);
    assert_eq!(run("rldic", &[1, 1, 55]), 2);
    assert_eq!(run("rldimi", &[0, 0xff, 8, 48]), 0xff00);
    assert_eq!(run("rldcl", &[0x10, 0x43, 0]), 0x80, "a shift by a register takes 6 bits");
    let words: Vec<Word> = [1, 40, 0, 0].iter().map(|bits| Word::new(*bits, None)).collect();
    assert!(matches!(operation("rlwinm", &words, Width::Bits64), Some(Err(_))));
    assert!(matches!(operation("fcfid", &words[..1], Width::Bits64), Some(Err(_))));
}

/// `MemPool::Alloc` of tinyxml2 on 64-bit PowerPC: `cmpw` and the branch
/// on it test the low 32 bits of `r9`, which the add can carry past.
fn powerpc64_compare_code(compare: u32) -> Vec<u8> {
    [
        0x8123_0070, // lwz r9, 0x70(r3)
        0x8143_0078, // lwz r10, 0x78(r3)
        0x3929_0001, // addi r9, r9, 1
        compare,
        0x4081_0008, // ble $+8
        0x9123_0078, // stw r9, 0x78(r3)
        0x4e80_0020, // blr
    ]
    .iter()
    .flat_map(|word: &u32| word.to_be_bytes())
    .collect()
}

#[test]
fn a_compare_of_32_bits_and_its_branch_take_the_low_half() {
    use hereticus_il::arch::powerpc::PowerPc;
    let arch = &PowerPc::BIG64;
    let narrow = powerpc64_compare_code(0x7c09_5000); // cmpw r9, r10
    let (insns, _) = hereticus_recovery::arch::decode_all(arch, &narrow, 0x1000);
    let widths = compare_widths(&insns, Width::Bits64);
    assert_eq!(widths.get(&0x100c), Some(&Width::Bits32), "{widths:?}");
    assert_eq!(widths.get(&0x1010), Some(&Width::Bits32), "{widths:?}");
    assert_eq!(widths.len(), 2, "{widths:?}");
    let il = Program::il(arch, &narrow, &insns, None).expect("PowerPC has registers");
    let hil = Program::hil(arch, &narrow, &insns, None).expect("PowerPC has registers");
    assert!(verdicts(&il, &hil, 32).iter().all(|verdict| *verdict == Verdict::Agree));
    let wide = powerpc64_compare_code(0x7c29_5000); // cmpd r9, r10
    let (insns, _) = hereticus_recovery::arch::decode_all(arch, &wide, 0x1000);
    assert!(compare_widths(&insns, Width::Bits64).is_empty());
}

/// What `r3` holds at the end of the IL of a compare of `r3` and `r4` into
/// `cr5`, and an `isel` on bit `bit` of the condition register that picks
/// 1 or 2.
fn selected_on_a_bit(compare: u32, bit: u32, left: u64, right: u64) -> Result<u64, Stop> {
    use hereticus_il::arch::powerpc::PowerPc;
    let words = [
        compare,
        0x38a0_0001,              // li r5, 1
        0x38c0_0002,              // li r6, 2
        0x7c65_301e | (bit << 6), // isel r3, r5, r6, bit
        0x4e80_0020,              // blr
    ];
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
    let (insns, _) = hereticus_recovery::arch::decode_all(&PowerPc::BIG, &code, 0x1000);
    let il = Program::il(&PowerPc::BIG, &code, &insns, None).expect("PowerPC has registers");
    let mut machine = Machine::new(&il, ANY.inputs, 0);
    for (name, value) in [("r3", left), ("r4", right)] {
        machine.set_register(name, value)?;
    }
    for (index, line) in il.lines.iter().enumerate().take(4) {
        machine.line = index;
        let (address, _, Line::Steps(steps)) = line else {
            panic!("line {index} has no steps");
        };
        machine.line_flow(*address, steps)?;
    }
    Ok(machine.read_name("r3")?.bits)
}

/// The compare that writes a field chooses whether its order has a sign.
#[test]
fn a_select_on_a_bit_reads_the_order_of_its_compare() {
    const CMPW: u32 = 0x7e83_2000; // cmpw cr5, r3, r4
    const CMPLW: u32 = 0x7e83_2040; // cmplw cr5, r3, r4
    const LESS: u32 = 20;
    const GREATER: u32 = 21;
    const EQUAL: u32 = 22;
    let (minus_one, one) = (0xffff_ffff, 1);
    for (compare, left, right, holds) in [
        (CMPW, minus_one, one, LESS),
        (CMPLW, minus_one, one, GREATER),
        (CMPW, one, minus_one, GREATER),
        (CMPLW, one, minus_one, LESS),
        (CMPW, one, one, EQUAL),
        (CMPLW, one, one, EQUAL),
    ] {
        for bit in [LESS, GREATER, EQUAL] {
            let expected = if bit == holds { 1 } else { 2 };
            assert_eq!(
                selected_on_a_bit(compare, bit, left, right),
                Ok(expected),
                "{compare:#x} of {left:#x} and {right:#x}, bit {bit}"
            );
        }
    }
}

#[test]
fn a_select_on_a_bit_that_no_run_knows_stops() {
    const CMPW: u32 = 0x7e83_2000; // cmpw cr5, r3, r4
    assert!(matches!(selected_on_a_bit(CMPW, 23, 1, 2), Err(Stop::Unsupported(_))));
    assert_eq!(selected_on_a_bit(CMPW, 0, 1, 2), Err(Stop::UnknownFlags), "cr0 is not set");
    assert!(matches!(condition_bit(32), Err(Stop::Unsupported(_))));
}

#[test]
fn any_code_checks_without_a_panic() {
    bolero::check!().with_type::<(Vec<u32>, u64)>().for_each(|(words, seed)| {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let (insns, _) = hereticus_recovery::arch::decode_all(&Aarch64, &code, 0x1000);
        let il = Program::il(&Aarch64, &code, &insns, None);
        let hil = Program::hil(&Aarch64, &code, &insns, None);
        if let (Some(il), Some(hil)) = (il, hil) {
            let _ = check(&il, &hil, ANY, *seed);
        }
    });
}

/// The high IL hides the save of `x19`, but code that reads through a
/// pointer into the frame reads what the save stored, as a loop past the
/// end of an array on the stack does on random inputs.
#[test]
fn a_read_of_a_hidden_save_reads_the_saved_register() {
    let code: Vec<u8> = [
        0xa9be_7bfd_u32, // stp x29, x30, [sp, #-32]!
        0xf900_0bf3,     // str x19, [sp, #16]
        0x9100_23e1,     // add x1, sp, #8
        0xf940_0420,     // ldr x0, [x1, #8]
        0xf940_0bf3,     // ldr x19, [sp, #16]
        0xa8c2_7bfd,     // ldp x29, x30, [sp], #32
        0xd65f_03c0,     // ret
    ]
    .iter()
    .flat_map(|word| word.to_le_bytes())
    .collect();
    let (insns, _) = hereticus_recovery::arch::decode_all(&Aarch64, &code, 0x1000);
    let il = Program::il(&Aarch64, &code, &insns, None).expect("AArch64 has registers");
    let hil = Program::hil(&Aarch64, &code, &insns, None).expect("AArch64 has registers");
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_load_from_the_slot_of_a_symbol_gives_its_address() {
    let il = program(&[
        one(set("x1", load(64, slot("luaopen_base")))),
        one(call(n("f"), vec![n("x1")])),
        one(ret()),
    ]);
    let hil = program(&[
        one(set("x1", addr("luaopen_base"))),
        one(call(n("f"), vec![n("x1")])),
        one(ret()),
    ]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_load_through_the_address_of_a_slot_gives_the_address_of_its_symbol() {
    // T32 code puts `&@name` in a register and loads through it; the high IL
    // folds the two into `load.32 [@name]`.
    let il = program(&[
        one(set("x3", addr("@luaopen_base"))),
        one(set("x1", load(64, n("x3")))),
        one(store(64, n("x2"), vec![n("x1")])),
        one(ret()),
    ]);
    let folded = program(&[
        one(set("x3", addr("@luaopen_base"))),
        one(set("x1", load(64, slot("luaopen_base")))),
        one(store(64, n("x2"), vec![n("x1")])),
        one(ret()),
    ]);
    let named = program(&[
        one(set("x3", addr("@luaopen_base"))),
        one(set("x1", addr("luaopen_base"))),
        one(store(64, n("x2"), vec![n("x1")])),
        one(ret()),
    ]);
    assert!(verdicts(&il, &folded, 8).iter().all(|verdict| *verdict == Verdict::Agree));
    assert!(verdicts(&il, &named, 8).iter().all(|verdict| *verdict == Verdict::Agree));
}

/// A call through a register that holds the word of a slot goes where a
/// call of the function by its name goes, as `jalr t9` of MIPS after
/// `t9 = load.32 [@strlen]`, which the high IL shows as `strlen(…)`.
#[test]
fn a_call_through_a_slot_goes_to_the_function_it_names() {
    let il =
        program(&[one(set("x16", load(64, slot("strlen")))), one(call_reg(n("x16"))), one(ret())]);
    let hil = program(&[one(ret_call(n("strlen"), vec![n("arg1")])), one(ret())]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_slot_that_the_function_wrote_gives_what_it_wrote() {
    let il = program(&[
        one(set("x0", addr("@luaopen_base"))),
        one(store(64, n("x0"), vec![n("x3")])),
        one(set("x1", load(64, n("x0")))),
        one(call(n("f"), vec![n("x1")])),
        one(ret()),
    ]);
    let address = program(&[
        one(set("x0", addr("@luaopen_base"))),
        one(store(64, n("x0"), vec![n("x3")])),
        one(call(n("f"), vec![addr("luaopen_base")])),
        one(ret()),
    ]);
    assert!(
        verdicts(&il, &address, 8).iter().all(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

/// An argument register that holds what it held before the last call is
/// one that a call can change, so the callee does not read it.
#[test]
fn an_argument_left_from_before_a_call_does_not_count() {
    let il = program(&[
        one(set("x1", dec(5))),
        one(call_reg(n("f"))),
        one(call_reg(n("g"))),
        one(ret()),
    ]);
    let hil = program(&[
        one(ret_call(n("f"), vec![n("arg1"), dec(5)])),
        one(ret_call(n("g"), vec![n("ret"), n("x1")])),
        one(ret()),
    ]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn an_argument_set_after_a_call_counts() {
    let il = program(&[
        one(set("x1", dec(5))),
        one(call_reg(n("f"))),
        one(set("x1", dec(7))),
        one(call_reg(n("g"))),
        one(ret()),
    ]);
    let hil = program(&[
        one(ret_call(n("f"), vec![n("arg1"), dec(5)])),
        one(ret_call(n("g"), vec![n("ret"), dec(8)])),
        one(ret()),
    ]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| matches!(verdict, Verdict::Differ { .. })));
}

#[test]
fn a_call_folded_into_a_later_line_moves_it_past_a_load() {
    // As `str_upper` of Lua: the call can change memory, so a load that the
    // IL makes after the call reads anew.
    let il = program(&[
        one(call_reg(n("f"))),
        one(set("w3", load(8, n("x21")))),
        one(store(8, n("x19"), vec![n("w3")])),
        one(ret()),
    ]);
    let hil = as_hil(program(&[
        one(set("w3", load(8, n("x21")))),
        one(set("x1", apply("f", vec![]))),
        one(store(8, n("x19"), vec![n("w3")])),
        one(ret()),
    ]));
    assert!(
        verdicts(&il, &hil, 16).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn a_jump_to_another_function_counts_only_its_callee() {
    let il = program(&[one(set("x4", dec(7))), one(goto(n("g")))]);
    let hil = program(&[one(goto(n("g")))]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
    let other = program(&[one(goto(n("h")))]);
    assert!(
        verdicts(&il, &other, 8).iter().all(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
}

#[test]
fn the_low_half_is_all_that_counts_with_sign_extended_inputs() {
    let narrow = Setup { inputs: Inputs::SignExtended32, returns: Returns::Value };
    let il = program(&[one(set("w0", n("w1"))), one(call_reg(n("f"))), one(ret())]);
    let hil = program(&[one(call(n("f"), vec![n("arg2")])), one(ret())]);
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
    let il = program(&[one(set("x0", dec(1))), one(ret())]);
    let hil = program(&[one(ret())]);
    assert_eq!(check(&il, &hil, nothing, 0), Verdict::Agree);
    assert!(matches!(check(&il, &hil, ANY, 0), Verdict::Differ { .. }));
}

#[test]
fn a_test_of_bits_sets_the_zero_flag() {
    let il = program(&[
        one(set("flags", and(n("x0"), dec(3)))),
        one(branch(flags(Cond::Equal), rel(0x8))),
        one(ret()),
        one(ret()),
    ]);
    let hil = program_at(&[
        (0x1004, one(branch(cmp(Relation::Equal, group(and(n("x0"), dec(3))), dec(0)), rel(0x8)))),
        (0x1008, one(ret())),
        (0x100c, one(ret())),
    ]);
    let verdicts = verdicts(&il, &hil, 32);
    assert!(verdicts.iter().all(|verdict| *verdict == Verdict::Agree), "{verdicts:?}");
}

/// A program of `arch`, with the delay slots `slots`, each line at the
/// address it names.
fn program_of(arch: &dyn Arch, lines: &[(u64, TreeLine)], slots: &[DelaySlot]) -> Program {
    let registers = Registers::of(arch, Abi::Unix).expect("known registers");
    Program::of_trees(lines.to_vec(), slots, registers)
}

/// The delay slot of the instruction at `branch`, 4 bytes after it.
fn delay_slot(branch: u64, kind: SlotKind) -> DelaySlot {
    DelaySlot { branch, slot: branch + 4, kind }
}

#[test]
fn a_delay_slot_runs_before_its_call_and_its_return() {
    let mips = &Mips32::BIG;
    let slots = [delay_slot(0x1000, SlotKind::Always), delay_slot(0x1008, SlotKind::Always)];
    let il = program_of(
        mips,
        &[
            (0x1000, one(call_reg(n("f")))),
            (0x1004, one(set("a0", n("s0")))),
            (0x1008, one(ret())),
            (0x100c, one(set("v0", dec(1)))),
        ],
        &slots,
    );
    // The high IL folds the slot of the call into it, and shows the slot of
    // the return before it.
    let hil = program_of(
        mips,
        &[
            (0x1000, one(call(n("f"), vec![n("s0")]))),
            (0x100c, one(set("v0", dec(1)))),
            (0x1008, one(ret())),
        ],
        &slots,
    );
    for seed in 0..16 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "{seed}");
    }
    let late = program_of(
        mips,
        &[(0x1000, one(call(n("f"), vec![n("s0")]))), (0x1008, one(ret()))],
        &slots,
    );
    assert!(matches!(check(&il, &late, ANY, 0), Verdict::Differ { .. }));
}

/// A jump through a register reads it before its delay slot writes it, as
/// `jr v0` before `move v0, at` of MIPS16 in `chunk` of Lua.
#[test]
fn a_jump_reads_its_register_before_its_delay_slot_writes() {
    let mips = &Mips32::BIG;
    let slots = [delay_slot(0x1004, SlotKind::Always)];
    let il = program_of(
        mips,
        &[
            (0x1000, one(set("v0", add(n("a0"), dec(8))))),
            (0x1004, one(goto(n("v0")))),
            (0x1008, one(set("v0", n("at")))),
        ],
        &slots,
    );
    let hil = program_of(
        mips,
        &[(0x1008, one(set("v0", n("at")))), (0x1004, one(goto(add(n("arg1"), dec(8)))))],
        &slots,
    );
    for seed in 0..16 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "{seed}");
    }
}

/// What `x0`, `v0` or `eax` held at the return of `program`, and which
/// way its first branch went.
fn result_and_way(program: &Program, seed: u64) -> (u64, Way) {
    let run = Machine::new(program, Inputs::Any, seed).run(Forgets::As(&[]));
    let way = run.events.iter().find_map(|(_, event)| match event {
        Event::Branch { way, .. } => Some(*way),
        Event::Store { .. } | Event::Call { .. } | Event::Trap { .. } | Event::Return { .. } => {
            None
        }
    });
    let result = run.events.iter().find_map(|(_, event)| match event {
        Event::Return { result } => Some(*result),
        Event::Store { .. } | Event::Call { .. } | Event::Branch { .. } | Event::Trap { .. } => {
            None
        }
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
            (0x1000, one(branch(cmp(Relation::Equal, n("v0"), dec(0)), rel(0xc)))),
            (0x1004, one(set("v0", dec(1)))),
            (0x1008, one(set("v0", dec(2)))),
            (0x100c, one(ret())),
        ],
        &[delay_slot(0x1000, SlotKind::Always)],
    );
    let ways: Vec<(u64, Way)> = (0..32).map(|seed| result_and_way(&il, seed)).collect();
    assert!(ways.contains(&(1, Way::Taken)), "{ways:?}");
    assert!(ways.contains(&(2, Way::NotTaken)), "{ways:?}");
    assert!(ways.iter().all(|pair| matches!(pair, (1, Way::Taken) | (2, Way::NotTaken))));
}

#[test]
fn the_slot_of_a_branch_likely_runs_only_where_it_is_taken() {
    let lines = [
        (0x1000, one(branch(cmp(Relation::Equal, n("v0"), dec(0)), rel(0xc)))),
        (0x1004, one(set("v0", hex(0x1234)))),
        (0x1008, one(ret())),
        (0x100c, one(ret())),
    ];
    let likely = program_of(&Mips32::BIG, &lines, &[delay_slot(0x1000, SlotKind::IfTaken)]);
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
    let il = program_of(
        x64,
        &[(0x10, one(set("rax", dec(0)))), (0x14, one(set("al", dec(1)))), (0x18, one(ret()))],
        &[],
    );
    let hil = program_of(x64, &[(0x10, one(set("rax", dec(1)))), (0x18, one(ret()))], &[]);
    assert_eq!(check(&il, &hil, ANY, 0), Verdict::Agree);
    let cleared = program_of(
        x64,
        &[
            (0x10, one(set("rax", neg(dec(1))))),
            (0x14, one(set("eax", n("eax")))),
            (0x18, one(ret())),
        ],
        &[],
    );
    let wide =
        program_of(x64, &[(0x10, one(set("rax", hex(0xffffffff)))), (0x18, one(ret()))], &[]);
    assert_eq!(check(&cleared, &wide, ANY, 0), Verdict::Agree);
}

#[test]
fn an_i686_call_takes_its_arguments_from_the_stack() {
    let x86 = &X86::BITS32;
    let il = program_of(
        x86,
        &[
            (0x10, one(set("eax", load(32, add(n("esp"), dec(4)))))),
            (0x14, one(set("esp", sub(n("esp"), hex(0x10))))),
            (0x18, one(store(32, n("esp"), vec![n("eax")]))),
            (0x1c, one(store(32, add(n("esp"), dec(4)), vec![dec(7)]))),
            (0x20, one(call_reg(n("f")))),
            (0x24, one(set("esp", add(n("esp"), hex(0x10))))),
            (0x28, one(ret())),
        ],
        &[],
    );
    let hil = program_of(
        x86,
        &[(0x20, one(ret_call(n("f"), vec![n("arg1"), dec(7)]))), (0x28, one(ret()))],
        &[],
    );
    for seed in 0..16 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "{seed}");
    }
    let wrong = program_of(
        x86,
        &[(0x20, one(ret_call(n("f"), vec![n("arg1"), dec(8)]))), (0x28, one(ret()))],
        &[],
    );
    assert!(matches!(check(&il, &wrong, ANY, 0), Verdict::Differ { .. }));
}

/// `uxtah` of A32 adds the low half of its second register, widened, to
/// its first. Run as a call, it made memory read anew, so a load that the
/// high IL folded past it, as in `deflate_slow` of zlib for T32, read
/// another value.
#[test]
fn an_extend_and_add_adds_the_low_part() {
    let word = |bits: u64| Word::of_width(bits, Width::Bits32);
    let run = |name: &str| match operation(name, &[word(0x1000), word(0x1234_f678)], Width::Bits32)
    {
        Some(Ok(Value::Word(result))) => result.bits,
        other => panic!("{name}: {other:?}"),
    };
    assert_eq!(run("uxtah"), 0x1000 + 0xf678);
    assert_eq!(run("sxtah"), 0x1000 - 0x988);
    assert_eq!(run("uxtab"), 0x1000 + 0x78);
    assert_eq!(run("sxtab"), 0x1000 + 0x78);
}

/// After a call whose callee pops 4 bytes as it returns, as `ret 4` of
/// 32-bit x86, the stack pointer of the caller moves past them, so the IL
/// reads its frame where the high IL names it.
#[test]
fn a_call_moves_the_stack_past_what_its_callee_pops() {
    let x86 = &X86::BITS32;
    let mut il = program_of(
        x86,
        &[
            (0x10, one(store(32, sub(n("esp"), dec(4)), vec![dec(7)]))),
            (0x14, one(set("esp", sub(n("esp"), dec(4))))),
            (0x18, one(call_reg(n("f")))),
            (0x1c, one(set("eax", load(32, sub(n("esp"), dec(4)))))),
            (0x20, one(ret())),
        ],
        &[],
    );
    il.popped.insert(0x18, 4);
    let hil = program_of(
        x86,
        &[(0x18, one(call(n("f"), vec![]))), (0x1c, one(set("eax", dec(7)))), (0x20, one(ret()))],
        &[],
    );
    for seed in 0..8 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "{seed}");
    }
}

/// An argument past the eighth names a place on the stack where the
/// arguments come there, as `arg9` of 32-bit x86.
#[test]
fn an_argument_past_the_eighth_reads_from_the_stack() {
    assert_eq!(argument_index(9), Ok(8));
    assert!(argument_index(0).is_err());
    let x86 = &X86::BITS32;
    let il = program_of(
        x86,
        &[(0x10, one(set("eax", load(32, add(n("esp"), hex(0x24)))))), (0x14, one(ret()))],
        &[],
    );
    let hil = program_of(x86, &[(0x10, one(set("eax", n("arg9")))), (0x14, one(ret()))], &[]);
    for seed in 0..8 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "{seed}");
    }
}

/// Before a jump to another function, 32-bit x86 code can write an
/// argument that the caller passed on the stack, which the high IL shows
/// as `arg1 = esi`, as `io_close` of Lua does.
#[test]
fn a_write_of_an_i686_argument_stores_to_its_place() {
    let x86 = &X86::BITS32;
    let il = program_of(
        x86,
        &[(0x10, one(store(32, add(n("esp"), dec(4)), vec![dec(5)]))), (0x14, one(goto(n("f"))))],
        &[],
    );
    let hil = program_of(x86, &[(0x10, one(set("arg1", dec(5)))), (0x14, one(goto(n("f"))))], &[]);
    for seed in 0..8 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "{seed}");
    }
}

/// `math_acos` of Lua on soft-float A32: `acos` gives back a `double` in
/// `r0` and `r1`, and the high IL folds `r1 = 1` into the first call.
#[test]
fn a_call_on_a32_gives_back_the_high_half_in_r1() {
    let arm = &Arm32;
    let il = program_of(
        arm,
        &[
            (0x10, one(set("r1", dec(1)))),
            (0x14, one(set("r4", n("r0")))),
            (0x18, one(call_reg(n("luaL_checknumber")))),
            (0x1c, one(call_reg(n("acos")))),
            (0x20, one(set("r2", n("r0")))),
            (0x24, one(set("r0", n("r4")))),
            (0x28, one(set("r3", n("r1")))),
            (0x2c, one(call_reg(n("lua_pushnumber")))),
            (0x30, one(ret())),
        ],
        &[],
    );
    let hil = program_of(
        arm,
        &[
            (0x18, one(ret_call(n("luaL_checknumber"), vec![n("arg1"), dec(1)]))),
            (0x1c, one(ret_call(n("acos"), vec![n("ret")]))),
            (0x2c, one(call(n("lua_pushnumber"), vec![n("arg1"), n("r1"), n("ret"), n("r1")]))),
            (0x30, one(ret())),
        ],
        &[],
    );
    let setup = Setup { inputs: Inputs::Any, returns: Returns::Nothing };
    assert!((0..8).all(|seed| check(&il, &hil, setup, seed) == Verdict::Agree));
}

/// A MIPS16e `save` stores the register arguments into their homes in the
/// area of the caller. The high IL hides the `save` and reads such a home
/// as `arg_4`, which holds `a1` from the entry.
#[test]
fn the_home_of_a_mips_argument_holds_it() {
    let mips = &Mips32::BIG;
    let il = program_of(
        mips,
        &[(0x10, one(set("a0", n("a1")))), (0x14, one(call_reg(n("f")))), (0x18, one(ret()))],
        &[],
    );
    let hil =
        program_of(mips, &[(0x14, one(call(n("f"), vec![n("arg_4")]))), (0x18, one(ret()))], &[]);
    let setup = Setup { inputs: Inputs::Any, returns: Returns::Nothing };
    assert!((0..8).all(|seed| check(&il, &hil, setup, seed) == Verdict::Agree));
}

/// A MIPS call gives back the high half of a 64-bit result in `v1`, so
/// a read of `v1` after it reads what the call gave.
#[test]
fn a_call_on_mips_changes_v1() {
    let mips = &Mips32::BIG;
    let il = program_of(
        mips,
        &[
            (0x10, one(set("v1", dec(5)))),
            (0x14, one(call_reg(n("f")))),
            (0x18, one(store(32, n("a0"), vec![n("v1")]))),
            (0x1c, one(ret())),
        ],
        &[],
    );
    let hil = program_of(
        mips,
        &[
            (0x14, one(ret_call(n("f"), vec![]))),
            (0x18, one(store(32, n("arg1"), vec![dec(5)]))),
            (0x1c, one(ret())),
        ],
        &[],
    );
    let setup = Setup { inputs: Inputs::Any, returns: Returns::Nothing };
    assert!((0..8).all(|seed| matches!(check(&il, &hil, setup, seed), Verdict::Differ { .. })));
}

/// A shift by a register of 39 shifts each bit out on A32, which reads
/// the low byte of the amount, and by 7 on MIPS, which reads 5 bits.
#[test]
fn a_shift_reads_its_amount_as_the_architecture_does() {
    let stored = |arch: &dyn Arch, names: [&str; 3], value: u64| {
        let [value_reg, amount, address] = names;
        let il = program_of(
            arch,
            &[
                (0x10, one(set(amount, dec(39)))),
                (0x14, one(set(value_reg, dec(1)))),
                (0x18, one(set(value_reg, shift(Shift::Left, n(value_reg), n(amount))))),
                (0x1c, one(store(32, n(address), vec![n(value_reg)]))),
                (0x20, one(ret())),
            ],
            &[],
        );
        let hil = program_of(
            arch,
            &[(0x1c, one(store(32, n(address), vec![dec(value)]))), (0x20, one(ret()))],
            &[],
        );
        let setup = Setup { inputs: Inputs::Any, returns: Returns::Nothing };
        (0..4).all(|seed| check(&il, &hil, setup, seed) == Verdict::Agree)
    };
    assert!(stored(&Arm32, ["r0", "r3", "r1"], 0));
    assert!(!stored(&Arm32, ["r0", "r3", "r1"], 0x80));
    assert!(stored(&Mips32::BIG, ["v0", "a3", "a1"], 0x80));
}

#[test]
fn a_load_of_pc_on_a32_returns() {
    let arm = &Arm32;
    let il = program_of(
        arm,
        &[
            (
                0x10,
                line(vec![
                    store(32, sub(n("sp"), dec(8)), vec![n("r4"), n("lr")]),
                    set("sp", sub(n("sp"), dec(8))),
                ]),
            ),
            (
                0x14,
                line(vec![
                    set_all(&["r4", "pc"], load(32, n("sp"))),
                    set("sp", add(n("sp"), dec(8))),
                ]),
            ),
        ],
        &[],
    );
    let hil = program_of(arm, &[(0x14, one(ret()))], &[]);
    assert_eq!(check(&il, &hil, ANY, 0), Verdict::Agree);
}

#[test]
fn a_write_of_pc_that_reads_pc_on_a32_jumps() {
    // A table of branches: `pc` reads 8 bytes on, so case 1 is at 0x1c.
    let arm = &Arm32;
    let il = program_of(
        arm,
        &[
            (0x0c, one(set("r0", dec(1)))),
            (0x10, one(set("pc", add(n("pc"), group(shift_word(Shift::Left, n("r0"), dec(2))))))),
            (0x14, one(set("r0", dec(3)))),
            (0x18, one(ret())),
            (0x1c, one(set("r0", dec(9)))),
            (0x20, one(ret())),
        ],
        &[],
    );
    let case_1 = program_of(arm, &[(0x1c, one(set("r0", dec(9)))), (0x20, one(ret()))], &[]);
    assert_eq!(check(&il, &case_1, ANY, 0), Verdict::Agree);
    let case_0 = program_of(arm, &[(0x14, one(set("r0", dec(3)))), (0x18, one(ret()))], &[]);
    assert!(matches!(check(&il, &case_0, ANY, 0), Verdict::Differ { .. }));
}

/// Clang jumps through a table of distances with `add pc, r1, r0`, which
/// names no `pc` to read.
#[test]
fn a_sum_written_to_pc_on_a32_jumps() {
    let arm = &Arm32;
    let il = program_of(
        arm,
        &[
            (0x08, one(set("r1", hex(0x14)))),
            (0x0c, one(set("r0", dec(4)))),
            (0x10, one(set("pc", add(n("r1"), n("r0"))))),
            (0x14, one(ret())),
            (0x18, one(set("r0", dec(9)))),
            (0x1c, one(ret())),
        ],
        &[],
    );
    let taken = program_of(arm, &[(0x18, one(set("r0", dec(9)))), (0x1c, one(ret()))], &[]);
    assert_eq!(check(&il, &taken, ANY, 0), Verdict::Agree);
}

#[test]
fn a_shift_of_a_narrow_load_takes_the_width_of_the_register() {
    // The IL loads the byte into `r0` and then shifts all 32 bits of it.
    let arm = &Arm32;
    let il = program_of(
        arm,
        &[
            (0x10, one(set("r0", load(8, n("r1"))))),
            (0x14, one(set("r0", shift_word(Shift::Left, n("r0"), dec(2))))),
            (0x18, one(ret())),
        ],
        &[],
    );
    let hil = program_of(
        arm,
        &[
            (0x10, one(set("r0", shift_word(Shift::Left, group(load(8, n("r1"))), dec(2))))),
            (0x18, one(ret())),
        ],
        &[],
    );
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
            (0x10, one(set("ecx", load(8, n("esi"))))),
            (0x14, one(set("eax", load(8, add(n("eax"), scale(dec(4), n("ecx"))))))),
            (0x18, one(store(8, n("edi"), vec![n("al")]))),
            (0x1c, one(ret())),
        ],
        &[],
    );
    let hil = program_of(
        x86,
        &[
            (
                0x14,
                one(set("eax", load(8, add(n("eax"), scale(dec(4), group(load(8, n("esi")))))))),
            ),
            (0x18, one(store(8, n("edi"), vec![n("al")]))),
            (0x1c, one(ret())),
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
        one(set("w1", load(8, n("x23")))),
        one(set("w0", add(n("w1"), n("w2")))),
        one(branch(cmp(Relation::Greater, n("w0"), hex(0xc7)), rel(0xc))),
        one(set("x0", dec(1))),
        one(ret()),
        one(set("x0", dec(2))),
        one(ret()),
    ]);
    let hil = program_at(&[
        (
            0x1008,
            one(branch(
                cmp(Relation::Greater, group(add(group(load(8, n("x23"))), n("w2"))), hex(0xc7)),
                rel(0xc),
            )),
        ),
        (0x100c, one(set("x0", dec(1)))),
        (0x1010, one(ret())),
        (0x1014, one(set("x0", dec(2)))),
        (0x1018, one(ret())),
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
        one(set("w0", load(32, n("x0")))),
        one(set("w0", sub(n("w0"), hex(0x106)))),
        one(branch(cmp(Relation::UnsignedLessOrEqual, n("w0"), n("w1")), rel(0xc))),
        one(set("x0", dec(1))),
        one(ret()),
        one(set("x0", dec(2))),
        one(ret()),
    ]);
    let hil = program_at(&[
        (
            0x1008,
            one(branch(
                cmp(
                    Relation::UnsignedLessOrEqual,
                    group(sub(group(load(32, n("x0"))), hex(0x106))),
                    n("w1"),
                ),
                rel(0xc),
            )),
        ),
        (0x100c, one(set("x0", dec(1)))),
        (0x1010, one(ret())),
        (0x1014, one(set("x0", dec(2)))),
        (0x1018, one(ret())),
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
        &[
            (0x10, one(store(8, n("esi"), vec![hex(0x80)]))),
            (0x14, one(set("eax", cmp(Relation::Less, group(load(8, n("esi"))), hex(0x1))))),
            (0x18, one(ret())),
        ],
        &[],
    );
    let wide = program_of(
        x86,
        &[
            (0x10, one(store(8, n("esi"), vec![hex(0x80)]))),
            (0x14, one(set("eax", dec(1)))),
            (0x18, one(ret())),
        ],
        &[],
    );
    assert_eq!(check(&il, &wide, ANY, 0), Verdict::Agree);
}

#[test]
fn a_run_ends_at_a_call_that_never_returns() {
    // After the call, the IL reads a place that the high IL names by a
    // path the code cannot take.
    let mut il =
        program(&[one(call_reg(n("panic"))), one(set("x0", load(64, n("sp")))), one(ret())]);
    let mut hil = program(&[one(call(n("panic"), vec![])), one(set("x0", dec(7))), one(ret())]);
    assert!(verdicts(&il, &hil, 8).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. })));
    il.ending_calls = AddressSet::from_iter([0x1000]);
    hil.ending_calls = AddressSet::from_iter([0x1000]);
    assert!(verdicts(&il, &hil, 8).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_load_from_a_table_of_cases_reads_its_bytes() {
    // The table at 0x2000 holds 1, so the jump goes to the case at 0x1c.
    let arm = &Arm32;
    let lines = [
        (0x08, one(set("r3", dec(0)))),
        (0x0c, one(set("r2", load(8, add(n("r3"), hex(0x2000)))))),
        (0x10, one(set("pc", add(n("pc"), group(shift_word(Shift::Left, n("r2"), dec(2))))))),
        (0x14, one(set("r0", dec(3)))),
        (0x18, one(ret())),
        (0x1c, one(set("r0", dec(9)))),
        (0x20, one(ret())),
    ];
    let mut il = program_of(arm, &lines, &[]);
    let mut case_1 = program_of(arm, &[(0x1c, one(set("r0", dec(9)))), (0x20, one(ret()))], &[]);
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
    let slots = [delay_slot(0x1008, SlotKind::Always)];
    let il = program_of(
        mips,
        &[
            (0x1000, one(branch(cmp(Relation::Equal, n("a0"), dec(0)), rel(0x8)))),
            (0x1004, one(set("v0", dec(1)))),
            (0x1008, one(ret())),
            (0x100c, one(set("v0", dec(2)))),
        ],
        &slots,
    );
    let hil = program_of(
        mips,
        &[
            (0x1000, one(branch(cmp(Relation::Equal, n("a0"), dec(0)), rel(0x8)))),
            (0x1004, one(set("v0", dec(1)))),
            (0x100c, one(set("v0", dec(2)))),
            (0x1008, one(ret())),
        ],
        &slots,
    );
    for seed in 0..16 {
        assert_eq!(check(&il, &hil, ANY, seed), Verdict::Agree, "{seed}");
    }
}

#[test]
fn a_role_at_a_width_reads_the_low_bits_of_the_role() {
    let il = program(&[
        one(branch(cmp(Relation::LessOrEqual, n("w1"), dec(0)), rel(0x8))),
        one(ret()),
        one(ret()),
    ]);
    let narrow = program(&[
        one(branch(cmp(Relation::LessOrEqual, n("arg2.32"), dec(0)), rel(0x8))),
        one(ret()),
        one(ret()),
    ]);
    let wide = program(&[
        one(branch(cmp(Relation::LessOrEqual, n("arg2"), dec(0)), rel(0x8))),
        one(ret()),
        one(ret()),
    ]);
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
    as_hil(Program::of_trees(lines, &[], Registers::aarch64()))
}

#[test]
fn a_call_folded_into_a_narrow_test_reads_its_low_bits() {
    let il = program_at(&[
        (0x0ffc, one(call_reg(n("f")))),
        (0x1000, one(branch(cmp(Relation::Greater, n("w0"), dec(0)), rel(0x8)))),
        (0x1004, one(ret())),
        (0x1008, one(ret())),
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
    let il = program(&[one(ret())]);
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
        (0x1000, one(store(32, sub(n("sp"), hex(0x8)), vec![n("w0")]))),
        (0x1004, one(set("w3", load(32, sub(n("sp"), hex(0x8)))))),
        (0x1008, one(set("flags", apply("compare", vec![n("w1"), n("w3")])))),
        (0x100c, one(branch(flags(Cond::SignedLess), rel(0x8)))),
        (0x1010, one(ret())),
        (0x1014, one(ret())),
    ]);
    let hil = program_at(&[
        (0x1000, one(set("var_8", n("w0")))),
        (0x1008, one(set("flags", apply("compare", vec![n("w1"), n("var_8")])))),
        (0x100c, one(branch(flags(Cond::SignedLess), rel(0x8)))),
        (0x1010, one(ret())),
        (0x1014, one(ret())),
    ]);
    assert!(verdicts(&il, &hil, 32).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_place_on_the_stack_takes_no_width_from_a_load_or_a_shift_amount() {
    // As `new_localvar` of Lua on i686: the IL widens the load of a byte
    // before it adds the place to it.
    let il = program(&[
        one(set("x3", load(64, sub(n("sp"), hex(0x8))))),
        one(set("w4", load(8, n("x0")))),
        one(set("x5", add(n("x3"), n("x4")))),
        one(store(64, n("x1"), vec![n("x5")])),
        one(set("x6", shift(Shift::RightArithmetic, n("x3"), n("x4")))),
        one(store(64, n("x2"), vec![n("x6")])),
        one(ret()),
    ]);
    let hil = program(&[
        one(store(64, n("x1"), vec![add(n("var_8"), group(load(8, n("x0"))))])),
        one(store(
            64,
            n("x2"),
            vec![shift(Shift::RightArithmetic, n("var_8"), group(load(8, n("x0"))))],
        )),
        one(ret()),
    ]);
    assert!(verdicts(&il, &hil, 32).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_conditional_line_runs_only_where_its_condition_holds() {
    let il = program(&[
        one(set("flags", apply("compare", vec![n("x0"), dec(1)]))),
        one(when(ConditionCode::Eq, vec![set("x1", dec(5))])),
        one(store(64, n("x2"), vec![n("x1")])),
        one(ret()),
    ]);
    let select = program(&[
        one(set("flags", apply("compare", vec![n("x0"), dec(1)]))),
        one(set("x1", select(ConditionCode::Eq, dec(5), n("x1")))),
        one(store(64, n("x2"), vec![n("x1")])),
        one(ret()),
    ]);
    let always = program(&[
        one(set("flags", apply("compare", vec![n("x0"), dec(1)]))),
        one(set("x1", dec(5))),
        one(store(64, n("x2"), vec![n("x1")])),
        one(ret()),
    ]);
    assert!(verdicts(&il, &select, 32).iter().all(|verdict| *verdict == Verdict::Agree));
    assert!(
        verdicts(&il, &always, 32).iter().any(|verdict| matches!(verdict, Verdict::Differ { .. }))
    );
    // A return inside the condition ends the run where it holds.
    let returns = program(&[
        one(set("flags", apply("compare", vec![n("x0"), dec(1)]))),
        one(when(ConditionCode::Eq, vec![ret()])),
        one(set("x0", dec(7))),
        one(ret()),
    ]);
    let otherwise = program(&[
        one(set("flags", apply("compare", vec![n("x0"), dec(1)]))),
        one(when(ConditionCode::Ne, vec![set("x0", dec(7))])),
        one(ret()),
    ]);
    assert!(verdicts(&returns, &otherwise, 32).iter().all(|verdict| *verdict == Verdict::Agree));
}

#[test]
fn a_call_by_distance_goes_that_far_from_its_line() {
    let il = program_at(&[
        (0x1000, one(call_reg(rel(0x100)))),
        (0x1004, one(store(64, n("x1"), vec![n("x0")]))),
        (0x1008, one(ret())),
    ]);
    // The high IL folds the call into the store, which names the callee by
    // its address.
    let folded = program_at(&[
        (0x1004, one(store(64, n("x1"), vec![apply_to(abs(0x1100), vec![])]))),
        (0x1008, one(ret())),
    ]);
    let elsewhere = program_at(&[
        (0x1004, one(store(64, n("x1"), vec![apply_to(abs(0x1200), vec![])]))),
        (0x1008, one(ret())),
    ]);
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
            (0x1000, one(set("x0", sub(n("x1"), dec(5))))),
            (0x1004, one(when(ConditionCode::Eq, vec![set("x2", dec(1))]))),
            (0x1008, one(store(64, n("x3"), vec![n("x2")]))),
            (0x100c, one(ret())),
        ]),
        0x1000,
    );
    let said = program_at(&[
        (
            0x1000,
            line(vec![
                set("flags", apply("compare", vec![n("x1"), dec(5)])),
                set("x0", sub(n("x1"), dec(5))),
            ]),
        ),
        (0x1004, one(when(ConditionCode::Eq, vec![set("x2", dec(1))]))),
        (0x1008, one(store(64, n("x3"), vec![n("x2")]))),
        (0x100c, one(ret())),
    ]);
    assert!(verdicts(&quiet, &said, 32).iter().all(|verdict| *verdict == Verdict::Agree));
    // A call folded into the left side runs once, and the flags come from
    // its result.
    let il = with_quiet_flags(
        program_at(&[
            (0x0ffc, one(call_reg(n("f")))),
            (0x1000, one(set("x0", sub(n("x0"), dec(0))))),
            (0x1004, one(when(ConditionCode::Ne, vec![set("x0", dec(1))]))),
            (0x1008, one(ret())),
        ]),
        0x1000,
    );
    let folded = as_hil(with_quiet_flags(
        program_at(&[
            (0x1000, one(set("x0", sub(apply("f", vec![]), dec(0))))),
            (0x1004, one(when(ConditionCode::Ne, vec![set("x0", dec(1))]))),
            (0x1008, one(ret())),
        ]),
        0x1000,
    ));
    assert!(verdicts(&il, &folded, 32).iter().all(|verdict| *verdict == Verdict::Agree));
}

/// A process of n32 has 32-bit addresses in 64-bit registers.
#[test]
fn the_width_of_an_address_follows_the_abi() {
    use hereticus_il::arch::mips::Mips32;
    let widths = |arch: &dyn Arch| {
        let registers = Registers::of(arch, Abi::Unix).expect("known registers");
        (registers.pointer, registers.address)
    };
    assert_eq!(widths(&Mips32::BIG_N64), (Width::Bits64, Width::Bits64));
    assert_eq!(widths(&Mips32::BIG_N32), (Width::Bits64, Width::Bits32));
    assert_eq!(widths(&Mips32::LITTLE_N32), (Width::Bits64, Width::Bits32));
    assert_eq!(widths(&Mips32::BIG), (Width::Bits32, Width::Bits32));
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
    let x86 = |lines: &[TreeLine]| {
        let trees = (0x1000..).step_by(4).zip(lines.iter().cloned()).collect();
        let registers = Registers::of(&X86::BITS32, hereticus_arch::Abi::Unix).expect("x86");
        Program::of_trees(trees, &[], registers)
    };
    let il = x86(&[
        one(set("eax", load(32, add(n("esi"), hex(0x8))))),
        one(set("eax", add(n("eax"), dec(1)))),
        one(store(32, add(n("esi"), hex(0x8)), vec![n("eax")])),
        one(ret()),
    ]);
    let hil = x86(&[
        one(set_mem(add(n("esi"), hex(0x8)), add(load(32, add(n("esi"), hex(0x8))), dec(1)))),
        one(set("eax", load(32, add(n("esi"), hex(0x8))))),
        one(ret()),
    ]);
    let narrow = x86(&[
        one(set_mem(add(n("esi"), hex(0x8)), add(load(8, add(n("esi"), hex(0x8))), dec(1)))),
        one(set("eax", load(32, add(n("esi"), hex(0x8))))),
        one(ret()),
    ]);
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
    let unknown = x86(&[one(set_mem(add(n("esi"), hex(0x8)), n("eax"))), one(ret())]);
    assert!(matches!(check(&unknown, &unknown, ANY, 0), Verdict::Undecided { .. }));
}

/// A store of two values reads both before it stores the first, so a load
/// that the high IL shows in place of a register, as `strd r3, r0, [r1,
/// 0x4]` after `ldr r0, [r0, 0x8]` in `lua_rawgeti` of Lua for T32, reads
/// memory as it was before the store.
#[test]
fn a_store_of_two_values_reads_both_first() {
    let arm = &Arm32;
    let il = program_of(
        arm,
        &[
            (0x10, one(set("r0", load(32, n("r1"))))),
            (0x14, one(store(32, n("r1"), vec![n("r3"), n("r0")]))),
            (0x18, one(ret())),
        ],
        &[],
    );
    let hil = program_of(
        arm,
        &[
            (0x14, one(store(32, n("arg2"), vec![n("arg4"), load(32, n("arg2"))]))),
            (0x18, one(ret())),
        ],
        &[],
    );
    let setup = Setup { inputs: Inputs::Any, returns: Returns::Nothing };
    assert!((0..8).all(|seed| check(&il, &hil, setup, seed) == Verdict::Agree));
}

/// Code that compares on `cr2`, then on `cr0`, and branches on `cr2`, as
/// `ble cr2` in `luaL_openlib` of Lua for PowerPC.
fn powerpc_field_code() -> Vec<u8> {
    [
        0x2d04_0000_u32, // cmpwi cr2, r4, 0
        0x2c03_0000,     // cmpwi r3, 0
        0x4089_000c,     // ble cr2, $+0xc
        0x3860_0001,     // li r3, 1
        0x4e80_0020,     // blr
        0x3860_0002,     // li r3, 2
        0x4e80_0020,     // blr
    ]
    .iter()
    .flat_map(|word| word.to_be_bytes())
    .collect()
}

#[test]
fn a_branch_on_a_field_reads_the_compare_of_that_field() {
    use hereticus_il::arch::powerpc::PowerPc;
    let arch = &PowerPc::BIG;
    let code = powerpc_field_code();
    let (insns, _) = hereticus_recovery::arch::decode_all(arch, &code, 0x1000);
    let il = Program::il(arch, &code, &insns, None).expect("PowerPC has registers");
    let hil = Program::hil(arch, &code, &insns, None).expect("PowerPC has registers");
    assert!(verdicts(&il, &hil, 32).iter().all(|verdict| *verdict == Verdict::Agree));
}

/// The flags of `cr2` stay where a compare writes `cr0` after them.
#[test]
fn each_field_keeps_its_own_flags() {
    let field = |number| crate::tree::FlagsField::new(number).expect("a field");
    let il = program(&[
        one(set("cr2", apply("compare", vec![n("x0"), dec(0)]))),
        one(set("flags", apply("compare", vec![n("x1"), dec(0)]))),
        one(branch(Expr::Flags(field(2), Cond::SignedLessOrEqual), rel(0xc))),
        one(set("x0", dec(1))),
        one(ret()),
        one(set("x0", dec(2))),
        one(ret()),
    ]);
    let hil = program(&[
        one(set("x9", dec(0))),
        one(set("x9", dec(0))),
        one(branch(cmp(Relation::LessOrEqual, n("x0"), dec(0)), rel(0xc))),
        one(set("x0", dec(1))),
        one(ret()),
        one(set("x0", dec(2))),
        one(ret()),
    ]);
    assert!(verdicts(&il, &hil, 32).iter().all(|verdict| *verdict == Verdict::Agree));
    let unset = program(&[
        one(branch(Expr::Flags(field(3), Cond::Equal), rel(0x8))),
        one(ret()),
        one(ret()),
    ]);
    assert!(verdicts(&unset, &unset, 1).iter().all(|verdict| *verdict != Verdict::Agree));
}

/// A callee keeps `cr2` to `cr4`, as the PowerPC ABIs require, and can
/// change the other fields.
#[test]
fn a_call_keeps_the_flags_of_cr4_alone() {
    let field = |number| crate::tree::FlagsField::new(number).expect("a field");
    let branch_after_a_call = |number| {
        program(&[
            one(set(&field(number).to_string(), apply("compare", vec![n("x0"), dec(0)]))),
            one(call(n("f"), vec![])),
            one(branch(Expr::Flags(field(number), Cond::Equal), rel(0x8))),
            one(ret()),
            one(ret()),
        ])
    };
    let kept = branch_after_a_call(4);
    assert!(verdicts(&kept, &kept, 8).iter().all(|verdict| *verdict == Verdict::Agree));
    for number in [0, 1, 5] {
        let changed = branch_after_a_call(number);
        assert!(
            verdicts(&changed, &changed, 8).iter().all(|verdict| *verdict != Verdict::Agree),
            "cr{number}"
        );
    }
}

/// The result that a run of `lines` gives on the inputs of `seed`.
fn result_of(program: &Program, seed: u64) -> u64 {
    let run = Machine::new(program, Inputs::Any, seed).run(Forgets::As(&[]));
    let result = run.events.iter().find_map(|(_, event)| match event {
        Event::Return { result } => Some(*result),
        Event::Store { .. } | Event::Call { .. } | Event::Branch { .. } | Event::Trap { .. } => {
            None
        }
    });
    result.unwrap_or_else(|| panic!("no return: {:?}", run.ending))
}

/// Code that writes `al` over a value it does not want leaves unknown bits
/// above, the same ones in both views.
#[test]
fn the_bits_above_a_narrow_write_agree_where_the_value_below_them_is_hidden() {
    let x86 = &X86::BITS32;
    let write = |low| (0x14, one(set("al", dec(low))));
    let il = [(0x10, one(set("eax", n("ecx")))), write(1), (0x18, one(ret()))];
    let il = program_of(x86, &il, &[]);
    let hil = |low| program_of(x86, &[write(low), (0x18, one(ret()))], &[]);
    for seed in 0..16 {
        assert_eq!(check(&il, &hil(1), ANY, seed), Verdict::Agree, "{seed}");
        assert!(matches!(check(&il, &hil(2), ANY, seed), Verdict::Differ { .. }), "{seed}");
    }
}

/// `sete ch` and then `setg cl` make two values in one register.
#[test]
fn a_write_of_the_low_byte_keeps_the_high_byte() {
    let x86 = &X86::BITS32;
    let program = program_of(
        x86,
        &[
            (0x10, one(set("ch", hex(0x12)))),
            (0x14, one(set("cl", hex(0x34)))),
            (0x18, one(set("eax", apply("movzx", vec![n("cx")])))),
            (0x1c, one(ret())),
        ],
        &[],
    );
    assert_eq!(result_of(&program, 0), 0x1234);
}

#[test]
fn a_bit_test_puts_the_bit_in_the_carry() {
    let x86 = &X86::BITS32;
    let taken = |index| {
        let program = program_of(
            x86,
            &[
                (0x10, one(set("edx", hex(0x0200_0000)))),
                (0x14, one(set("flags", apply("bt", vec![n("edx"), dec(index)])))),
                (0x18, one(branch(flags(Cond::UnsignedLess), rel(0x8)))),
                (0x1c, one(ret())),
                (0x20, one(ret())),
            ],
            &[],
        );
        result_and_way(&program, 0).1 == Way::Taken
    };
    assert!(taken(25));
    assert!(!taken(24));
    // The index counts within the register.
    assert!(taken(25 + 32));
}

#[test]
fn an_extend_of_two_bytes_fills_each_half() {
    let value = |name| {
        let lines = [
            (0x10, one(set("r1", hex(0x1280_34f0)))),
            (0x14, one(set("r0", apply(name, vec![n("r1")])))),
            (0x18, one(ret())),
        ];
        result_of(&program_of(&Arm32, &lines, &[]), 0)
    };
    assert_eq!(value("uxtb16"), 0x0080_00f0);
    assert_eq!(value("sxtb16"), 0xff80_fff0);
}

/// `arg1` of i686 names a place in memory, which code can write.
#[test]
fn an_argument_on_the_stack_reads_what_its_place_holds() {
    let lines =
        [(0x10, one(set("arg1", dec(5)))), (0x14, one(set("eax", n("arg1")))), (0x18, one(ret()))];
    assert_eq!(result_of(&program_of(&X86::BITS32, &lines, &[]), 3), 5);
}

/// A callee can write the places of its arguments, so what a run reads
/// there after the call is no longer what the caller stored.
#[test]
fn a_call_forgets_the_places_of_the_arguments_it_hides() {
    let x86 = &X86::BITS32;
    let il = program_of(
        x86,
        &[
            (0x10, one(set("esp", sub(n("esp"), dec(4))))),
            (0x14, one(store(32, n("esp"), vec![dec(7)]))),
            (0x18, one(call_reg(n("f")))),
            (0x1c, one(set("eax", load(32, n("esp"))))),
            (0x20, one(set("esp", add(n("esp"), dec(4))))),
            (0x24, one(ret())),
        ],
        &[],
    );
    let mut hil = program_of(
        x86,
        &[
            (0x18, one(call(n("f"), vec![dec(7)]))),
            (0x1c, one(set("eax", n("var_4")))),
            (0x24, one(ret())),
        ],
        &[],
    );
    let differs = |hil: &Program| {
        (0..16).any(|seed| matches!(check(&il, hil, ANY, seed), Verdict::Differ { .. }))
    };
    assert!(differs(&hil));
    hil.passed = HashMap::from([(0x18, vec![-4])]);
    assert!(!differs(&hil));
}

/// A call of a function that does not write `v1` leaves it.
#[test]
fn a_call_that_keeps_the_high_result_leaves_it() {
    let mut program = program_of(
        &Mips32::BIG,
        &[
            (0x10, one(set("v1", hex(0x55)))),
            (0x14, one(call(abs(0x2000), vec![]))),
            (0x18, one(set("v0", n("v1")))),
            (0x1c, one(ret())),
        ],
        &[],
    );
    assert!((0..16).any(|seed| result_of(&program, seed) != 0x55));
    program.keeps_result_high = HashSet::from([0x2000]);
    assert!((0..16).all(|seed| result_of(&program, seed) == 0x55));
}

/// `slw` of 64-bit PowerPC shifts the low word and clears the high one, so
/// a sum over it that wraps wraps at 64 bits.
#[test]
fn a_word_shift_of_powerpc64_shifts_32_bits() {
    let code: Vec<u8> = [
        0x3860_0001_u32, // li r3, 1
        0x3880_0020,     // li r4, 32
        0x7c63_2030,     // slw r3, r3, r4
        0x3863_ffff,     // addi r3, r3, -1
        0x4e80_0020,     // blr
    ]
    .iter()
    .flat_map(|word| word.to_be_bytes())
    .collect();
    let arch = &hereticus_il::arch::powerpc::PowerPc::BIG64;
    let (insns, _) = hereticus_recovery::arch::decode_all(arch, &code, 0x1000);
    let il = Program::il(arch, &code, &insns, None).expect("PowerPC has registers");
    let hil = Program::hil(arch, &code, &insns, None).expect("PowerPC has registers");
    assert_eq!(result_of(&il, 0), u64::MAX);
    assert_eq!(result_of(&hil, 0), u64::MAX);
}

/// `andi.` compares its result with zero, and `beqlr` returns on that: the
/// function gives back 5 where the low bits of `r4` are clear.
#[test]
fn a_record_form_of_powerpc_sets_the_flags_of_its_result() {
    let code: Vec<u8> = [
        0x3860_0005_u32, // li r3, 5
        0x7089_0007,     // andi. r9, r4, 7
        0x4d82_0020,     // beqlr
        0x3860_0009,     // li r3, 9
        0x4e80_0020,     // blr
    ]
    .iter()
    .flat_map(|word| word.to_be_bytes())
    .collect();
    let arch = &hereticus_il::arch::powerpc::PowerPc::BIG64;
    let (insns, _) = hereticus_recovery::arch::decode_all(arch, &code, 0x1000);
    let il = Program::il(arch, &code, &insns, None).expect("PowerPC has registers");
    let hil = Program::hil(arch, &code, &insns, None).expect("PowerPC has registers");
    let results: HashSet<u64> = (0..32).map(|seed| result_of(&il, seed)).collect();
    assert_eq!(results, HashSet::from([5, 9]));
    assert!(verdicts(&il, &hil, 32).iter().all(|verdict| *verdict == Verdict::Agree));
}

/// Each instruction of RISC-V that the view does not read by an operator
/// alone, on two values that code makes, against what the manual says it
/// computes. Both views run, so a fold that changes the result shows too.
#[test]
fn the_operations_of_riscv_compute_what_the_code_does() {
    use hereticus_il::arch::riscv::RiscV;
    /// A word that writes `a0` from `a1` and `a2`, and what it computes.
    type Case = (u32, fn(u64, u64) -> u64);
    const CASES: [Case; 27] = [
        (0x00c5_853b, |a, b| (a as i32).wrapping_add(b as i32) as u64), // addw
        (0x40c5_853b, |a, b| (a as i32).wrapping_sub(b as i32) as u64), // subw
        (0x02c5_853b, |a, b| (a as i32).wrapping_mul(b as i32) as u64), // mulw
        (0x00c5_953b, |a, b| ((a as i32) << (b % 32)) as u64),          // sllw
        (0x00c5_d53b, |a, b| ((a as u32) >> (b % 32)) as i32 as u64),   // srlw
        (0x40c5_d53b, |a, b| ((a as i32) >> (b % 32)) as u64),          // sraw
        (0x0055_d51b, |a, _| ((a as u32) >> 5) as i32 as u64),          // srliw 5
        (0x02c5_f53b, |a, b| (a as u32).checked_rem(b as u32).unwrap_or(0) as i32 as u64), // remuw
        (0x02c5_d53b, |a, b| (a as u32).checked_div(b as u32).unwrap_or(0) as i32 as u64), // divuw
        (0x20c5_a533, |a, b| (a << 1).wrapping_add(b)),                 // sh1add
        (0x20c5_e53b, |a, b| ((a & 0xffff_ffff) << 3).wrapping_add(b)), // sh3add.uw
        (0x08c5_853b, |a, b| (a & 0xffff_ffff).wrapping_add(b)),        // add.uw
        (0x40c5_c533, |a, b| !(a ^ b)),                                 // xnor
        (0x0ac5_c533, |a, b| (a as i64).min(b as i64) as u64),          // min
        (0x0ac5_f533, |a, b| a.max(b)),                                 // maxu
        (0x60c5_9533, |a, b| a.rotate_left((b % 64) as u32)),           // rol
        (0x60c5_953b, |a, b| (a as u32).rotate_left((b % 32) as u32) as i32 as u64), // rolw
        (0x60c5_d53b, |a, b| (a as u32).rotate_right((b % 32) as u32) as i32 as u64), // rorw
        (0x28c5_9533, |a, b| a | 1 << (b % 64)),                        // bset
        (0x48c5_9533, |a, b| a & !(1 << (b % 64))),                     // bclr
        (0x68c5_9533, |a, b| a ^ 1 << (b % 64)),                        // binv
        (0x48c5_d533, |a, b| a >> (b % 64) & 1),                        // bext
        (0x0ec5_d533, |a, b| if b == 0 { 0 } else { a }),               // czero.eqz
        (0x0ec5_f533, |a, b| if b != 0 { 0 } else { a }),               // czero.nez
        (0x02c5_b533, |a, b| ((u128::from(a) * u128::from(b)) >> 64) as u64), // mulhu
        (0x02c5_9533, |a, b| ((i128::from(a as i64) * i128::from(b as i64)) >> 64) as u64), // mulh
        (0x02c5_a533, |a, b| ((i128::from(a as i64) * i128::from(b)) >> 64) as u64), // mulhsu
    ];
    bolero::check!().with_type::<(i16, u8, i16)>().for_each(|&(high, shift, low)| {
        let (high, low) = (i32::from(high) >> 4, i32::from(low) >> 4);
        let shift = u32::from(shift % 53);
        let (a, b) = ((i64::from(high) << shift) as u64, i64::from(low) as u64);
        for (word, computes) in CASES {
            let code: Vec<u8> = [
                (high as u32) << 20 | 0x593, // li a1, high
                shift << 20 | 0x5_9593,      // slli a1, a1, shift
                (low as u32) << 20 | 0x613,  // li a2, low
                word,
                0x8067, // ret
            ]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
            let arch = &RiscV::BITS64;
            let (insns, _) = hereticus_recovery::arch::decode_all(arch, &code, 0x1000);
            let il = Program::il(arch, &code, &insns, None).expect("RISC-V has registers");
            let hil = Program::hil(arch, &code, &insns, None).expect("RISC-V has registers");
            let text = &insns[3];
            assert_eq!(result_of(&il, 0), computes(a, b), "IL: {text} of {a:#x} and {b:#x}");
            assert_eq!(result_of(&hil, 0), computes(a, b), "high IL: {text} of {a:#x} and {b:#x}");
        }
    });
}
