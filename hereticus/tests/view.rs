//! The IL view names what code points at: the texts it passes and the
//! functions it calls, on every architecture.

use std::path::Path;

use hereticus::matching::{
    Changed, DiffLine, Options, View, diff_with, instruction_diff_in, line_places,
};
use hereticus::obj::Binary;
use hereticus::recovery::arch::decode_all;
use hereticus::view::{Context, il_line_addresses, il_line_depths, il_lines_in};
use rstest::rstest;

/// A library of the backports, built by GCC at -O2 for `arch`.
fn library(project: &str, variant: &str, arch: &str) -> Binary {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../fixtures/build/backports/{project}-{variant}"))
        .join(format!("{arch}-gcc-O2/lib.so"));
    let data = std::fs::read(&path)
        .unwrap_or_else(|err| panic!("{}: {err}, run `just backports` first", path.display()));
    Binary::parse(&data).expect("a fixture library parses")
}

/// The IL of `gz_error` of zlib, built by GCC at -O2 for `arch`.
fn gz_error(arch: &str) -> Vec<String> {
    let binary = library("zlib", "before", arch);
    let function = binary.functions.iter().find(|f| f.name == "gz_error").expect("gz_error");
    let isa = binary.isa_of(function).arch();
    let (insns, _) = decode_all(isa, &function.code, function.address);
    let context = Context {
        links: &binary.links,
        space: &binary.addresses,
        functions: &binary.functions,
        paired: None,
        abi: binary.abi,
        calls: None,
    };
    il_lines_in(isa, &function.code, &insns, Some(context))
}

#[rstest]
fn the_il_names_texts_and_callees(
    #[values("arm", "thumb", "aarch64", "mips", "mipsel", "mips16", "riscv64", "riscv32")]
    arch: &str,
) {
    let lines = gz_error(arch);
    let has = |wanted: &str| lines.iter().any(|line| line.ends_with(wanted));
    assert!(has("call strlen"), "{arch}: {lines:#?}");
    // GCC calls `snprintf` last, and for AArch64 it jumps there instead.
    assert!(has("call snprintf") || has("goto snprintf"), "{arch}: {lines:#?}");
    assert!(has("= &\"%s%s%s\""), "{arch}: {lines:#?}");
}

/// The whole IL of one function, so a change to how any statement reads
/// shows in review.
#[rstest]
fn the_il_of_a_function_is_locked(
    #[values("arm", "thumb", "aarch64", "mips", "mipsel", "mips16", "riscv64", "riscv32")]
    arch: &str,
) {
    insta::assert_snapshot!(format!("gz_error_{arch}"), gz_error(arch).join("\n"));
}

/// The IL of `gz_error`, each line indented two spaces for each level
/// deep it sits, as the TUI shows it.
fn gz_error_indented(arch: &str) -> String {
    let binary = library("zlib", "before", arch);
    let function = binary.functions.iter().find(|f| f.name == "gz_error").expect("gz_error");
    let isa = binary.isa_of(function).arch();
    let (insns, _) = decode_all(isa, &function.code, function.address);
    let depths = il_line_depths(isa, &insns);
    let lines = gz_error(arch);
    assert_eq!(depths.len(), lines.len(), "{arch}: a depth for each line");
    depths
        .into_iter()
        .zip(lines)
        .map(|(depth, line)| format!("{}{line}", "  ".repeat(depth)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The indent of the whole IL of one function, so a change to how deep
/// any line sits shows in review.
#[rstest]
fn the_indented_il_of_a_function_is_locked(
    #[values(
        "arm",
        "thumb",
        "aarch64",
        "mips",
        "mipsel",
        "mips16",
        "i686",
        "x86_64",
        "powerpc",
        "powerpc64le",
        "riscv64",
        "riscv32",
        "mips64",
        "mipsn32"
    )]
    arch: &str,
) {
    let indented = gz_error_indented(arch);
    assert!(indented.lines().any(|line| line.starts_with("  ")), "{arch}: {indented}");
    insta::assert_snapshot!(format!("gz_error_indented_{arch}"), indented);
}

/// Each function of a library takes a depth for each line it shows, and
/// a library of loops has lines in a loop in an `if`.
#[rstest]
fn each_line_of_each_function_takes_a_depth(
    #[values(
        "arm",
        "thumb",
        "aarch64",
        "mips",
        "mipsel",
        "mips16",
        "i686",
        "x86_64",
        "powerpc",
        "powerpc64le",
        "riscv64",
        "riscv32",
        "mips64",
        "mipsn32el"
    )]
    arch: &str,
) {
    let binary = library("lua", "before", arch);
    let mut deepest = 0;
    for function in &binary.functions {
        let isa = binary.isa_of(function).arch();
        let (insns, _) = decode_all(isa, &function.code, function.address);
        let depths = il_line_depths(isa, &insns);
        assert_eq!(depths.len(), il_line_addresses(isa, &insns).len(), "{arch}: {}", function.name);
        assert_eq!(
            depths.first().copied().unwrap_or(0),
            0,
            "{arch}: {} starts at no depth",
            function.name
        );
        deepest = deepest.max(depths.into_iter().max().unwrap_or(0));
    }
    assert!(deepest >= 2, "{arch}: the deepest line of Lua sits {deepest} levels deep");
}

/// The places of the lines of the IL view hold their depths, and those of
/// the assembly view none.
#[rstest]
fn only_the_il_view_indents(
    #[values(
        "arm",
        "thumb",
        "aarch64",
        "mips",
        "mipsel",
        "mips16",
        "i686",
        "x86_64",
        "powerpc",
        "powerpc64le",
        "riscv64",
        "riscv32"
    )]
    arch: &str,
) {
    let binary = library("zlib", "before", arch);
    let index = binary.functions.iter().position(|f| f.name == "gz_error").expect("gz_error");
    let assembly = line_places(View::Assembly, &binary, index);
    assert!(assembly.iter().all(|place| place.depth == 0), "{arch}");
    let il = line_places(View::Il, &binary, index);
    assert!(il.iter().any(|place| place.depth > 0), "{arch}");
    assert!(il.is_sorted_by(|earlier, later| earlier.address < later.address), "{arch}");
    let high = line_places(View::Hil, &binary, index);
    assert!(high.iter().any(|place| place.depth > 0), "{arch}");
    assert!(high.len() <= il.len(), "{arch}: the high IL shows no more lines than the IL");
}

/// The diff of the high IL holds one line for each place of each side, as
/// the TUI and `--diff` draw its jumps from the places.
#[rstest]
fn the_high_il_diff_and_its_places_agree(
    #[values(
        "arm",
        "thumb",
        "aarch64",
        "mips",
        "mipsel",
        "mips16",
        "i686",
        "x86_64",
        "powerpc",
        "riscv64",
        "mips64",
        "mips64el",
        "mipsn32",
        "mipsn32el"
    )]
    arch: &str,
) {
    let (before, after) = (library("lua", "before", arch), library("lua", "after", arch));
    let diff = diff_with(&before, &after, Options::default());
    let paired = diff.paired_labels(&before, &after);
    for pair in &diff.matched {
        let lines =
            instruction_diff_in(View::Hil, Some(&paired), &before, pair.before, &after, pair.after);
        let sides = lines.iter().fold((0, 0), |(old, new), line| match line {
            DiffLine::Same(_) | DiffLine::Changed { .. } => (old + 1, new + 1),
            DiffLine::Removed(_) => (old + 1, new),
            DiffLine::Added(_) => (old, new + 1),
        });
        let places = (
            line_places(View::Hil, &before, pair.before).len(),
            line_places(View::Hil, &after, pair.after).len(),
        );
        assert_eq!(sides, places, "{arch}: {}", before.functions[pair.before].label());
    }
}

/// The high IL view of the Lua fix, as `--view hil --diff luaZ_fill` shows
/// it.
#[rstest]
fn the_high_il_diff_of_a_fix_is_locked(#[values("arm", "aarch64", "mips", "mips64")] arch: &str) {
    let (before, after) = (library("lua", "before", arch), library("lua", "after", arch));
    let diff = diff_with(&before, &after, Options::default());
    let index = before.functions.iter().position(|f| f.name == "luaZ_fill").expect("luaZ_fill");
    let pair = diff.matched.iter().find(|pair| pair.before == index).expect("luaZ_fill pairs");
    let lines = instruction_diff_in(
        View::Hil,
        Some(&diff.paired_labels(&before, &after)),
        &before,
        pair.before,
        &after,
        pair.after,
    );
    insta::assert_snapshot!(format!("lua_fix_hil_{arch}"), patch(&lines));
}

/// `lines` as a patch shows them.
fn patch(lines: &[DiffLine]) -> String {
    let shown: Vec<String> = lines
        .iter()
        .map(|line| match line {
            DiffLine::Same(text) => format!("  {text}"),
            DiffLine::Added(text) => format!("+ {text}"),
            DiffLine::Removed(text) => format!("- {text}"),
            DiffLine::Changed { before, after } => format!("- {before}\n+ {after}"),
        })
        .collect();
    shown.join("\n")
}

/// The IL view of the Lua fix, as `--view il --diff luaZ_fill` shows it.
#[rstest]
fn the_il_diff_of_a_fix_is_locked(#[values("arm", "aarch64", "mips16")] arch: &str) {
    let (before, after) = (library("lua", "before", arch), library("lua", "after", arch));
    let diff = diff_with(&before, &after, Options::default());
    let index = before.functions.iter().position(|f| f.name == "luaZ_fill").expect("luaZ_fill");
    let pair = diff.matched.iter().find(|pair| pair.before == index).expect("luaZ_fill pairs");
    let lines = instruction_diff_in(
        View::Il,
        Some(&diff.paired_labels(&before, &after)),
        &before,
        pair.before,
        &after,
        pair.after,
    );
    insta::assert_snapshot!(format!("lua_fix_{arch}"), patch(&lines));
}

/// The stripped library of the backports, built by GCC at -O2 for `arch`.
fn stripped(project: &str, variant: &str, arch: &str) -> Binary {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../fixtures/build/backports/{project}-{variant}"))
        .join(format!("{arch}-gcc-O2/lib-stripped.so"));
    let data = std::fs::read(&path)
        .unwrap_or_else(|err| panic!("{}: {err}, run `just backports` first", path.display()));
    Binary::parse(&data).expect("a fixture library parses")
}

/// A call to a stripped function names it as its pair does, so the call
/// reads the same on both sides of a diff, though its address moved. The
/// Lua fix changes no call to a stripped function. MIPS16e code calls
/// through a register, so it names no stripped callee.
#[rstest]
fn a_call_to_a_stripped_function_names_its_pair(
    #[values("arm", "thumb", "aarch64", "mips")] arch: &str,
) {
    let (before, after) = (stripped("lua", "before", arch), stripped("lua", "after", arch));
    let diff = diff_with(&before, &after, Options::default());
    let paired = diff.paired_labels(&before, &after);
    let (mut same, mut differ) = (0, Vec::new());
    for pair in &diff.matched {
        let lines =
            instruction_diff_in(View::Il, Some(&paired), &before, pair.before, &after, pair.after);
        for line in lines {
            match line {
                DiffLine::Same(text) if text.contains("sub_") => same += 1,
                DiffLine::Added(text) | DiffLine::Removed(text) if text.contains("sub_") => {
                    differ.push(text)
                }
                DiffLine::Same(_)
                | DiffLine::Added(_)
                | DiffLine::Removed(_)
                | DiffLine::Changed { .. } => {}
            }
        }
    }
    assert!(same > 1000, "{arch}: {same} calls to a stripped function");
    assert_eq!(differ, Vec::<String>::new(), "{arch}");
}

/// Lua's `luaZ_init` returns nothing, and `luaZ_fill` an `int`: no call of
/// the first reads its result, and a call of the second does. `lua_dump`
/// gives back what `luaU_dump` gives back, through a tail call, and a
/// table of the data holds `luaB_cocreate`, for a call through a pointer.
/// No export is one, as another binary can read its result.
#[rstest]
fn a_function_whose_result_no_call_reads_returns_nothing(
    #[values("arm", "aarch64", "mips", "x86_64")] arch: &str,
) {
    let binary = library("lua", "after", arch);
    let unread = hereticus::view::call_facts(&binary).unread_results;
    let address = |name: &str| {
        binary.functions.iter().find(|function| function.name == name).expect(name).address
    };
    assert!(unread.contains(&address("luaZ_init")), "{arch}: luaZ_init returns nothing");
    for name in ["luaZ_fill", "luaU_dump", "luaB_cocreate"] {
        assert!(!unread.contains(&address(name)), "{arch}: {name} gives back a result");
    }
    // Code of another binary can call an export of the library and read
    // its result.
    assert!(binary.exported.contains(&address("lua_gettop")), "{arch}: the library exports");
    assert!(binary.exported.iter().all(|export| !unread.contains(export)), "{arch}");
}

/// `mix_two(a, b)` calls `beta(a, b)` with the arguments it was given, so
/// it sets no argument register for the call. The other calls of `beta`
/// set two, so this one shows two. `table` passes `v` to `alpha` in a
/// tail call, and the copy that passes it shows, also where the jump of an
/// unlinked object holds no target yet.
#[rstest]
#[case::x86_64_pe("pe/x86_64-calls.dll", "ecx = arg2.32", "alpha(arg1.32)")]
#[case::aarch64_pe("pe/arm64-calls.dll", "w0 = arg2.32", "alpha(arg1.32)")]
#[case::arm_object("O2/calls.o", "r0 = arg2", "alpha(arg1)")]
fn a_call_takes_the_fewest_arguments_the_other_calls_set(
    #[case] file: &str,
    #[case] copy: &str,
    #[case] alpha: &str,
) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build").join(file);
    let data = std::fs::read(&path)
        .unwrap_or_else(|err| panic!("{}: {err}, run `just fixtures` first", path.display()));
    let binary = Binary::parse(&data).expect("a fixture parses");
    let shown = |name: &str| {
        let index = binary.functions.iter().position(|f| f.name == name).expect(name);
        instruction_diff_in(View::Hil, None, &binary, index, &binary, index)
            .iter()
            .map(|line| match line {
                DiffLine::Same(text) => text.trim().to_string(),
                other @ (DiffLine::Added(_) | DiffLine::Removed(_) | DiffLine::Changed { .. }) => {
                    panic!("{file}: {name} differs from itself: {other:?}")
                }
            })
            .collect::<Vec<_>>()
    };
    let mix_two = shown("mix_two").join("\n");
    assert!(mix_two.contains("beta(arg1, arg2)"), "{file}: {mix_two}");
    // `alpha` reads its argument from a 32-bit register on the 64-bit
    // architectures, so the argument shows its width there.
    assert!(mix_two.contains(alpha), "{file}: {mix_two}");
    let table = shown("table");
    let tail = table.iter().position(|line| line == "goto alpha").expect("a tail call of alpha");
    assert_eq!(table[tail - 1], copy, "{file}");
}

/// The high IL shows a delay slot before its branch, so a jump to the
/// branch comes in at the line of the slot: in `luaZ_fill` of MIPS, the
/// test of `z->eoz` jumps to the `b` that sets `v0 = -1` in its slot.
#[test]
fn a_jump_to_a_branch_comes_in_at_its_delay_slot() {
    let binary = library("lua", "after", "mips");
    let index = binary.functions.iter().position(|f| f.name == "luaZ_fill").expect("luaZ_fill");
    let lines: Vec<String> = instruction_diff_in(View::Hil, None, &binary, index, &binary, index)
        .into_iter()
        .map(|line| match line {
            DiffLine::Same(text) => text.trim().to_string(),
            other @ (DiffLine::Added(_) | DiffLine::Removed(_) | DiffLine::Changed { .. }) => {
                panic!("luaZ_fill differs from itself: {other:?}")
            }
        })
        .collect();
    let places = line_places(View::Hil, &binary, index);
    let line_of = |text: &str| lines.iter().position(|line| line.starts_with(text)).expect(text);
    let test = line_of("if ((load.32 [arg1 + 0x14]) != 0)");
    let slot = line_of("v0 = -0x1");
    assert_eq!(line_of("goto"), slot + 1, "{lines:?}");
    assert_eq!(places[test].jump, Some(places[slot].address));
}

/// The high IL of an object that is not linked yet, by the name of each
/// fixture in `fixtures/build` and function, as a test reads it.
fn unlinked_high_il(file: &str, name: &str) -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build").join(file);
    let data = std::fs::read(&path)
        .unwrap_or_else(|err| panic!("{}: {err}, run `just fixtures` first", path.display()));
    let binary = Binary::parse(&data).expect("a fixture parses");
    let index = binary.functions.iter().position(|f| f.name == name).expect(name);
    instruction_diff_in(View::Hil, None, &binary, index, &binary, index)
        .into_iter()
        .map(|line| match line {
            DiffLine::Same(text) => text.trim().to_string(),
            other @ (DiffLine::Added(_) | DiffLine::Removed(_) | DiffLine::Changed { .. }) => {
                panic!("{file}: {name} differs from itself: {other:?}")
            }
        })
        .collect()
}

/// In an object of MIPS that is not linked, `lui` and the instruction
/// after it that adds the lower half hold zero, and the relocations at
/// them name the symbol: the high IL names it, with what the code adds.
#[test]
fn a_relocation_of_an_unlinked_object_names_its_symbol() {
    assert_eq!(
        unlinked_high_il("mips-nopic-O2/globals.o", "both_globals"),
        ["v0 = (load.32 [other + 0x44]) + (load.32 [table])", "return"]
    );
    assert_eq!(
        unlinked_high_il("mips-nopic-O2/globals.o", "read_table"),
        ["v0 = load.32 [table + ((arg1 & 0x3f) << 2)]", "return"]
    );
}

/// Code as a kernel module holds it reaches data through relocations: at
/// the instructions that form an address, or at a word of a literal pool on
/// ARM. On each architecture the high IL names the array another object
/// defines with the index the code adds, the data of its own, and the text
/// it passes.
#[rstest]
#[case::aarch64("aarch64", "uxtw 2")]
#[case::x86_64("x86_64", "4*rdi")]
#[case::i686("i686", "4*eax")]
#[case::arm("arm", "lsl 2")]
#[case::thumb("thumb", "lsl 2")]
#[case::powerpc("powerpc", "rlwinm(arg1")]
#[case::mips("mips", "<< 2")]
fn a_module_names_the_data_it_reaches(#[case] arch: &str, #[case] index: &str) {
    let file = format!("kmod/{arch}.o");
    let read_table = unlinked_high_il(&file, "read_table").join("\n");
    assert!(read_table.contains("load.32 [table + "), "{arch}: {read_table}");
    assert!(read_table.contains(index), "{arch}: {read_table}");
    let slot = unlinked_high_il(&file, "slot").join("\n");
    assert!(slot.contains("seen + ") && slot.contains(index), "{arch}: {slot}");
    let note = unlinked_high_il(&file, "note").join("\n");
    assert!(note.contains("&\"counter changed\""), "{arch}: {note}");
    assert!(note.contains("counter]") || note.contains("&counter"), "{arch}: {note}");
    // An x86 call holds its relocation past its opcode.
    assert!(note.contains("report"), "{arch}: {note}");
}

/// A call that folds into the load of its result keeps its place among the
/// lines that show: in `str_upper` of Lua, the load of a byte of the text
/// after the call can read what the call wrote, so the call must not move
/// past it into the load that reads the table.
#[test]
fn a_call_folded_into_a_load_moves_past_no_line_that_shows() {
    let binary = library("lua", "before", "aarch64");
    let index = binary.functions.iter().position(|f| f.name == "str_upper").expect("str_upper");
    let lines: Vec<String> = instruction_diff_in(View::Hil, None, &binary, index, &binary, index)
        .into_iter()
        .map(|line| match line {
            DiffLine::Same(text) => text,
            other @ (DiffLine::Added(_) | DiffLine::Removed(_) | DiffLine::Changed { .. }) => {
                panic!("a function differs from itself: {other:?}")
            }
        })
        .collect();
    let call = lines.iter().position(|line| line.contains("__ctype_toupper_loc()"));
    let load = lines.iter().position(|line| line.starts_with("w3 = load.8 "));
    let (Some(call), Some(load)) = (call, load) else { panic!("{lines:#?}") };
    assert!(call < load, "{lines:#?}");
}

/// A copy of an argument keeps its role past a call that keeps the
/// register: in `deflatePending` of zlib, GCC knows that the callee, a
/// function of the same file, keeps `x4` and `x6`, and reads them after
/// the call. Each read shows the argument, so no line reads the register.
#[test]
fn a_copy_of_an_argument_read_after_a_call_keeps_its_role() {
    let binary = library("zlib", "after", "aarch64");
    let index =
        binary.functions.iter().position(|f| f.name == "deflatePending").expect("deflatePending");
    let lines: Vec<String> = instruction_diff_in(View::Hil, None, &binary, index, &binary, index)
        .into_iter()
        .map(|line| match line {
            DiffLine::Same(text) => text,
            other @ (DiffLine::Added(_) | DiffLine::Removed(_) | DiffLine::Changed { .. }) => {
                panic!("a function differs from itself: {other:?}")
            }
        })
        .collect();
    let call = lines.iter().position(|line| line.contains("deflateStateCheck")).expect("the call");
    let reads_register = |line: &String| {
        line.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| word == "x4" || word == "x6")
    };
    assert!(!lines.iter().any(reads_register), "{lines:#?}");
    assert!(lines[call + 1..].iter().any(|line| line.contains("[arg2]")), "{lines:#?}");
}

/// A call shows the arguments its callee reads, where the callee passes
/// some on to a function it calls: `lua_remove` of Lua reads two, which it
/// passes to `index2adr`, and keeps `x6` over that call, which reads as an
/// argument it passes where the code of `index2adr` is not read too.
#[test]
fn a_call_shows_the_arguments_its_callee_passes_on() {
    let binary = library("lua", "after", "aarch64");
    let index =
        binary.functions.iter().position(|f| f.name == "luaL_findtable").expect("luaL_findtable");
    let lines: Vec<String> = instruction_diff_in(View::Hil, None, &binary, index, &binary, index)
        .into_iter()
        .map(|line| match line {
            DiffLine::Same(text) => text,
            other @ (DiffLine::Added(_) | DiffLine::Removed(_) | DiffLine::Changed { .. }) => {
                panic!("a function differs from itself: {other:?}")
            }
        })
        .collect();
    let calls: Vec<&String> = lines.iter().filter(|line| line.contains("lua_remove(")).collect();
    assert!(!calls.is_empty(), "{lines:#?}");
    for call in calls {
        assert_eq!(call.trim(), "lua_remove(arg1, -0x2)", "{lines:#?}");
    }
}

/// A call on 32-bit x86 shows the values it pushes as its arguments, also
/// where code pops the slots again to drop them: in `luaB_pcall` of Lua,
/// `pop eax` and `pop edx` after one call drop its arguments and read no
/// value, so the places they pop hold no value of their own.
#[test]
fn a_call_shows_the_values_it_pushes_where_pops_drop_them() {
    let binary = library("lua", "after", "i686");
    let index = binary.functions.iter().position(|f| f.name == "luaB_pcall").expect("luaB_pcall");
    let lines: Vec<String> = instruction_diff_in(View::Hil, None, &binary, index, &binary, index)
        .into_iter()
        .map(|line| match line {
            DiffLine::Same(text) => text.trim().to_string(),
            other @ (DiffLine::Added(_) | DiffLine::Removed(_) | DiffLine::Changed { .. }) => {
                panic!("a function differs from itself: {other:?}")
            }
        })
        .collect();
    for call in ["luaL_checkany(esi, 1)", "lua_pushboolean(esi, eax)"] {
        assert!(lines.iter().any(|line| line == call), "{call}: {lines:#?}");
    }
}

/// Lua on A32, built with Clang at `level`, before or after its fix.
fn lua_at(variant: &str, level: &str) -> Binary {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../fixtures/build/backports/lua-{variant}/arm-{level}/lib.so"));
    let data = std::fs::read(&path)
        .unwrap_or_else(|err| panic!("{}: {err}, run `just backports` first", path.display()));
    Binary::parse(&data).expect("a fixture library parses")
}

/// Report whether the high IL of each side of `pair` reads the same.
fn reads_the_same(
    diff: &hereticus::matching::Diff,
    before: &Binary,
    after: &Binary,
    at: usize,
) -> bool {
    let pair = &diff.matched[at];
    instruction_diff_in(
        View::Hil,
        Some(&diff.paired_labels(before, after)),
        before,
        pair.before,
        after,
        pair.after,
    )
    .iter()
    .all(|line| matches!(line, DiffLine::Same(_)))
}

/// From -O1 to -O2, Clang allocates the registers of many functions of Lua
/// another way. Each pair that only did so reads the same as high IL, and
/// counts as unchanged; the fix stays changed.
#[test]
fn settling_by_the_high_il_marks_only_what_reads_the_same() {
    let (before, after) = (lua_at("before", "O1"), lua_at("after", "O2"));
    let raw = diff_with(&before, &after, Options::default());
    let mut settled = raw.clone();
    let marked = settled.settle_same_high_il(&before, &after);

    let flipped: Vec<usize> = (0..raw.matched.len())
        .filter(|&at| raw.matched[at].changed != settled.matched[at].changed)
        .collect();
    assert!(marked > 0, "some pairs only moved registers");
    assert_eq!(marked, flipped.len());
    for &at in &flipped {
        assert_eq!(settled.matched[at].changed, Changed::No);
        assert!(reads_the_same(&raw, &before, &after, at));
    }
    for (at, pair) in raw.matched.iter().enumerate() {
        if matches!(pair.changed, Changed::Data | Changed::Unreadable) {
            assert_eq!(settled.matched[at].changed, pair.changed, "kept as it was");
        }
    }
    let fix = before.functions.iter().position(|f| f.name == "luaZ_fill").expect("luaZ_fill");
    let fix = settled.matched.iter().find(|pair| pair.before == fix).expect("luaZ_fill pairs");
    assert_ne!(fix.changed, Changed::No, "the fix still reads as changed");
}

#[test]
fn settling_again_marks_nothing_more() {
    let (before, after) = (lua_at("before", "O1"), lua_at("after", "O2"));
    let mut diff = diff_with(&before, &after, Options::default());
    diff.settle_same_high_il(&before, &after);
    assert_eq!(diff.settle_same_high_il(&before, &after), 0);
}

#[test]
fn settling_a_binary_against_itself_marks_nothing() {
    let binary = lua_at("before", "O2");
    let mut diff = diff_with(&binary, &binary, Options::default());
    assert_eq!(diff.settle_same_high_il(&binary, &binary), 0);
    assert_eq!(diff.changed().count(), 0);
}

/// The facts of the calls of a binary fill a `OnceLock` on many threads,
/// while the high IL of other functions waits for them on the same
/// threads. Over the many functions of a kernel, this once waited forever.
#[test]
fn settling_a_kernel_does_not_wait_forever() {
    let path = |release: &str| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../fixtures/build/openwrt/arm-ex6100v2-kernel-{release}.bin"))
    };
    let Ok(old) = std::fs::read(path("22.03.2")) else {
        eprintln!("skipped: run `just firmware` first");
        return;
    };
    let new = std::fs::read(path("22.03.5")).expect("both kernels");
    let read = |data: &[u8]| {
        Binary::parse_raw(data, 0xc020_8000, hereticus::obj::Isa::Arm32).expect("a kernel reads")
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (before, after) = (read(&old), read(&new));
        let mut diff = diff_with(&before, &after, Options::default());
        let _ = sender.send(diff.settle_same_high_il(&before, &after));
    });
    // A deadlock never ends, so a generous bound still catches it, while a
    // CI runner busy with other tests can take well over two minutes.
    let settled = receiver.recv_timeout(std::time::Duration::from_secs(600));
    assert!(settled.is_ok_and(|count| count > 0), "the settle ends, and finds some");
}

/// From `basic` to `basic_v2`, MIPS firmware changes a shift and a
/// threshold, each a constant of an instruction kept in place. The high IL
/// of one shows no line, and its diff takes the other as one line, so a
/// pair with another constant keeps its verdict.
#[test]
fn settling_keeps_a_changed_constant() {
    let read = |file: &str| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/raw").join(file);
        let data = std::fs::read(&path)
            .unwrap_or_else(|err| panic!("{}: {err}, run `just fixtures` first", path.display()));
        Binary::parse_raw(&data, 0x8000_0000, hereticus::obj::Isa::Mips32).expect("an image reads")
    };
    let (before, after) = (read("mips-O2-basic.bin"), read("mips-O2-basic_v2.bin"));
    let raw = diff_with(&before, &after, Options::default());
    let constants = raw.changed().filter(|pair| pair.kinds.constants > 0).count();
    assert!(constants > 0, "the fixture changes a constant");
    let mut settled = raw.clone();
    settled.settle_same_high_il(&before, &after);
    for (kept, pair) in settled.matched.iter().zip(&raw.matched) {
        if pair.kinds.constants > 0 {
            assert_eq!(kept.changed, pair.changed);
        }
    }
}
