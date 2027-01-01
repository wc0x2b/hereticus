//! Check the decoder against `llvm-objdump` on every fixture function.
//!
//! Hand-written byte tests only cover encodings someone thought to write. This
//! harness covers everything the compiler emits, which is where a decoder
//! actually fails.
//!
//! The first comparison is on instruction **boundaries and mnemonics**. A
//! disagreement on boundaries means the decoder lost sync, and every
//! instruction after it is wrong. The second compares the operands too,
//! after folding the spellings the two tools differ in, and locks how many
//! still differ.

use std::path::{Path, PathBuf};
use std::process::Command;

use hereticus::il::arch::InsnKind;

use hereticus::obj::{Binary, Isa};
use hereticus::recovery::arch::decode_all;

#[path = "common/objdump.rs"]
mod objdump;
use objdump::{folded, is_vsx_work, powerpc_spelling, printed, syntax_of};

/// One instruction as `llvm-objdump` reported it.
#[derive(Debug, PartialEq, Eq)]
struct ObjdumpInsn {
    address: u64,
    mnemonic: String,
}

/// Reduce a mnemonic to a form both disassemblers agree on.
///
/// The two tools decode the same bits but print them differently. Each rule
/// below was confirmed against the encoding, not assumed:
///
/// * `cmp` always sets flags, so `yaxpeax` writes the `s` suffix that LLVM
///   leaves implied.
/// * `movw` is the wide immediate move, which `yaxpeax` prints as `mov`.
/// * `lsr` is an alias of `mov` with a shifted operand; LLVM prefers the
///   alias.
/// * `rrx` is an alias of `mov` with a rotate-right-extended operand.
/// * `adr` is `add <reg>, pc, #imm`, which LLVM prints in the long form.
/// * LLVM folds the condition code into the mnemonic (`movlo`), while
///   `yaxpeax` keeps it separate. Strip a trailing condition before
///   comparing.
///
/// Keep this list short and justified. Each entry hides a real difference, so
/// a wrong entry hides a real bug.
fn canonical_mnemonic(mnemonic: &str) -> String {
    // A T32 width, as the `.w` of `b.w`, picks an encoding of the same
    // instruction: `llvm-objdump` prints it, and `yaxpeax` does not.
    let mnemonic =
        mnemonic.strip_suffix(".w").or_else(|| mnemonic.strip_suffix(".n")).unwrap_or(mnemonic);
    // Fold spellings before stripping, because `movs` ends in `vs`, which is
    // also the overflow-set condition. Fold again after, because a condition
    // can wrap an alias, as in `movwlt`.
    fold_alias(strip_condition(fold_alias(mnemonic))).to_string()
}

/// Reduce a MIPS mnemonic to a form both disassemblers agree on.
///
/// Kept apart from [`canonical_mnemonic`] because the ARM rules actively
/// damage MIPS names: `beq` ends in the equal condition, so ARM's stripping
/// would reduce both `beq` and `bne` to `b` and hide a decoder that confused
/// the two.
///
/// * `move` is `or <reg>, <reg>, zero`, which LLVM prints as the alias and
///   `yaxpeax` also prefers; both agree, so only the `addu`/`add` pair below
///   needs folding.
/// * `b` is `beq` of a register with itself. `yaxpeax` prints the alias,
///   LLVM prints the underlying branch.
/// * `nop` is `sll zero, zero, 0`, and `move` is `or <reg>, <reg>, zero`.
///   Each tool prefers a different one of the two spellings.
/// * `beqz` and `bnez` compare against `zero`, which LLVM folds into the
///   mnemonic and `yaxpeax` leaves as an operand. The pair stays distinct:
///   `beqz` folds to `beq` and `bnez` to `bne`, so a decoder that confused
///   the two would still fail.
///
/// Every entry here hides a real difference, so each is confirmed against the
/// encoding rather than added to make the test pass.
/// The x86 mnemonic, as `llvm-objdump` prints it in Intel syntax. Both
/// tools print a prefix as a word of its own, so the first word is
/// compared.
fn canonical_x86_mnemonic(mnemonic: &str) -> String {
    mnemonic.to_ascii_lowercase()
}

fn canonical_mips_mnemonic(mnemonic: &str) -> String {
    match mnemonic {
        "b" | "beqz" => "beq",
        "bnez" => "bne",
        "nop" => "sll",
        "move" => "or",
        other => other,
    }
    .to_string()
}

/// Reduce a PowerPC mnemonic to the spelling of `llvm-objdump`: see
/// [`powerpc_spelling`]. Only the name is compared here, so a conditional
/// branch keeps whether it branches where its bit is set, `bt`, or clear,
/// `bf`.
fn canonical_powerpc_mnemonic(mnemonic: &str) -> String {
    let name = match mnemonic {
        "subi" => "addi",
        "subis" => "addis",
        "subf" | "subf." | "subfc" | "subfc." => return mnemonic.replacen("subf", "sub", 1),
        "clrrwi" | "extlwi" => "rlwinm",
        "clrrwi." | "srwi." => "rlwinm.",
        "srdi" | "rotldi" => "rldicl",
        "srdi." => "rldicl.",
        "clrrdi" => "rldicr",
        "vmr" => "vor",
        name if name.starts_with("isel") => "isel",
        other => other,
    };
    powerpc_spelling(name, "").0
}

/// `mv` and the `addi` it is an alias of: see [`riscv_spelling`].
fn canonical_riscv_mnemonic(mnemonic: &str) -> String {
    if mnemonic == "mv" { "addi" } else { mnemonic }.to_string()
}

/// Map the spellings that mean the same encoding onto one name.
fn fold_alias(mnemonic: &str) -> &str {
    match mnemonic {
        "cmps" => "cmp",
        "adr" => "add",
        "movw" | "movs" | "lsr" | "lsrs" | "rrx" => "mov",
        other => other,
    }
}

/// Remove a trailing ARM condition code.
///
/// Only strip when the stem is still a plausible mnemonic. Several mnemonics
/// end in the same letters as a condition (`movs` in `vs`, `ble` in `le`), and
/// stripping those would produce nonsense.
fn strip_condition(mnemonic: &str) -> &str {
    const CONDITIONS: [&str; 17] = [
        "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al",
        // `lo` and `hs` are the other spellings of `cc` and `cs`.
        "lo", "hs",
    ];

    // Mnemonics that end in condition letters but carry no condition.
    const NOT_CONDITIONAL: [&str; 6] = ["b", "bl", "ble", "bls", "movs", "cmps"];

    if NOT_CONDITIONAL.contains(&mnemonic) {
        return mnemonic;
    }

    for suffix in &CONDITIONS {
        if let Some(stem) = mnemonic.strip_suffix(suffix)
            // A real mnemonic is at least two characters, so `bx` survives
            // but a one-letter stem means the match was a coincidence.
            && stem.len() >= 2
        {
            return stem;
        }
    }
    mnemonic
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build")
}

/// Fixture objects that keep their symbols, or an empty list when
/// `just fixtures` has not run.
///
/// Stripped fixtures are skipped. This harness asks `llvm-objdump` to
/// disassemble one symbol at a time, which needs a name, and a recovered
/// function has none. Recovery is measured in `tests/stripped.rs` instead.
fn fixture_objects() -> Vec<PathBuf> {
    let mut objects = Vec::new();
    let Ok(levels) = std::fs::read_dir(fixtures_dir()) else { return objects };

    for level in levels.flatten() {
        let name = level.file_name();
        let name = name.to_string_lossy();
        if name.ends_with("-stripped") || name == "bare" {
            continue;
        }

        let Ok(entries) = std::fs::read_dir(level.path()) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "o") {
                objects.push(path);
            }
        }
    }
    objects.sort();
    objects
}

/// Disassemble one symbol with `llvm-objdump`.
///
/// Returns `None` when `llvm-objdump` is missing, so the test can skip instead
/// of failing on a machine without it.
fn objdump_function(object: &Path, triple: &str, symbol: &str) -> Option<Vec<ObjdumpInsn>> {
    let output = Command::new("llvm-objdump")
        // With a debuginfod server set, `llvm-objdump` asks it over the
        // network about each file: measured, the test took 464 s in place of
        // 18 s.
        .env_remove("DEBUGINFOD_URLS")
        .arg("-d")
        .arg(format!("--triple={triple}"))
        .args(syntax_of(triple))
        .arg(format!("--disassemble-symbols={symbol}"))
        .arg(object)
        .output()
        .ok()?;
    assert!(
        output.status.success(),
        "{}: {symbol}: {}",
        object.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    Some(parse_objdump(&String::from_utf8_lossy(&output.stdout)))
}

/// Pull address and mnemonic out of `llvm-objdump` text.
///
/// Instruction lines look like:
/// ```text
///        0: e0810000     <TAB>add<TAB>r0, r1, r0
/// ```
///
/// The separators are real tab characters, written here as `<TAB>` so the
/// example stays readable.
fn parse_objdump(text: &str) -> Vec<ObjdumpInsn> {
    let mut out = Vec::new();

    for line in text.lines() {
        let Some((address_part, rest)) = line.split_once(':') else { continue };
        let Ok(address) = u64::from_str_radix(address_part.trim(), 16) else { continue };

        // After the colon comes the encoding, then a tab, then the mnemonic.
        let mut fields = rest.split('\t').map(str::trim).filter(|field| !field.is_empty());
        let Some(_encoding) = fields.next() else { continue };
        let Some(mnemonic) = fields.next() else { continue };

        // Data that objdump cannot decode prints as `<unknown>`; skip it.
        if mnemonic.starts_with('<') {
            continue;
        }

        // An instruction with no operands, such as the MIPS `nop`, has
        // nothing between the mnemonic and the symbol annotation objdump
        // appends, so `nop <add>` arrives as one field. Keep the first word.
        let mnemonic = mnemonic.split_whitespace().next().unwrap_or(mnemonic);

        out.push(ObjdumpInsn { address, mnemonic: mnemonic.to_string() });
    }

    out
}

#[test]
fn decoder_agrees_with_objdump() {
    let objects = fixture_objects();
    assert!(
        !objects.is_empty(),
        "no fixtures found in {}; run `just fixtures` first",
        fixtures_dir().display()
    );

    let mut checked_functions = 0usize;
    let mut checked_instructions = 0usize;
    let mut unknown_instructions = 0usize;
    let mut skipped_objects = 0usize;

    for object_path in &objects {
        let data = std::fs::read(object_path).expect("fixture must be readable");
        let binary = Binary::parse(&data).expect("fixture must parse");
        let arch = binary.isa.arch();

        for function in &binary.functions {
            let Some(expected) = objdump_function(object_path, arch.triple(), &function.name)
            else {
                skipped_objects += 1;
                continue;
            };
            if expected.is_empty() {
                continue;
            }

            // The two tools disagree about the end of a function, but the decoder
            // is correct:
            //
            // * A symbol can cover data, such as jump tables, which `llvm-objdump`
            //   skips.
            // * `llvm-objdump` continues to the next symbol, so it can print
            //   alignment padding.
            //
            // Compare only the overlap, which both tools call code.
            let (decoded, _error) = decode_all(arch, &function.code, function.address);
            // `llvm-objdump` prints a run of zero words as `...`, as after
            // a 64-bit PowerPC function, and leaves them out.
            let listed: std::collections::BTreeSet<u64> =
                expected.iter().map(|insn| insn.address).collect();
            let decoded: Vec<_> = decoded
                .into_iter()
                .filter(|insn| {
                    listed.contains(&insn.address) || insn.bytes().iter().any(|&byte| byte != 0)
                })
                .collect();
            let where_ = format!("{}: {}", object_path.display(), function.name);
            let shared = decoded.len().min(expected.len());
            assert!(shared > 0, "{where_}: nothing to compare");

            // Each architecture folds spellings its own way. Using ARM's
            // rules on MIPS would strip real mnemonics down to nothing.
            let canonical: fn(&str) -> String = match binary.isa {
                Isa::Arm32
                | Isa::Thumb2
                | Isa::Arm32Be8
                | Isa::Thumb2Be8
                | Isa::Arm32Be32
                | Isa::Thumb2Be32
                | Isa::Aarch64 => canonical_mnemonic,
                Isa::Mips32 | Isa::Mips32Be | Isa::Mips16 | Isa::Mips16Be => {
                    canonical_mips_mnemonic
                }
                Isa::Mips64 | Isa::Mips64Be | Isa::MipsN32 | Isa::MipsN32Be => {
                    canonical_mips_mnemonic
                }
                Isa::X86_64 | Isa::X86 => canonical_x86_mnemonic,
                Isa::PowerPc | Isa::PowerPcLe | Isa::PowerPc64 | Isa::PowerPc64Le => {
                    canonical_powerpc_mnemonic
                }
                // Both tools print the aliases of the RISC-V manual.
                Isa::RiscV32 | Isa::RiscV64 => canonical_riscv_mnemonic,
            };

            for (ours, theirs) in decoded.iter().zip(&expected).take(shared) {
                assert_eq!(
                    ours.address, theirs.address,
                    "{where_}: address differs at {:#x}",
                    theirs.address
                );
                // `llvm-objdump` decodes NEON, this decoder does not. Those
                // words come back opaque, and their width is already checked
                // by the address comparison above.
                if ours.kind == InsnKind::Unknown || is_vsx_work(ours) {
                    unknown_instructions += 1;
                    continue;
                }

                assert_eq!(
                    canonical(&printed(ours).0),
                    canonical(&theirs.mnemonic),
                    "{where_}: mnemonic differs at {:#x}",
                    theirs.address
                );
                checked_instructions += 1;
            }
            checked_functions += 1;
        }
    }

    if checked_functions == 0 {
        // Reaching here means llvm-objdump is absent. Say so rather than
        // passing silently on a machine that checked nothing.
        eprintln!("llvm-objdump unavailable, skipped {skipped_objects} objects");
        return;
    }

    eprintln!(
        "checked {checked_instructions} instructions in {checked_functions} functions \
         ({unknown_instructions} opaque, mostly NEON and VSX)"
    );
}

/// The normalizer can hide decoder bugs, so test it directly.
#[test]
fn canonical_mnemonic_folds_known_spellings() {
    // Aliases both tools accept for the same encoding.
    for (ours, theirs) in [
        ("cmps", "cmp"),
        ("movw", "mov"),
        ("movs", "lsrs"),
        ("adr", "add"),
        ("rrx", "mov"),
        ("b", "b.w"),
        ("ldr", "ldr.n"),
    ] {
        assert_eq!(
            canonical_mnemonic(ours),
            canonical_mnemonic(theirs),
            "{ours} and {theirs} are the same instruction"
        );
    }
}

#[test]
fn canonical_mnemonic_strips_condition_codes() {
    assert_eq!(canonical_mnemonic("movlo"), "mov");
    assert_eq!(canonical_mnemonic("bxeq"), "bx");
    assert_eq!(canonical_mnemonic("movwlt"), "mov");
}

/// A mnemonic that merely ends in condition letters must survive intact.
#[test]
fn canonical_mnemonic_keeps_lookalike_mnemonics() {
    for mnemonic in ["b", "bl", "ble", "bls", "mov", "cmp", "mul", "push", "pop"] {
        assert_eq!(canonical_mnemonic(mnemonic), mnemonic, "{mnemonic} carries no condition");
    }
}

/// Different instructions must stay different, or the harness proves nothing.
#[test]
fn canonical_mnemonic_keeps_distinct_instructions_apart() {
    assert_ne!(canonical_mnemonic("add"), canonical_mnemonic("sub"));
    assert_ne!(canonical_mnemonic("ldr"), canonical_mnemonic("str"));
    assert_ne!(canonical_mnemonic("mov"), canonical_mnemonic("mul"));
    assert_ne!(canonical_mnemonic("push"), canonical_mnemonic("pop"));
}

#[test]
fn objdump_parser_reads_instruction_lines() {
    let sample = "\
t.o:\tfile format elf32-littlearm

Disassembly of section .text:

00000000 <add>:
       0: e0810000     \tadd\tr0, r1, r0
       4: e12fff1e     \tbx\tlr
";
    let parsed = parse_objdump(sample);
    assert_eq!(
        parsed,
        vec![
            ObjdumpInsn { address: 0, mnemonic: "add".to_string() },
            ObjdumpInsn { address: 4, mnemonic: "bx".to_string() },
        ]
    );
}

/// The backport libraries the operand check reads: each project,
/// architecture and level built. They keep their symbols, so each
/// function reads in the instruction set its symbol names.
fn backport_libraries() -> Vec<PathBuf> {
    let root = fixtures_dir().join("backports");
    let mut libraries = Vec::new();
    const ARCHES: [&str; 21] = [
        "arm",
        "armv5",
        "armv6",
        "armhf",
        "thumb",
        "cortex-m0",
        "cortex-m3",
        "aarch64",
        "mips",
        "mipsel",
        "x86_64",
        "i686",
        "powerpc",
        "powerpc64",
        "powerpc64le",
        "riscv64",
        "riscv32",
        "mips64",
        "mips64el",
        "mipsn32",
        "mipsn32el",
    ];
    for project in ["zlib", "lua", "tinyxml2", "smallvec"] {
        for arch in ARCHES {
            for level in ["O1", "O2", "O3", "Os", "gcc-O2", "gcc-Os"] {
                let path = root.join(format!("{project}-before/{arch}-{level}/lib.so"));
                if path.exists() {
                    libraries.push(path);
                }
            }
        }
    }
    libraries
}

/// What `llvm-objdump` printed at each address: the mnemonic and the
/// operands. Data that it prints as `.word` is left out.
///
/// Returns `None` when `llvm-objdump` is missing.
fn objdump_file(
    object: &Path,
    triple: &str,
) -> Option<std::collections::HashMap<u64, (String, String)>> {
    let output = Command::new("llvm-objdump")
        .args(["-d", "--no-show-raw-insn", &format!("--triple={triple}")])
        .args(syntax_of(triple))
        .arg(object)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut lines = std::collections::HashMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some((address, rest)) = line.split_once(':') else { continue };
        let Ok(address) = u64::from_str_radix(address.trim(), 16) else { continue };
        if [".word", ".short", ".byte", "<unknown>"].iter().any(|data| rest.contains(data)) {
            continue;
        }
        let mut fields = rest.split('\t').map(str::trim).filter(|field| !field.is_empty());
        let Some(mnemonic) = fields.next() else { continue };
        let operands = fields.next().unwrap_or_default();
        // For PowerPC, `llvm-objdump` puts a space, not a tab, after most
        // names, as `lwz 3, 0(3)`.
        let (mnemonic, operands) = match mnemonic.split_once(' ') {
            Some((name, rest)) if triple.starts_with("powerpc") && operands.is_empty() => {
                (name, rest)
            }
            _ => (mnemonic, operands),
        };
        lines.insert(address, (mnemonic.to_string(), operands.to_string()));
    }
    Some(lines)
}

/// The operands of each instruction, against `llvm-objdump`.
///
/// Boundaries and mnemonics agree, as [`decoder_agrees_with_objdump`]
/// checks. Operands went unchecked, and four faults of `yaxpeax-arm` 0.4
/// hid in them until a comparison by hand. Here each instruction is folded
/// by [`folded`], and what still differs is counted by instruction set.
/// The counts are locked: a new fault raises one.
/// The comparison found faults of `yaxpeax-arm` 0.4 in Thumb-2 `mvn`,
/// shifts, extends, bit fields and `str.w`, in the A32 multiplies of halfwords, in
/// the `uxtw` of AArch64, and the NEON alignment this decoder left out.
/// All are fixed, so nothing differs now.
///
/// Another version of LLVM can print otherwise, so this needs the one it
/// was counted with, LLVM 22.
#[test]
fn operands_agree_with_objdump() {
    let libraries = backport_libraries();
    if libraries.is_empty() {
        eprintln!("skipped: run `just backports` first");
        return;
    }
    let mut disagree: std::collections::BTreeMap<String, usize> = Default::default();
    let mut examples: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for path in &libraries {
        let binary = Binary::parse(&std::fs::read(path).expect("readable")).expect("parses");
        let Some(theirs) = objdump_file(path, binary.isa.arch().triple()) else {
            eprintln!("llvm-objdump unavailable, skipped");
            return;
        };
        for function in &binary.functions {
            let isa = binary.isa_of(function);
            let (decoded, _) = decode_all(isa.arch(), &function.code, function.address);
            for insn in
                decoded.iter().filter(|insn| insn.kind != InsnKind::Unknown && !is_vsx_work(insn))
            {
                let Some((mnemonic, operands)) = theirs.get(&insn.address) else { continue };
                checked += 1;
                let (name, printed_operands) = printed(insn);
                let ours = folded(isa, insn.address, &name, &printed_operands);
                let them = folded(isa, insn.address, mnemonic, operands);
                if ours != them {
                    *disagree.entry(format!("{isa:?}")).or_default() += 1;
                    let kind = format!("{isa:?} {name}");
                    if !examples.iter().any(|example| example.starts_with(&format!("{kind} "))) {
                        examples.push(format!("{kind} {ours}  |  {them}"));
                    }
                }
            }
        }
    }
    eprintln!("checked the operands of {checked} instructions");
    let counts: Vec<(&str, usize)> =
        disagree.iter().map(|(isa, count)| (isa.as_str(), *count)).collect();
    assert_eq!(
        counts,
        KNOWN_OPERAND_DISAGREEMENTS,
        "the operands that differ from llvm-objdump changed; the first:\n{}",
        examples.join("\n")
    );
}

/// What [`operands_agree_with_objdump`] still finds, by instruction set.
const KNOWN_OPERAND_DISAGREEMENTS: &[(&str, usize)] = &[];

/// Every compressed instruction of RISC-V, and words that try each major
/// opcode with every `funct3` and `funct7`, against `llvm-objdump`, in both
/// modes. The fixtures hold only what two compilers emit; this holds what
/// the encoding allows.
///
/// The two print a few words otherwise, by [`riscv_spelled_otherwise`].
#[test]
fn riscv_agrees_with_objdump_on_every_form() {
    use hereticus::il::arch::riscv::RiscV;
    use object::{Architecture, BinaryFormat, Endianness};

    let halves = (0..=u16::MAX).filter(|half| half & 3 != 3).flat_map(u16::to_le_bytes);
    let code: Vec<u8> =
        halves.chain(riscv_words().into_iter().flat_map(u32::to_le_bytes)).collect();
    for (reader, architecture) in
        [(RiscV::BITS32, Architecture::Riscv32), (RiscV::BITS64, Architecture::Riscv64)]
    {
        let mut object =
            object::write::Object::new(BinaryFormat::Elf, architecture, Endianness::Little);
        let text = object.section_id(object::write::StandardSection::Text);
        object.append_section_data(text, &code, 2);
        let name = format!("hereticus-riscv-{architecture:?}-{}.o", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, object.write().expect("the object must write"))
            .expect("the object must save");
        let output = Command::new("llvm-objdump")
            .args(["-d", "--no-show-raw-insn", RISCV_EXTENSIONS])
            .arg(&path)
            .output();
        std::fs::remove_file(&path).expect("the object must go");
        let Ok(output) = output else {
            eprintln!("llvm-objdump unavailable, skipped");
            return;
        };
        let mut checked = 0;
        let mut differ = Vec::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let Some((address, theirs)) = line.split_once(':') else { continue };
            let Ok(address) = u64::from_str_radix(address.trim(), 16) else { continue };
            let theirs = theirs.split(" <").next().unwrap_or(theirs);
            let theirs = theirs.split_whitespace().collect::<Vec<_>>().join(" ");
            let (insn, ours) = reader
                .read(&code, address as usize, 0, hereticus::il::arch::Printing::Text)
                .expect("the code must decode");
            let ours = match insn.kind {
                InsnKind::Unknown => "<unknown>".to_string(),
                InsnKind::Normal
                | InsnKind::Jump { .. }
                | InsnKind::Branch { .. }
                | InsnKind::Call { .. }
                | InsnKind::Return => riscv_with_target(&insn, ours),
            };
            checked += 1;
            if ours != theirs && !riscv_spelled_otherwise(&ours, &theirs) {
                differ.push(format!("{address:#x}: {ours}  |  {theirs}"));
            }
        }
        assert!(
            checked > 100_000,
            "llvm-objdump read only {checked} instructions: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(differ.is_empty(), "{} differ, as:\n{}", differ.len(), {
            differ.truncate(20);
            differ.join("\n")
        });
    }
}

/// The extensions of RISC-V that the decoder reads, as `llvm-objdump` takes
/// them.
const RISCV_EXTENSIONS: &str =
    "--mattr=+m,+a,+f,+d,+c,+zcb,+zba,+zbb,+zbs,+zicond,+zicsr,+zifencei";

/// Words that hold each major opcode of 32-bit RISC-V instructions with
/// every `funct3` and `funct7`, and with registers and constants that vary
/// and often are 0, which many aliases ask for.
fn riscv_words() -> Vec<u32> {
    /// The registers that aliases and calls ask for: `zero`, `ra`, `sp`
    /// and `t0`, and two others.
    const REGISTERS: [u32; 6] = [0, 1, 2, 5, 13, 26];
    /// The low bits of an instruction longer than 4 bytes, which no
    /// extension defines yet.
    const LONGER: u32 = 0x1f;
    let majors = (0..32).map(|major| major << 2 | 3).filter(|major| major & LONGER != LONGER);
    let names = majors.flat_map(|major| {
        (0..8_u32).flat_map(move |funct3| {
            (0..128_u32).map(move |funct7| funct7 << 25 | funct3 << 12 | major)
        })
    });
    let fixed = [0x73, 0x10_0073, 0x1020_0073, 0x3020_0073, 0x1050_0073, 0xc000_1073];
    let fences = [0x0ff0_000f, 0x8330_000f, 0x0100_000f, 0x100f];
    names
        .enumerate()
        .flat_map(|(index, name)| {
            REGISTERS.iter().enumerate().map(move |(turn, rs2)| {
                let pick = |step: usize| REGISTERS[(index / step + turn) % REGISTERS.len()];
                name | rs2 << 20 | pick(1) << 15 | pick(5) << 7
            })
        })
        .chain((0..4096).flat_map(|top: u32| {
            [0x13, 0x1b, 0x33, 0x3b, 0x53].into_iter().flat_map(move |major| {
                [0, 1, 4, 5].map(|f3| top << 20 | 0x3_8480 | f3 << 12 | major)
            })
        }))
        .chain(fixed)
        .chain(fences)
        .collect()
}

/// `text` of `insn`, with the address of the target in place of its
/// distance, as `llvm-objdump` prints it.
fn riscv_with_target(insn: &hereticus::il::arch::Insn, text: String) -> String {
    let (InsnKind::Call { target } | InsnKind::Jump { target } | InsnKind::Branch { target }) =
        insn.kind
    else {
        return text;
    };
    match (target, text.find('$')) {
        (Some(target), Some(at)) => format!("{}{target:#x}", &text[..at]),
        _ => text,
    }
}

/// Whether `ours` and `theirs` name one RISC-V instruction by two
/// spellings:
///
/// * A hint is an instruction that writes `zero` or adds nothing.
///   `llvm-objdump` prints a compressed one by its short form, as
///   `c.slli`, and gives others the name of what they hint: `lpad`, and
///   `prefetch.r`.
/// * A control and status register that one of the two has no name for
///   prints as its number, and `rdinstreth` reads one by its name.
/// * LLVM 22 prints `pause` as the `fence w, 0` that holds it.
fn riscv_spelled_otherwise(ours: &str, theirs: &str) -> bool {
    let is_hint = ["c.", "lpad ", "prefetch."].iter().any(|hint| theirs.starts_with(hint));
    let is_status = ours.starts_with("csr")
        && (theirs.starts_with("rd")
            || ours.split_whitespace().zip(theirs.split_whitespace()).all(|(ours, theirs)| {
                ours == theirs || ours.starts_with("0x") || theirs.starts_with("0x")
            }));
    let is_pause = ours == "pause" && theirs == "fence w, 0";
    is_hint || is_status || is_pause
}
