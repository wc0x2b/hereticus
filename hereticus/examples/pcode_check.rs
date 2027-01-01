//! Scratch: compare what the IL of each instruction does with what the
//! p-code of Ghidra does, on the same registers and memory.
//!
//! `pcode_check dump [limit] [binary…]` prints the distinct instructions of
//! the binaries, or of the backports, at most `limit` of each form. `fixtures/pcode.py` reads them and
//! prints the states, and `pcode_check compare` reads those and prints each
//! form of instruction that differs. `pcode_check show` prints the IL of the
//! instructions of `dump`.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::BufRead;
use std::path::{Path, PathBuf};

use hereticus::il::arch::InsnKind;
use hereticus::matching::decode_shown;
use hereticus::obj::{Binary, Isa};
use hereticus::recovery::arch::decode_all;
use hereticus::view::il_statements_in;
use hereticus::view::meaning::Program;
use hereticus::view::meaning::single::State;
use rayon::prelude::*;
use serde_json::Value;

const ADDRESS: u64 = 0x0040_0000;

/// What `fixtures/pcode.py` must know of an instruction set.
struct Sleigh {
    language: &'static str,
    /// The variable of the context that selects the compressed encoding.
    mode: &'static str,
    register_bits: u32,
    /// The code of a `nop` for the delay slot of a branch.
    slot: &'static str,
}

impl Sleigh {
    fn of(isa: Isa) -> Self {
        let (language, mode, register_bits, slot) = match isa {
            Isa::Arm32 => ("ARM:LE:32:v8", "", 32, ""),
            Isa::Thumb2 => ("ARM:LE:32:v8", "TMode", 32, ""),
            Isa::Arm32Be8 => ("ARM:LEBE:32:v8LEInstruction", "", 32, ""),
            Isa::Thumb2Be8 => ("ARM:LEBE:32:v8LEInstruction", "TMode", 32, ""),
            Isa::Arm32Be32 => ("ARM:BE:32:v8", "", 32, ""),
            Isa::Thumb2Be32 => ("ARM:BE:32:v8", "TMode", 32, ""),
            Isa::Aarch64 => ("AARCH64:LE:64:v8A", "", 64, ""),
            Isa::Mips32 => ("MIPS:LE:32:default", "", 32, "00000000"),
            Isa::Mips32Be => ("MIPS:BE:32:default", "", 32, "00000000"),
            Isa::Mips16 => ("MIPS:LE:32:16e", "ISA_MODE", 32, "0065"),
            Isa::Mips16Be => ("MIPS:BE:32:16e", "ISA_MODE", 32, "6500"),
            Isa::X86_64 => ("x86:LE:64:default", "", 64, ""),
            Isa::X86 => ("x86:LE:32:default", "", 32, ""),
            Isa::PowerPc => ("PowerPC:BE:32:default", "", 32, ""),
            Isa::PowerPcLe => ("PowerPC:LE:32:default", "", 32, ""),
            Isa::PowerPc64 => ("PowerPC:BE:64:default", "", 64, ""),
            Isa::PowerPc64Le => ("PowerPC:LE:64:default", "", 64, ""),
            Isa::RiscV32 => ("RISCV:LE:32:default", "", 32, ""),
            Isa::RiscV64 => ("RISCV:LE:64:default", "", 64, ""),
            Isa::Mips64 => ("MIPS:LE:64:default", "", 64, "00000000"),
            Isa::Mips64Be => ("MIPS:BE:64:default", "", 64, "00000000"),
            Isa::MipsN32 => ("MIPS:LE:64:64-32addr", "", 64, "00000000"),
            Isa::MipsN32Be => ("MIPS:BE:64:64-32addr", "", 64, "00000000"),
        };
        Self { language, mode, register_bits, slot }
    }
}

/// The text of an instruction with one name for all the registers of a
/// width and one for all the numbers, so that `ldr w3, [x1, 8]` and `ldr w5,
/// [x2, 16]` are one form. A register that occurs again keeps a mark, as
/// `xor eax, eax` can be a form of its own.
fn form_of(text: &str) -> String {
    const KEPT: [&str; 22] = [
        "sp", "zero", "pc", "wzr", "xzr", "rsp", "esp", "lsl", "lsr", "asr", "ror", "rrx", "uxtw",
        "sxtw", "byte", "word", "dword", "qword", "ptr", "xmmword", "cs", "fs",
    ];
    let (name, operands) = text.split_once(' ').unwrap_or((text, ""));
    let mut form = format!("{name} ");
    let mut seen = HashSet::new();
    for word in operands.split_inclusive(|c: char| !c.is_ascii_alphanumeric()) {
        let end = word.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()).len();
        let (word, mark) = word.split_at(end);
        let number = word.starts_with(|c: char| c.is_ascii_digit());
        match word {
            "" => {}
            _ if KEPT.contains(&word) => form.push_str(word),
            "0" | "1" | "0x0" | "0x1" => form.push_str(word.trim_start_matches("0x")),
            _ if number => form.push('#'),
            _ => {
                let wide = word.starts_with(['r', 'x']) && word.len() > 1;
                let narrow = word.ends_with(['l', 'h', 'b']) || word.starts_with('w');
                form.push(if narrow {
                    'n'
                } else if wide {
                    'r'
                } else {
                    'g'
                });
                if !seen.insert(word) {
                    form.push('=');
                }
            }
        }
        form.push_str(mark);
    }
    form
}

/// The library of each build of the backports.
fn backports() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/backports");
    let mut paths = Vec::new();
    for project in std::fs::read_dir(&root).expect("`just backports` ran").flatten() {
        for build in std::fs::read_dir(project.path()).into_iter().flatten().flatten() {
            paths.push(build.path().join("lib.so"));
        }
    }
    paths.sort();
    paths
}

/// At most `limit` instructions of each form in the binary at `path`, by the
/// instruction set and the form, each with its code and its text.
fn forms_of(path: &Path, limit: usize) -> Forms {
    let mut forms = Forms::new();
    let Ok(data) = std::fs::read(path) else { return forms };
    let Ok(binary) = Binary::parse(&data) else { return forms };
    for function in &binary.functions {
        let isa = binary.isa_of(function);
        for insn in decode_shown(isa.arch(), function, Some(&binary)) {
            if matches!(insn.kind, InsnKind::Call { .. } | InsnKind::Unknown) {
                continue;
            }
            let at = (insn.address - function.address) as usize;
            let Some(code) = function.code.get(at..at + insn.bytes_len) else { continue };
            let text = insn.to_string();
            let seen = forms.entry((format!("{isa:?}"), form_of(&text))).or_default();
            if seen.len() < limit && !seen.contains_key(code) {
                let slot = if insn.kind.falls_through() { "" } else { Sleigh::of(isa).slot };
                seen.insert(code.to_vec(), Found { isa, slot, text });
            }
        }
    }
    forms
}

struct Found {
    isa: Isa,
    slot: &'static str,
    text: String,
}

type Forms = BTreeMap<(String, String), BTreeMap<Vec<u8>, Found>>;

/// Print at most `limit` instructions of each form in the binaries at `paths`.
fn dump(limit: usize, paths: &[PathBuf]) {
    let forms =
        paths.par_iter().map(|path| forms_of(path, limit)).reduce(Forms::new, |left, right| {
            let (mut all, fewer) =
                if left.len() < right.len() { (right, left) } else { (left, right) };
            for (form, found) in fewer {
                let seen = all.entry(form).or_default();
                for (code, found) in found {
                    if seen.len() < limit {
                        seen.entry(code).or_insert(found);
                    }
                }
            }
            all
        });
    for ((name, _), found) in forms {
        for (code, Found { isa, slot, text }) in found {
            let Sleigh { language, mode, register_bits, .. } = Sleigh::of(isa);
            let code: String = code.iter().map(|byte| format!("{byte:02x}")).collect();
            println!(
                "{name}\t{language}\t{mode}\t{register_bits}\t{ADDRESS:x}\t{code}\t{slot}\t{text}"
            );
        }
    }
}

fn pairs(value: &Value) -> BTreeMap<u64, u8> {
    let number = |value: &Value| value.as_u64().expect("a number");
    let list = value.as_array().expect("a list of bytes");
    list.iter().map(|pair| (number(&pair[0]), number(&pair[1]) as u8)).collect()
}

fn named(value: &Value) -> BTreeMap<String, u64> {
    let map = value.as_object().expect("a map of registers");
    map.iter().map(|(name, value)| (name.clone(), value.as_u64().expect("a number"))).collect()
}

fn flags(value: &Value) -> Vec<u8> {
    let list = value.as_array().expect("a list of flags");
    list.iter().map(|bits| bits.as_u64().expect("a number") as u8).collect()
}

/// Whether the flags of a PowerPC field say less and equal, which are the
/// bits that a compare of either sign leaves.
fn order(bits: u8, unsigned: bool) -> (bool, bool) {
    let negative = bits & 8 != 0;
    let carry = bits & 2 != 0;
    let overflow = bits & 1 != 0;
    (if unsigned { !carry } else { negative != overflow }, bits & 4 != 0)
}

/// What differs between the state of the p-code in `case` and `after`.
fn differences(
    isa: Isa,
    case: &Value,
    code_length: u64,
    before: &State,
    after: &State,
) -> Vec<String> {
    let mut found = Vec::new();
    let mut registers = before.registers.clone();
    registers.extend(named(&case["after"]));
    for (name, theirs) in &registers {
        let ours = after.registers.get(name);
        if ours != Some(theirs) {
            found.push(format!("{name}: il {ours:x?} p-code {theirs:x}"));
        }
    }
    let memory = pairs(&case["memory_after"]);
    let at: BTreeSet<u64> = memory.keys().chain(after.memory.keys()).copied().collect();
    let wrong: Vec<String> = at
        .iter()
        .filter(|at| memory.get(at) != after.memory.get(at))
        .map(|at| format!("{at:x}: il {:x?} p-code {:x?}", after.memory.get(at), memory.get(at)))
        .collect();
    if let Some(first) = wrong.first() {
        found.push(format!("memory: {} bytes, {first}", wrong.len()));
    }
    let text = case["text"].as_str().expect("a text");
    for (index, theirs) in flags(&case["flags_after"]).into_iter().enumerate() {
        // The evaluator says that it does not know these flags.
        let Some(ours) = after.flags[index] else { continue };
        let same = match isa {
            Isa::PowerPc | Isa::PowerPcLe | Isa::PowerPc64 | Isa::PowerPc64Le => {
                let unsigned = text.starts_with("cmpl") && before.flags[index] != Some(ours);
                order(ours, unsigned) == order(theirs, false)
            }
            _ => ours == theirs,
        };
        if !same {
            found.push(format!("flags{index}: il {ours:04b} p-code {theirs:04b}"));
        }
    }
    // Ghidra spells out the skip of a conditional instruction as a branch.
    let next = ADDRESS + code_length;
    let theirs = case["target"].as_u64().filter(|target| *target != next);
    if after.target != theirs {
        found.push(format!("target: il {:x?} p-code {theirs:x?}", after.target));
    }
    found
}

#[derive(Default)]
struct Form {
    agree: usize,
    differ: usize,
    example: String,
}

/// Each instruction set by the name that `dump` prints.
fn isas() -> HashMap<String, Isa> {
    [
        Isa::Arm32,
        Isa::Thumb2,
        Isa::Arm32Be8,
        Isa::Thumb2Be8,
        Isa::Arm32Be32,
        Isa::Thumb2Be32,
        Isa::Aarch64,
        Isa::Mips32,
        Isa::Mips32Be,
        Isa::Mips16,
        Isa::Mips16Be,
        Isa::X86_64,
        Isa::X86,
        Isa::PowerPc,
        Isa::PowerPcLe,
        Isa::PowerPc64,
        Isa::PowerPc64Le,
        Isa::RiscV32,
        Isa::RiscV64,
        Isa::Mips64,
        Isa::Mips64Be,
        Isa::MipsN32,
        Isa::MipsN32Be,
    ]
    .into_iter()
    .map(|isa| (format!("{isa:?}"), isa))
    .collect()
}

/// The bytes that `hex` spells.
fn bytes_of(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
        .collect()
}

fn compare() {
    let isas = isas();
    let mut forms: BTreeMap<(String, String), Form> = BTreeMap::new();
    let mut totals: BTreeMap<String, [usize; 4]> = BTreeMap::new();
    let mut stops: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    for line in std::io::stdin().lock().lines() {
        let case: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let name = case["isa"].as_str().expect("an instruction set").to_string();
        let isa = isas[&name];
        let text = case["text"].as_str().expect("a text").to_string();
        let mnemonic = text.split(' ').next().unwrap_or_default().to_string();
        let total = totals.entry(name.clone()).or_default();
        if let Some(why) = case["undecided"].as_str() {
            total[3] += 1;
            *stops.entry((name, format!("p-code: {why}"), mnemonic)).or_default() += 1;
            continue;
        }
        let code = case["code"].as_str().expect("code");
        let code = bytes_of(code);
        let arch = isa.arch();
        let (insns, _) = decode_all(arch, &code, ADDRESS);
        let program = Program::il(arch, &code, &insns, None).expect("known registers");
        let mut before = State {
            registers: named(&case["before"]),
            memory: pairs(&case["memory_before"]),
            ..State::default()
        };
        for (into, bits) in before.flags.iter_mut().zip(flags(&case["flags_before"])) {
            *into = Some(bits);
        }
        let after = match program.run_first_line(&before) {
            Ok(after) => after,
            Err(stop) => {
                total[2] += 1;
                *stops.entry((name, format!("il: {stop:?}"), mnemonic)).or_default() += 1;
                continue;
            }
        };
        let ends = insns.first().is_none_or(|insn| !insn.kind.falls_through());
        let wraps = before.memory.keys().next().is_some_and(|first| *first < 0x100)
            && before.memory.keys().next_back().is_some_and(|last| *last >= 0xffff_ff00);
        // The evaluator stops at an indirect jump before the rest of its line,
        // and does not wrap an access around the end of the address space.
        if (ends && after.target.is_none()) || wraps {
            total[2] += 1;
            continue;
        }
        let found = differences(isa, &case, code.len() as u64, &before, &after);
        let form = forms.entry((name, form_of(&text))).or_default();
        if found.is_empty() {
            total[0] += 1;
            form.agree += 1;
            continue;
        }
        total[1] += 1;
        form.differ += 1;
        if form.example.is_empty() {
            let il: Vec<String> = il_statements_in(arch, &code, &insns, None)
                .into_iter()
                .map(|statement| statement.text)
                .collect();
            let used: Vec<String> = before
                .registers
                .iter()
                .filter(|(name, _)| text.contains(name.as_str()))
                .map(|(name, value)| format!("{name}={value:x}"))
                .collect();
            form.example = format!(
                "`{text}` ghidra `{}` il `{}` in {} flags {:04b}\n      {}",
                case["ghidra"].as_str().unwrap_or_default(),
                il.join("; "),
                used.join(" "),
                before.flags[0].unwrap_or_default(),
                found.join("\n      "),
            );
        }
    }
    println!("{:12} {:>8} {:>8} {:>8} {:>8}", "isa", "agree", "differ", "il stop", "p stop");
    for (name, [agree, differ, stopped, undecided]) in &totals {
        println!("{name:12} {agree:8} {differ:8} {stopped:8} {undecided:8}");
    }
    for ((isa, form), Form { agree, differ, example }) in &forms {
        if *differ > 0 {
            println!("{isa} [{form}] {differ} differ, {agree} agree\n   {example}");
        }
    }
    for ((isa, stop, mnemonic), count) in &stops {
        println!("STOP\t{isa}\t{stop}\t{mnemonic}\t{count}");
    }
}

/// Print the IL of each instruction that `dump` printed.
fn show() {
    let isas = isas();
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("a line");
        let fields: Vec<&str> = line.split('\t').collect();
        let arch = isas[fields[0]].arch();
        let code = bytes_of(fields[5]);
        let (insns, _) = decode_all(arch, &code, ADDRESS);
        let il = il_statements_in(arch, &code, &insns, None);
        let il: Vec<String> = il.into_iter().map(|statement| statement.text).collect();
        println!("{}\t{}\t{}", fields[0], fields[7], il.join("; "));
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("dump") => {
            let limit = args.next().map_or(3, |limit| limit.parse().expect("a number"));
            let mut paths: Vec<PathBuf> = args.map(PathBuf::from).collect();
            if paths.is_empty() {
                paths = backports();
            }
            dump(limit, &paths);
        }
        Some("compare") => compare(),
        Some("show") => show(),
        _ => eprintln!(
            "usage: pcode_check dump [limit] [binary…] | pcode_check compare | pcode_check show"
        ),
    }
}
