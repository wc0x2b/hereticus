//! Compare each instruction of many binaries with what
//! `llvm-objdump` prints for the same bytes.
//!
//! `objdump_check [binary…]` reads the binaries, or the paths on its standard
//! input, and `objdump_check words [count]` makes random encodings. It compares
//! each distinct encoding one time, alone, and prints the
//! forms that differ with an example of each:
//!
//! * `text`: the two print another operation or other operands.
//! * `length`: the two read another number of bytes.
//! * `unread`: only `llvm-objdump` reads the instruction.
//! * `invalid`: only this decoder reads the instruction.
//!
//! `llvm-objdump` reads each encoding alone too, so a wrong mode or data
//! among the code of a binary cannot move the two out of step.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::BufRead;
use std::path::Path;
use std::process::Command;

use hereticus::il::arch::{InsnKind, Opcode};
use hereticus::obj::{Binary, Isa};
use hereticus::recovery::arch::decode_all;
use object::{Architecture, BinaryFormat, Endianness};
use rayon::prelude::*;

#[path = "../tests/common/objdump.rs"]
mod objdump;
use objdump::{X86_PREFIXES, folded, is_vsx_work, number, printed, syntax_of};

/// The bytes between the starts of two encodings: more than the longest
/// x86 instruction, which is 15.
const SLOT: usize = 32;
/// Where the first slot is, so that no jump back leads to a negative address.
const BASE: u64 = 0x1000_0000;
/// The encodings that one run of `llvm-objdump` reads.
const BATCH: usize = 100_000;

/// How `llvm-objdump` reads the code of an instruction set.
struct Target {
    architecture: Architecture,
    endianness: Endianness,
    triple: &'static str,
    features: &'static str,
    /// Fills the rest of a slot. Its length divides [`SLOT`].
    nop: &'static [u8],
}

impl Target {
    fn of(isa: Isa) -> Self {
        use Architecture as Arch;
        use Endianness::{Big, Little};
        const ARM: &str = "+all";
        const MIPS: &str = "+mips32r2,+dsp,+dspr2";
        const MIPS64: &str = "+mips64r2,+dsp,+dspr2";
        const POWERPC: &str = "+altivec,+vsx,+power8-vector,+power9-vector,+power10-vector";
        const RISCV: &str = "+m,+a,+f,+d,+c,+zcb,+zba,+zbb,+zbs,+zicond,+zicsr,+zifencei";
        const A32_NOP: &[u8] = &[0x00, 0xf0, 0x20, 0xe3];
        const A32_BIG_NOP: &[u8] = &[0xe3, 0x20, 0xf0, 0x00];
        const T32_NOP: &[u8] = &[0x00, 0xbf];
        const T32_BIG_NOP: &[u8] = &[0xbf, 0x00];
        const A64_NOP: &[u8] = &[0x1f, 0x20, 0x03, 0xd5];
        const X86_NOP: &[u8] = &[0x90];
        const MIPS_NOP: &[u8] = &[0; 4];
        const MIPS16_NOP: &[u8] = &[0x00, 0x65];
        const MIPS16_BIG_NOP: &[u8] = &[0x65, 0x00];
        const POWERPC_NOP: &[u8] = &[0x60, 0, 0, 0];
        const POWERPC_LITTLE_NOP: &[u8] = &[0, 0, 0, 0x60];
        const RISCV_NOP: &[u8] = &[0x01, 0x00];
        let (architecture, endianness, features, nop) = match isa {
            // The instructions of BE8 are little endian.
            Isa::Arm32 | Isa::Arm32Be8 => (Arch::Arm, Little, ARM, A32_NOP),
            Isa::Thumb2 | Isa::Thumb2Be8 => (Arch::Arm, Little, ARM, T32_NOP),
            Isa::Arm32Be32 => (Arch::Arm, Big, ARM, A32_BIG_NOP),
            Isa::Thumb2Be32 => (Arch::Arm, Big, ARM, T32_BIG_NOP),
            Isa::Aarch64 => (Arch::Aarch64, Little, ARM, A64_NOP),
            Isa::Mips32 => (Arch::Mips, Little, MIPS, MIPS_NOP),
            Isa::Mips32Be => (Arch::Mips, Big, MIPS, MIPS_NOP),
            Isa::Mips16 => (Arch::Mips, Little, "+mips16", MIPS16_NOP),
            Isa::Mips16Be => (Arch::Mips, Big, "+mips16", MIPS16_BIG_NOP),
            Isa::Mips64 => (Arch::Mips64, Little, MIPS64, MIPS_NOP),
            Isa::Mips64Be => (Arch::Mips64, Big, MIPS64, MIPS_NOP),
            Isa::MipsN32 => (Arch::Mips64_N32, Little, MIPS64, MIPS_NOP),
            Isa::MipsN32Be => (Arch::Mips64_N32, Big, MIPS64, MIPS_NOP),
            Isa::X86_64 => (Arch::X86_64, Little, "", X86_NOP),
            Isa::X86 => (Arch::I386, Little, "", X86_NOP),
            Isa::PowerPc => (Arch::PowerPc, Big, POWERPC, POWERPC_NOP),
            Isa::PowerPcLe => (Arch::PowerPc, Little, POWERPC, POWERPC_LITTLE_NOP),
            Isa::PowerPc64 => (Arch::PowerPc64, Big, POWERPC, POWERPC_NOP),
            Isa::PowerPc64Le => (Arch::PowerPc64, Little, POWERPC, POWERPC_LITTLE_NOP),
            Isa::RiscV32 => (Arch::Riscv32, Little, RISCV, RISCV_NOP),
            Isa::RiscV64 => (Arch::Riscv64, Little, RISCV, RISCV_NOP),
        };
        let triple = match isa {
            Isa::Arm32 | Isa::Arm32Be8 => "armv8a-linux-gnueabihf",
            Isa::Thumb2 | Isa::Thumb2Be8 => "thumbv8a-linux-gnueabihf",
            Isa::Arm32Be32 => "armebv8a-linux-gnueabihf",
            Isa::Thumb2Be32 => "thumbebv8a-linux-gnueabihf",
            Isa::Mips32 => "mipsel-linux-gnu",
            Isa::Mips32Be => "mips-linux-gnu",
            Isa::Mips64 => "mips64el-linux-gnuabi64",
            Isa::Mips64Be => "mips64-linux-gnuabi64",
            Isa::MipsN32 => "mips64el-linux-gnuabin32",
            Isa::MipsN32Be => "mips64-linux-gnuabin32",
            Isa::Aarch64
            | Isa::Mips16
            | Isa::Mips16Be
            | Isa::X86_64
            | Isa::X86
            | Isa::PowerPc
            | Isa::PowerPcLe
            | Isa::PowerPc64
            | Isa::PowerPc64Le
            | Isa::RiscV32
            | Isa::RiscV64 => isa.arch().triple(),
        };
        Self { architecture, endianness, triple, features, nop }
    }
}

/// An encoding as `llvm-objdump` reads it.
struct Theirs {
    length: usize,
    /// The mnemonic and the operands, where it reads the encoding.
    text: Option<(String, String)>,
}

/// What `llvm-objdump` prints for each of `codes`, by the address of its slot.
fn objdump(isa: Isa, codes: &[Vec<u8>]) -> HashMap<u64, Theirs> {
    let target = Target::of(isa);
    let mut object =
        object::write::Object::new(BinaryFormat::Elf, target.architecture, target.endianness);
    let text = object.section_id(object::write::StandardSection::Text);
    let mut slots = Vec::with_capacity(codes.len() * SLOT);
    for code in codes {
        slots.extend_from_slice(code);
        slots.extend(target.nop.iter().cycle().take(SLOT - code.len()));
    }
    object.append_section_data(text, &slots, 4);
    let name = format!(
        "hereticus-objdump-{}-{isa:?}-{:?}.o",
        std::process::id(),
        rayon::current_thread_index()
    );
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, object.write().expect("the object must write"))
        .expect("the object must save");
    let output = Command::new("llvm-objdump")
        .env_remove("DEBUGINFOD_URLS")
        .args(["-d", "-z", "--no-show-raw-insn", &format!("--triple={}", target.triple)])
        .arg(format!("--adjust-vma={BASE:#x}"))
        .args(syntax_of(target.triple))
        .arg(format!("--mattr={}", target.features))
        .arg(&path)
        .output()
        .expect("`llvm-objdump` must run");
    std::fs::remove_file(&path).expect("the object must go");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    let mut found = HashMap::new();
    let mut slot = None;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some((address, rest)) = line.split_once(':') else { continue };
        let Ok(address) = u64::from_str_radix(address.trim(), 16) else { continue };
        if let Some((start, text)) = slot.take() {
            found.insert(start, Theirs { length: (address - start) as usize, text });
        }
        if address % SLOT as u64 != 0 {
            continue;
        }
        let data = ["<unknown>", ".word", ".short", ".byte", ".long", ".inst"];
        let text = rest.trim();
        let text = (!data.iter().any(|data| text.starts_with(data))).then(|| {
            let (name, operands) = text.split_once([' ', '\t']).unwrap_or((text, ""));
            (name.to_string(), operands.trim().replace('\t', " "))
        });
        slot = Some((address, text));
    }
    found
}

/// `text` with one mark for each number and one for each register, so that
/// instructions that differ only in those are one form.
fn form_of(text: &str) -> String {
    let (name, operands) = text.split_once(' ').unwrap_or((text, ""));
    let mut form = format!("{name} ");
    for word in operands.split_inclusive(|c: char| !c.is_ascii_alphanumeric()) {
        let end = word.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()).len();
        let (word, mark) = word.split_at(end);
        if number(word).is_some() {
            form.push('#');
        } else if word.ends_with(|c: char| c.is_ascii_digit()) {
            form.push_str(word.trim_end_matches(|c: char| c.is_ascii_digit()));
            form.push('N');
        } else {
            form.push_str(word);
        }
        form.push_str(mark);
    }
    form
}

/// Whether the two name one AArch64 access to a system register, which this
/// decoder names by its number, as `s3_0_c4_c1_0`, and `llvm-objdump` by name.
fn one_system_register(ours: &str, theirs: &str) -> bool {
    let general = |text: &str| -> Option<String> {
        let (name, operands) = text.split_once(' ')?;
        let (first, second) = operands.split_once(", ")?;
        match name {
            "mrs" => Some(first.to_string()),
            "msr" => Some(second.to_string()),
            _ => None,
        }
    };
    let by_number = ["s2_", "s3_", "pstate."].iter().any(|name| ours.contains(name));
    by_number && general(ours).is_some() && general(ours) == general(theirs)
}

/// The distinct encodings of the binary at `path`, without the calls and
/// jumps, whose distances make most encodings distinct but say nothing.
fn encodings(path: &Path) -> HashSet<(Isa, Vec<u8>)> {
    let mut found = HashSet::new();
    let Ok(data) = std::fs::read(path) else { return found };
    let Ok(binary) = Binary::parse(&data) else { return found };
    for function in &binary.functions {
        let isa = binary.isa_of(function);
        // LLVM has no disassembler for MIPS16.
        if matches!(isa, Isa::Mips16 | Isa::Mips16Be) {
            continue;
        }
        let (insns, _) = decode_all(isa.arch(), &function.code, function.address);
        for insn in insns {
            let at = (insn.address - function.address) as usize;
            let Some(code) = function.code.get(at..at + insn.bytes_len) else { continue };
            // A word of a literal pool is no instruction.
            if code.is_empty() || code.len() > 15 || insn.opcode == Opcode::Data {
                continue;
            }
            // One distance in 64 of a direct call or jump is enough.
            let direct = matches!(
                insn.kind,
                InsnKind::Call { target: Some(_) } | InsnKind::Jump { target: Some(_) }
            );
            let sum = code.iter().fold(0_u32, |sum, &byte| sum.wrapping_mul(31) + u32::from(byte));
            if !direct || sum % 64 == 0 {
                found.insert((isa, code.to_vec()));
            }
        }
    }
    found
}

/// The forms that differ, each with its count and one example.
type Differences = BTreeMap<(String, &'static str, String), (usize, String)>;

fn merged(left: Differences, right: Differences) -> Differences {
    let (mut all, fewer) = if left.len() < right.len() { (right, left) } else { (left, right) };
    for (form, (count, example)) in fewer {
        all.entry(form).or_insert((0, example)).0 += count;
    }
    all
}

/// What differs between the two decoders on `codes`.
fn compared(isa: Isa, codes: &[Vec<u8>]) -> Differences {
    let all = objdump(isa, codes);
    let mut found = Differences::new();
    for (slot, code) in codes.iter().enumerate() {
        let address = BASE + (slot * SLOT) as u64;
        let Some(theirs) = all.get(&address) else { continue };
        // `llvm-objdump` prints some prefixes on a line of their own.
        let is_prefix = |(name, operands): &(String, String)| {
            operands.is_empty() && X86_PREFIXES.contains(&name.as_str())
        };
        if theirs.text.as_ref().is_some_and(is_prefix) {
            continue;
        }
        let (insns, _) = decode_all(isa.arch(), code, address);
        let insn = insns.first().filter(|insn| insn.kind != InsnKind::Unknown);
        let insn = insn.filter(|insn| !is_vsx_work(insn));
        let ours = insn.map(|insn| {
            let (name, operands) = printed(insn);
            folded(isa, address, &name, &operands)
        });
        let length = insns.first().map_or(0, |insn| insn.bytes_len);
        let text =
            theirs.text.as_ref().map(|(name, operands)| folded(isa, address, name, operands));
        let (kind, form) = match (&ours, &text) {
            (None, None) => continue,
            (None, Some(theirs)) => {
                ("unread", theirs.split(' ').next().unwrap_or_default().to_string())
            }
            (Some(ours), None) => ("invalid", form_of(ours)),
            (Some(ours), Some(theirs)) if one_system_register(ours, theirs) => continue,
            (Some(ours), Some(theirs)) if ours != theirs => {
                ("text", format!("{}  |  {}", form_of(ours), form_of(theirs)))
            }
            (Some(ours), Some(_)) if length != theirs.length => ("length", form_of(ours)),
            (Some(_), Some(_)) => continue,
        };
        let bytes: String = code.iter().map(|byte| format!("{byte:02x}")).collect();
        let example = format!(
            "{bytes} at {address:#x}: {}  |  {}",
            ours.unwrap_or_default(),
            text.unwrap_or_default()
        );
        found.entry((format!("{isa:?}"), kind, form)).or_insert((0, example)).0 += 1;
    }
    found
}

/// `count` encodings of each instruction set with 32-bit words, which no
/// binary must hold. The same seed gives the same words.
fn words(count: usize) -> HashSet<(Isa, Vec<u8>)> {
    const A32_ALWAYS: u32 = 0xe000_0000;
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as u32
    };
    let mut found = HashSet::new();
    for isa in [Isa::Arm32, Isa::Thumb2, Isa::Aarch64, Isa::Mips32, Isa::Mips64, Isa::PowerPc64Le] {
        for _ in 0..count {
            // Registers and constants of few bits set make more words valid.
            let word = if next() & 1 == 0 { next() } else { next() & (next() | 0xfff0_0000) };
            let code = match isa {
                // Half of the words without a condition, as `blx` and NEON.
                Isa::Arm32 if word & 1 << 16 == 0 => word | 0xf000_0000,
                Isa::Arm32 => word & 0x0fff_ffff | A32_ALWAYS,
                // The first halfword of a wide instruction is the low one.
                Isa::Thumb2 => word | 0xe800,
                _ => word,
            };
            found.insert((isa, code.to_le_bytes().to_vec()));
        }
    }
    found
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let distinct = if args.first().is_some_and(|first| first == "words") {
        words(args.get(1).map_or(200_000, |count| count.parse().expect("a number")))
    } else {
        if args.is_empty() {
            args = std::io::stdin().lock().lines().map_while(Result::ok).collect();
        }
        encodings_of(args)
    };
    report(distinct);
}

/// The distinct encodings of the binaries at `paths`.
fn encodings_of(paths: Vec<String>) -> HashSet<(Isa, Vec<u8>)> {
    paths.par_iter().with_max_len(1).map(|path| encodings(Path::new(path))).reduce(
        HashSet::new,
        |left, right| {
            let (mut all, fewer) =
                if left.len() < right.len() { (right, left) } else { (left, right) };
            all.extend(fewer);
            all
        },
    )
}

/// Print what differs between the two decoders on `distinct`.
fn report(distinct: HashSet<(Isa, Vec<u8>)>) {
    let mut codes: HashMap<Isa, Vec<Vec<u8>>> = HashMap::new();
    for (isa, code) in distinct {
        codes.entry(isa).or_default().push(code);
    }
    for (isa, codes) in &mut codes {
        codes.sort();
        println!("READ\t{isa:?}\t{}", codes.len());
    }
    let batches: Vec<(Isa, &[Vec<u8>])> = codes
        .iter()
        .flat_map(|(isa, codes)| codes.chunks(BATCH).map(move |batch| (*isa, batch)))
        .collect();
    let found = batches
        .par_iter()
        .with_max_len(1)
        .map(|(isa, codes)| compared(*isa, codes))
        .reduce(Differences::new, merged);
    for ((isa, kind, form), (count, example)) in found {
        println!("{isa}\t{kind}\t{count}\t{form}\t{example}");
    }
}
