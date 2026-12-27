//! Check `--xrefs` against references that `hereticus` did not find.
//!
//! The expected references of a binary come from two other readers:
//!
//! * `llvm-objdump` prints the target of each direct call, jump and branch,
//!   and of each load and address relative to `pc` or `rip`. Two more forms
//!   take one addition: `adrp` with the offset that a later instruction adds,
//!   and the word of a literal pool that A32 or T32 code adds to `pc`.
//! * The `object` crate reads the dynamic relocations, and the aligned words
//!   of the data where a word with no relocation can hold an address.
//!
//! The test asks `--xrefs` for a sample of the targets and compares every
//! reference at each. It counts the misses and the extras of each library by
//! kind and by [`Source`]. A reference that this file cannot judge, as one
//! from an indirect jump, counts as unproven and does not fail the test.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use object::elf;
use object::{
    Architecture, Object, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable,
    RelocationFlags, RelocationTarget, SectionFlags,
};

/// The most targets to ask for of each kind and source in a library.
const TARGETS_PER_GROUP: usize = 40;

/// How many functions that nothing refers to are asked for in a library.
const UNREFERENCED_TARGETS: usize = 10;

/// How many misses and extras of a library a failure lists.
const LISTED_PER_LIBRARY: usize = 12;

/// The libraries to check, below `fixtures/build`, with their syntax.
const LIBRARIES: [(&str, Family); 23] = [
    ("backports/zlib-before/arm-O2/lib.so", Family::Arm),
    ("backports/zlib-before/arm-gcc-O2/lib.so", Family::Arm),
    ("backports/zlib-before/thumb-O2/lib.so", Family::Arm),
    ("backports/zlib-before/thumb-gcc-O2/lib.so", Family::Arm),
    ("backports/zlib-before/aarch64-O2/lib.so", Family::Aarch64),
    ("backports/zlib-before/aarch64-gcc-O2/lib.so", Family::Aarch64),
    ("backports/zlib-before/mipsel-O2/lib.so", Family::Mips),
    ("backports/zlib-before/mipsel-gcc-O2/lib.so", Family::Mips),
    ("backports/zlib-before/mips-O2/lib.so", Family::Mips),
    ("base/mips32-default.elf", Family::Mips),
    ("backports/zlib-before/x86_64-O2/lib.so", Family::X86),
    ("backports/zlib-before/x86_64-gcc-O2/lib.so", Family::X86),
    ("backports/zlib-before/i686-O2/lib.so", Family::X86),
    ("base/x86-64-default.elf", Family::X86),
    ("backports/zlib-before/powerpc-O2/lib.so", Family::PowerPc),
    ("backports/zlib-before/powerpc-gcc-O2/lib.so", Family::PowerPc),
    ("backports/zlib-before/powerpc64le-O2/lib.so", Family::PowerPc),
    ("backports/zlib-before/powerpc64le-gcc-O2/lib.so", Family::PowerPc),
    ("backports/zlib-before/riscv64-O2/lib.so", Family::RiscV),
    ("backports/zlib-before/riscv64-gcc-O2/lib.so", Family::RiscV),
    ("backports/zlib-before/riscv32-O2/lib.so", Family::RiscV),
    ("backports/zlib-before/riscv32-gcc-O2/lib.so", Family::RiscV),
    ("base/riscv64-default.elf", Family::RiscV),
];

/// The architectures whose assembly `llvm-objdump` writes in one syntax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    /// A32 and T32.
    Arm,
    Aarch64,
    Mips,
    /// x86-64 and 32-bit x86, in Intel syntax.
    X86,
    PowerPc,
    RiscV,
}

/// How a place refers to an address, as `--xrefs` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Call,
    Jump,
    Branch,
    Address,
    Pointer,
}

impl Kind {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "call" => Self::Call,
            "jump" => Self::Jump,
            "branch" => Self::Branch,
            "address" => Self::Address,
            "pointer" => Self::Pointer,
            _ => return None,
        })
    }
}

/// What shows that an expected reference is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Source {
    /// The operand of a direct call, jump or branch.
    Operand,
    /// The operand of one that goes to a stub of the PLT, which leads to the
    /// function.
    Stub,
    /// Code that puts the address in a register.
    Formed,
    /// Code that reads or writes memory at the address.
    Accessed,
    /// A relocation that writes an address to a word of data.
    Relocated,
    /// A relocation that writes the address of a symbol to a slot of the
    /// global offset table.
    Slot,
    /// A word of data with no relocation, whose value is the address.
    PlainWord,
}

/// One reference that `--xrefs` must report.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Expected {
    to: u64,
    /// The instructions that make the reference together, or the one word.
    /// A report of any of them is correct.
    from: Vec<u64>,
    kind: Kind,
    source: Source,
}

impl Expected {
    fn at(from: u64, to: u64, kind: Kind, source: Source) -> Self {
        Self { to, from: vec![from], kind, source }
    }

    fn is(&self, reported: &Reported) -> bool {
        self.kind == reported.kind && self.from.contains(&reported.from)
    }
}

/// One line of `--xrefs --format compact`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reported {
    from: u64,
    kind: Kind,
    /// The label of the function that holds `from`, where one does.
    function: Option<String>,
}

/// One instruction as `llvm-objdump` prints it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Line<'t> {
    address: u64,
    mnemonic: &'t str,
    operands: &'t str,
}

impl<'t> Line<'t> {
    /// Read a line as `   14cf8: 1a00000c     <TAB>bne<TAB>0x14d30 <f+0x48>`,
    /// or `None` for a line that shows no instruction.
    ///
    /// PowerPC puts a space, not a tab, between some mnemonics and their
    /// operands.
    fn parse(line: &'t str) -> Option<Self> {
        let (address, rest) = line.split_once(':')?;
        let address = u64::from_str_radix(address.trim(), 16).ok()?;
        let (_encoding, text) = rest.split_once('\t')?;
        let text = text.trim();
        let (mnemonic, operands) =
            text.split_once(|c: char| c.is_ascii_whitespace()).unwrap_or((text, ""));
        let is_instruction = !mnemonic.is_empty() && !mnemonic.starts_with(['<', '.']);
        is_instruction.then_some(Self { address, mnemonic, operands: operands.trim() })
    }

    /// The operands without the symbol and the comment after them.
    fn plain_operands(&self) -> &'t str {
        let end = ["<", "@", "# ", "//"].iter().filter_map(|sign| self.operands.find(sign)).min();
        self.operands[..end.unwrap_or(self.operands.len())].trim()
    }

    /// The address that the last operand gives in full, as the target of a
    /// direct branch.
    fn target(&self) -> Option<u64> {
        hex(self.plain_operands().rsplit([',', ' ']).next()?)
    }

    /// The address that `llvm-objdump` works out in a comment that opens
    /// with `sign`, as `# 0x2170 <write+0x2170>`.
    fn commented_address(&self, sign: char) -> Option<u64> {
        let comment = self
            .operands
            .match_indices(sign)
            .map(|(at, _)| self.operands[at + sign.len_utf8()..].trim_start())
            .find(|comment| comment.starts_with("0x"))?;
        hex(comment.split_whitespace().next()?)
    }
}

/// Read a number with the prefix `0x`.
fn hex(text: &str) -> Option<u64> {
    u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

/// Where an instruction sends control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    None,
    /// To a target that the operands give.
    Direct(Kind, u64),
    /// To a target in a register or in memory.
    Indirect,
    /// To the next instruction, only to read `pc`.
    ReadsPc,
}

impl Family {
    /// The kind of a mnemonic that calls, jumps or branches.
    fn flow_kind(self, mnemonic: &str) -> Option<Kind> {
        let name = mnemonic.strip_suffix(".w").unwrap_or(mnemonic);
        let kind_unless_plain = |plain: &str| if name == plain { Kind::Jump } else { Kind::Branch };
        match self {
            Self::Arm => arm_flow_kind(name),
            Self::Aarch64 => match name {
                "bl" | "blr" | "blraaz" | "blraa" => Some(Kind::Call),
                "b" | "br" | "braaz" | "braa" => Some(Kind::Jump),
                "cbz" | "cbnz" | "tbz" | "tbnz" => Some(Kind::Branch),
                _ => name.starts_with("b.").then_some(Kind::Branch),
            },
            Self::Mips => match name {
                "jal" | "jalr" | "bal" | "bgezal" | "bltzal" | "jalr.hb" => Some(Kind::Call),
                "b" | "j" | "jr" | "jr.hb" => Some(Kind::Jump),
                "break" | "bitswap" => None,
                _ => name.starts_with('b').then_some(Kind::Branch),
            },
            Self::X86 => match name {
                "call" => Some(Kind::Call),
                _ if name.starts_with('j') => Some(kind_unless_plain("jmp")),
                _ => name.starts_with("loop").then_some(Kind::Branch),
            },
            Self::PowerPc => match name {
                "bl" | "bctrl" | "bcl" | "blrl" => Some(Kind::Call),
                "b" | "bctr" => Some(Kind::Jump),
                "blr" | "brinc" | "bpermd" => None,
                _ => name.starts_with('b').then_some(Kind::Branch),
            },
            Self::RiscV => match name {
                "jal" | "jalr" => Some(Kind::Call),
                "j" | "jr" => Some(Kind::Jump),
                "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "beqz" | "bnez" | "blez"
                | "bgez" | "bltz" | "bgtz" => Some(Kind::Branch),
                _ => None,
            },
        }
    }

    fn flow_of(self, line: &Line<'_>) -> Flow {
        let Some(kind) = self.flow_kind(line.mnemonic) else { return Flow::None };
        let Some(target) = line.target() else { return Flow::Indirect };
        // PIC code of 32-bit x86 and PowerPC reads `pc` with such a call.
        let next = line.address + self.direct_call_length();
        match kind == Kind::Call && target == next {
            true => Flow::ReadsPc,
            false => Flow::Direct(kind, target),
        }
    }

    /// The length of a direct call, in bytes.
    fn direct_call_length(self) -> u64 {
        match self {
            Self::X86 => 5,
            Self::Arm | Self::Aarch64 | Self::Mips | Self::PowerPc | Self::RiscV => 4,
        }
    }
}

/// [`Family::flow_kind`] for A32 and T32, where a condition can end the
/// mnemonic, as in `bleq`, and `bls` is a branch.
fn arm_flow_kind(name: &str) -> Option<Kind> {
    const CONDITIONS: [&str; 16] = [
        "eq", "ne", "hs", "cs", "lo", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt",
        "le",
    ];
    let condition_after =
        |stem: &str| name.strip_prefix(stem).is_some_and(|rest| CONDITIONS.contains(&rest));
    match name {
        "bl" | "blx" => Some(Kind::Call),
        "b" | "bx" | "tbb" | "tbh" => Some(Kind::Jump),
        "cbz" | "cbnz" => Some(Kind::Branch),
        _ if condition_after("b") || condition_after("bx") => Some(Kind::Branch),
        _ if condition_after("bl") || condition_after("blx") => Some(Kind::Call),
        _ => None,
    }
}

/// The value that a register holds, with the instructions that made it.
#[derive(Clone, Debug)]
struct Held {
    value: u64,
    made_by: Vec<u64>,
}

/// What the code of a library refers to, as `llvm-objdump` shows it.
#[derive(Debug, Default)]
struct CodeReferences {
    expected: Vec<Expected>,
    /// The instructions whose target the text does not give.
    open: BTreeSet<u64>,
}

/// Read the references of the instructions of `text`. `word_at` gives a
/// 32-bit word of the library, to read a literal pool.
fn code_references<WordAt: Fn(u64) -> Option<u32>>(
    family: Family,
    text: &str,
    word_at: WordAt,
) -> CodeReferences {
    let lines = joined_prefixes(text.lines().filter_map(Line::parse));
    let flows: Vec<Flow> = lines.iter().map(|line| family.flow_of(line)).collect();
    // Another path can join at a target with another value in a register.
    let joins: BTreeSet<u64> = flows
        .iter()
        .filter_map(|flow| match flow {
            Flow::Direct(_, target) => Some(*target),
            Flow::None | Flow::Indirect | Flow::ReadsPc => None,
        })
        .collect();

    let mut found = CodeReferences::default();
    let mut held: HashMap<String, Held> = HashMap::new();
    for (line, flow) in lines.iter().zip(&flows) {
        if joins.contains(&line.address) {
            held.clear();
        }
        match *flow {
            Flow::Direct(kind, target) => {
                found.expected.push(Expected::at(line.address, target, kind, Source::Operand));
            }
            Flow::Indirect | Flow::ReadsPc => {
                found.open.insert(line.address);
            }
            Flow::None => {
                // `add pc, r7, r3` jumps through a table of A32.
                if family == Family::Arm && line.operands.starts_with("pc,") {
                    found.open.insert(line.address);
                }
                found.expected.extend(address_reference(family, line, &held));
                track_registers(family, line, &mut held, &word_at);
            }
        }
        if family.flow_kind(line.mnemonic).is_some_and(|kind| kind != Kind::Branch) {
            held.clear();
        }
    }
    found
}

/// `lines`, with each prefix of x86 joined to the instruction after it.
///
/// `llvm-objdump` prints `lock` and `rep` on a line of their own, though the
/// instruction starts at the prefix.
fn joined_prefixes<'t, Lines: Iterator<Item = Line<'t>>>(lines: Lines) -> Vec<Line<'t>> {
    let mut prefix: Option<u64> = None;
    lines
        .filter_map(|line| {
            let is_prefix =
                line.operands.is_empty() && ["lock", "rep", "repne"].contains(&line.mnemonic);
            if is_prefix {
                prefix.get_or_insert(line.address);
                return None;
            }
            Some(Line { address: prefix.take().unwrap_or(line.address), ..line })
        })
        .collect()
}

/// The function that each stub of the PLT leads to, by the address of the
/// stub. `text` is every section as `llvm-objdump` prints it, `functions`
/// gives the address of each name, and `slots` that of what each slot of the
/// global offset table holds.
///
/// `llvm-objdump` or the linker names most stubs for their function. A stub
/// of x86-64 that starts with `endbr64` has no name, and its jump gives its
/// slot. T32 code enters an A32 stub four bytes early, at a `bx pc`.
fn stub_targets(
    text: &str,
    functions: &BTreeMap<&str, u64>,
    slots: &BTreeMap<u64, u64>,
) -> BTreeMap<u64, u64> {
    const SWITCH_LENGTH: u64 = 4;
    let named = text.lines().filter_map(|line| {
        let (address, label) = line.strip_suffix(">:")?.split_once(" <")?;
        let address = u64::from_str_radix(address, 16).ok()?;
        Some((address, *functions.get(stub_callee(label)?)?))
    });
    let lines: Vec<Line<'_>> = text.lines().filter_map(Line::parse).collect();
    let through_slot = lines.windows(2).filter_map(|pair| {
        let [landing, jump] = pair else { return None };
        let is_stub = landing.mnemonic == "endbr64" && jump.mnemonic == "jmp";
        let slot = jump.commented_address('#').filter(|_| is_stub)?;
        Some((landing.address, *slots.get(&slot)?))
    });
    let mut stubs: BTreeMap<u64, u64> = named.chain(through_slot).collect();
    let switches: Vec<(u64, u64)> = lines
        .iter()
        .filter(|line| line.mnemonic == "bx" && line.operands == "pc")
        .filter_map(|line| Some((line.address, *stubs.get(&(line.address + SWITCH_LENGTH))?)))
        .collect();
    stubs.extend(switches);
    stubs
}

/// The calls of 32-bit PowerPC through a stub with no label of its own.
///
/// GNU `ld` writes a stub for each object of the link that calls a function,
/// and labels only the first. A stub loads a slot at a distance from `r30`,
/// which its caller sets from `pc` in three instructions: `mflr`, `addis` and
/// `addi`. The slot shows the function.
fn table_stub_calls(
    text: &str,
    labelled: &BTreeMap<u64, u64>,
    slots: &BTreeMap<u64, u64>,
) -> Vec<Expected> {
    let lines: Vec<Line<'_>> = text.lines().filter_map(Line::parse).collect();
    let at: BTreeMap<u64, &Line<'_>> = lines.iter().map(|line| (line.address, line)).collect();
    // `lwz 11, -32392(30)`
    let stub_offset = |stub: u64| {
        let load = at.get(&stub).filter(|line| line.mnemonic == "lwz")?;
        load.operands.strip_prefix("11, ")?.strip_suffix("(30)")?.parse::<i64>().ok()
    };
    let mut read_at = None;
    let mut counter = 0;
    let mut table: i64 = 0;
    let mut found = Vec::new();
    for line in &lines {
        let added = || line.operands.strip_prefix("30, 30, ")?.parse::<i64>().ok();
        match line.mnemonic {
            "bcl" => read_at = line.target(),
            "mflr" if line.operands == "30" => counter = read_at.unwrap_or(0) as i64,
            "addis" => table = added().map_or(table, |high| counter + (high << 16)),
            "addi" => table += added().unwrap_or(0),
            _ => {}
        }
        let Flow::Direct(kind @ (Kind::Call | Kind::Jump), stub) = Family::PowerPc.flow_of(line)
        else {
            continue;
        };
        let slot = stub_offset(stub).filter(|_| !labelled.contains_key(&stub));
        let to = slot.and_then(|offset| slots.get(&((table + offset) as u64)));
        found.extend(to.map(|&to| Expected::at(line.address, to, kind, Source::Stub)));
    }
    found
}

/// The function that the label of a stub names, as `adler32@plt`, or
/// `00008000.got2.plt_pic32.adler32` and `__plt_adler32` of PowerPC.
fn stub_callee(label: &str) -> Option<&str> {
    let after = |sign: &str| label.split_once(sign).map(|(_, callee)| callee);
    label
        .strip_suffix("@plt")
        .or_else(|| after(".plt_pic32."))
        .or_else(|| after(".plt_call."))
        .or_else(|| label.strip_prefix("__plt_"))
}

/// The address that `line` forms or accesses, where the text gives it or the
/// registers in `held` do.
fn address_reference(
    family: Family,
    line: &Line<'_>,
    held: &HashMap<String, Held>,
) -> Option<Expected> {
    let address = |to, source| Expected::at(line.address, to, Kind::Address, source);
    match family {
        Family::X86 => {
            let source = if line.mnemonic == "lea" { Source::Formed } else { Source::Accessed };
            let is_relative = line.operands.contains("[rip ");
            is_relative.then(|| line.commented_address('#')).flatten().map(|to| address(to, source))
        }
        Family::Arm => {
            if line.mnemonic.contains("ldr") {
                let to = line.commented_address('@')?;
                return Some(address(to, Source::Accessed));
            }
            let (value, pc) = (added_to_pc(line, held)?, arm_pc(line));
            let to = u64::from((value.value as u32).wrapping_add(pc as u32));
            Some(with_parts(address(to, Source::Formed), value))
        }
        Family::Aarch64 => {
            if line.mnemonic == "adr" {
                return Some(address(line.target()?, Source::Formed));
            }
            let (base, offset, source) = aarch64_offset(line)?;
            let page = held.get(&register(base)?)?;
            Some(with_parts(address(page.value.wrapping_add(offset), source), page))
        }
        Family::RiscV => {
            let (base, offset, source) = riscv_offset(line)?;
            let page = held.get(base)?;
            Some(with_parts(address(page.value.wrapping_add_signed(offset), source), page))
        }
        // Both reach data through a table register, whose value the text
        // does not give.
        Family::Mips | Family::PowerPc => None,
    }
}

/// `expected`, which the instructions that made `held` can report too.
fn with_parts(mut expected: Expected, held: &Held) -> Expected {
    expected.from.extend(&held.made_by);
    expected
}

/// The value that an `add` of A32 or T32 adds to `pc`, as `r4` in
/// `add r4, pc, r4` and in `add r4, pc`.
fn added_to_pc<'h>(line: &Line<'_>, held: &'h HashMap<String, Held>) -> Option<&'h Held> {
    if line.mnemonic != "add" {
        return None;
    }
    let operands: Vec<&str> = line.operands.split(',').map(str::trim).collect();
    let added = match operands[..] {
        [both, "pc"] => both,
        [_, "pc", added] | [_, added, "pc"] => added,
        _ => return None,
    };
    held.get(added)
}

/// What `pc` reads as in `line`. The three-operand form is A32 here: T32 has
/// no `add` of `pc` and a second register into a third.
fn arm_pc(line: &Line<'_>) -> u64 {
    match line.operands.split(',').count() {
        2 => line.address + 4,
        _ => line.address + 8,
    }
}

/// The base register and the offset of an `add` of a constant, or of a load
/// or store with an offset.
fn aarch64_offset<'t>(line: &Line<'t>) -> Option<(&'t str, u64, Source)> {
    let operands = line.operands.split("//").next()?.trim();
    if line.mnemonic == "add" {
        let mut parts = operands.split(',').map(str::trim);
        let (_, base, offset) = (parts.next()?, parts.next()?, parts.next()?);
        let is_shifted = parts.next().is_some();
        return (!is_shifted)
            .then(|| hex(offset.strip_prefix('#')?))
            .flatten()
            .map(|offset| (base, offset, Source::Formed));
    }
    let (_, memory) = operands.split_once('[')?;
    // A write-back form, as `[x8], #0x8` or `[x8, #0x8]!`, is left out.
    let (base, offset) = memory.strip_suffix(']')?.split_once(',')?;
    let is_access = line.mnemonic.starts_with("ld") || line.mnemonic.starts_with("st");
    if !is_access {
        return None;
    }
    Some((base, hex(offset.trim().strip_prefix('#')?)?, Source::Accessed))
}

/// The base register and the offset of an `addi`, or of a load or store.
fn riscv_offset<'t>(line: &Line<'t>) -> Option<(&'t str, i64, Source)> {
    let operands = line.plain_operands();
    if line.mnemonic == "addi" {
        let mut parts = operands.split(',').map(str::trim);
        let (_, base, offset) = (parts.next()?, parts.next()?, parts.next()?);
        return Some((base, signed_hex(offset)?, Source::Formed));
    }
    // `ld a0, 0x18(a1)`
    let (offset, base) = operands.split_once(',')?.1.trim().strip_suffix(')')?.split_once('(')?;
    Some((base, signed_hex(offset)?, Source::Accessed))
}

/// Read a number with the prefix `0x` and, before it, a sign.
fn signed_hex(text: &str) -> Option<i64> {
    let (sign, digits) = match text.strip_prefix('-') {
        Some(digits) => (-1, digits),
        None => (1, text),
    };
    Some(sign * i64::try_from(hex(digits)?).ok()?)
}

/// What `auipc a0, 0xffffa` puts in its register: `pc` and the 20 bits it
/// holds as the top ones of a signed 32-bit number.
fn riscv_page(line: &Line<'_>) -> Option<u64> {
    let upper = hex(line.plain_operands().split_once(',')?.1.trim())? as u32;
    Some(line.address.wrapping_add_signed(i64::from((upper << 12) as i32)))
}

/// The full name of an AArch64 register: `x8` for `w8`.
fn register(name: &str) -> Option<String> {
    let number = name.trim().strip_prefix(['x', 'w'])?;
    number.bytes().all(|byte| byte.is_ascii_digit()).then(|| format!("x{number}"))
}

/// Forget each register that `line` can write, then note the value it makes.
///
/// A register that `line` only reads can be forgotten too, which loses an
/// expected reference and never makes a false one.
fn track_registers<WordAt: Fn(u64) -> Option<u32>>(
    family: Family,
    line: &Line<'_>,
    held: &mut HashMap<String, Held>,
    word_at: WordAt,
) {
    if !matches!(family, Family::Arm | Family::Aarch64 | Family::RiscV) {
        return;
    }
    // A list, as in `pop {r4, r5}`, can write each register in it, and a
    // write-back form changes its base.
    let writes_back = line.operands.contains("]!") || line.operands.contains("],");
    if line.operands.contains('{') || writes_back {
        held.clear();
        return;
    }
    let writes_two = line.mnemonic.contains("mull") || line.mnemonic.contains("mlal");
    let written = match line.operands.split_once('[') {
        Some((before, _)) => before,
        None if writes_two => line.operands,
        None => line.operands.split(',').next().unwrap_or_default(),
    };
    let name_of = |name: &str| match family {
        Family::Aarch64 => register(name),
        Family::Arm | Family::Mips | Family::X86 | Family::PowerPc | Family::RiscV => {
            Some(name.trim().to_string())
        }
    };
    for name in written.split(',').filter_map(name_of) {
        held.remove(&name);
    }

    let made = match line.mnemonic {
        "adrp" => line.target(),
        "auipc" => riscv_page(line),
        "ldr" | "ldr.w" if family == Family::Arm => {
            line.commented_address('@').and_then(&word_at).map(u64::from)
        }
        _ => None,
    };
    let destination = line.operands.split(',').next().and_then(name_of);
    if let (Some(value), Some(destination)) = (made, destination) {
        held.insert(destination, Held { value, made_by: vec![line.address] });
    }
}

/// A range of addresses in a section.
type Extent = core::ops::Range<u64>;

/// A library, with all that this file knows of its references.
struct Library {
    path: PathBuf,
    expected: Vec<Expected>,
    /// The instructions and the words whose target this file does not know.
    open: BTreeSet<u64>,
    /// The code that `llvm-objdump` read: only `.text`, since the linker
    /// writes the stubs of the other sections.
    code: Vec<Extent>,
    /// The data sections whose every word was read.
    data: Vec<Extent>,
    functions: Vec<NamedFunction>,
    /// Every range that the loader maps.
    mapped: Vec<Extent>,
}

struct NamedFunction {
    name: String,
    extent: Extent,
    /// Where a call from the same library enters the function, for ELFv2 of
    /// 64-bit PowerPC, where that is not its start.
    local_entry: Option<u64>,
}

fn holds(extents: &[Extent], address: u64) -> bool {
    extents.iter().any(|extent| extent.contains(&address))
}

/// What the loader maps a section as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loaded {
    Code,
    /// Data that a program reads as such. The tables of the linker and of the
    /// unwinder are not.
    Data,
    Other,
}

fn loaded_as(section: &object::Section<'_, '_>) -> Loaded {
    let SectionFlags::Elf { sh_type, sh_flags } = section.flags() else { return Loaded::Other };
    let has = |flag: elf::SectionFlags| sh_flags.0 & flag.0 != 0;
    let is_unwinding = section.name().is_ok_and(|name| name.starts_with(".eh_frame"));
    let is_program_data =
        [elf::SHT_PROGBITS, elf::SHT_INIT_ARRAY, elf::SHT_FINI_ARRAY].contains(&sh_type);
    if !has(elf::SHF_ALLOC) || is_unwinding {
        Loaded::Other
    } else if has(elf::SHF_EXECINSTR) {
        Loaded::Code
    } else if is_program_data {
        Loaded::Data
    } else {
        Loaded::Other
    }
}

fn extent_of(section: &object::Section<'_, '_>) -> Extent {
    section.address()..section.address() + section.size()
}

/// Each range that the loader maps, with `.bss` and the header of the file.
fn mapped_extents(file: &object::File<'_>) -> Vec<Extent> {
    file.segments().map(|segment| segment.address()..segment.address() + segment.size()).collect()
}

/// The `N` bytes that the file loads at `address`.
fn bytes_at<const N: usize>(file: &object::File<'_>, address: u64) -> Option<[u8; N]> {
    let section = file.sections().find(|section| {
        loaded_as(section) != Loaded::Other && extent_of(section).contains(&address)
    })?;
    let start = usize::try_from(address - section.address()).ok()?;
    section.data().ok()?.get(start..start + N)?.try_into().ok()
}

/// The 32-bit word at `address`.
fn word_at(file: &object::File<'_>, address: u64) -> Option<u32> {
    let bytes = bytes_at(file, address)?;
    Some(if file.is_little_endian() {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

/// The word of the width of an address at `address`.
fn pointer_at(file: &object::File<'_>, address: u64) -> Option<u64> {
    if !file.is_64() {
        return word_at(file, address).map(u64::from);
    }
    let bytes = bytes_at(file, address)?;
    Some(if file.is_little_endian() {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

/// The address that a pointer names. Bit 0 of a pointer into ARM code only
/// says that the code is T32.
fn pointed_address(file: &object::File<'_>, code: &[Extent], pointer: u64) -> u64 {
    let address = pointer & !1;
    match file.architecture() == Architecture::Arm && holds(code, address) {
        true => address,
        false => pointer,
    }
}

/// Report whether a relocation writes the address of its symbol alone, with
/// no addend, as those of the global offset table do.
fn writes_slot(architecture: Architecture, flags: RelocationFlags) -> bool {
    let RelocationFlags::Elf { r_type } = flags else { return false };
    let slots = match architecture {
        Architecture::Arm => [elf::R_ARM_GLOB_DAT, elf::R_ARM_JUMP_SLOT],
        Architecture::Aarch64 => [elf::R_AARCH64_GLOB_DAT, elf::R_AARCH64_JUMP_SLOT],
        Architecture::X86_64 => [elf::R_X86_64_GLOB_DAT, elf::R_X86_64_JUMP_SLOT],
        Architecture::I386 => [elf::R_386_GLOB_DAT, elf::R_386_JMP_SLOT],
        Architecture::PowerPc => [elf::R_PPC_GLOB_DAT, elf::R_PPC_JMP_SLOT],
        Architecture::PowerPc64 => [elf::R_PPC64_GLOB_DAT, elf::R_PPC64_JMP_SLOT],
        // A slot of data takes the relocation of any word that holds the
        // address of a symbol, which can have an addend.
        Architecture::Riscv64 | Architecture::Riscv32 => return r_type == elf::R_RISCV_JUMP_SLOT,
        _ => return false,
    };
    slots.contains(&r_type)
}

/// Report whether a relocation writes what a resolver returns when the
/// program starts, which no reader of the file knows.
fn writes_resolved_address(architecture: Architecture, flags: RelocationFlags) -> bool {
    let RelocationFlags::Elf { r_type } = flags else { return false };
    matches!(
        (architecture, r_type),
        (Architecture::X86_64, elf::R_X86_64_IRELATIVE)
            | (Architecture::Aarch64, elf::R_AARCH64_IRELATIVE)
            | (Architecture::I386, elf::R_386_IRELATIVE)
            | (Architecture::Arm, elf::R_ARM_IRELATIVE)
            | (Architecture::Riscv64, elf::R_RISCV_IRELATIVE)
    )
}

/// Report whether a relocation does nothing, as the one that GNU `ld` puts
/// first for MIPS.
fn does_nothing(flags: RelocationFlags) -> bool {
    matches!(flags, RelocationFlags::Elf { r_type } if r_type.0 == 0)
}

/// Report whether a word of `section` with no relocation can hold an address.
///
/// The loader can place a shared library anywhere, so a word that holds an
/// address there needs a relocation, and any other word that equals an address
/// is a number. The global offset table of MIPS is the exception: the loader
/// moves each entry of it with no relocation.
fn has_plain_pointers(file: &object::File<'_>, section: &object::Section<'_, '_>) -> bool {
    let is_mips_table = file.architecture() == Architecture::Mips && section.name() == Ok(".got");
    loaded_as(section) == Loaded::Data
        && (file.kind() == object::ObjectKind::Executable || is_mips_table)
}

/// The pointers that the data of a library holds.
#[derive(Debug, Default)]
struct DataReferences {
    expected: Vec<Expected>,
    /// The words whose value the file does not give.
    open: BTreeSet<u64>,
}

/// The pointers that the dynamic relocations of `file` write, and those that
/// its data holds with no relocation.
fn data_references(file: &object::File<'_>, code: &[Extent]) -> DataReferences {
    let mut found = DataReferences::default();
    let mut relocated = BTreeSet::new();
    let symbols = file.dynamic_symbol_table();
    let mapped = mapped_extents(file);
    let relocations = file.dynamic_relocations().into_iter().flatten();
    for (at, relocation) in relocations.filter(|(_, relocation)| !does_nothing(relocation.flags()))
    {
        relocated.insert(at);
        if writes_resolved_address(file.architecture(), relocation.flags()) {
            found.open.insert(at);
            continue;
        }
        let is_slot = writes_slot(file.architecture(), relocation.flags());
        let addend = match (is_slot, relocation.has_implicit_addend()) {
            (true, _) => 0,
            (false, true) => pointer_at(file, at).unwrap_or(0),
            (false, false) => relocation.addend() as u64,
        };
        let base = match relocation.target() {
            RelocationTarget::Symbol(index) => {
                let symbol =
                    symbols.as_ref().and_then(|symbols| symbols.symbol_by_index(index).ok());
                match symbol.filter(|symbol| symbol.is_definition()) {
                    Some(symbol) => symbol.address(),
                    // Another library defines it.
                    None => continue,
                }
            }
            _ => 0,
        };
        let to = pointed_address(file, code, base.wrapping_add(addend));
        let source = if is_slot { Source::Slot } else { Source::Relocated };
        if holds(&mapped, to) {
            found.expected.push(Expected::at(at, to, Kind::Pointer, source));
        }
    }

    let width: usize = if file.is_64() { 8 } else { 4 };
    for section in file.sections().filter(|section| has_plain_pointers(file, section)) {
        let start = section.address().next_multiple_of(width as u64);
        for at in (start..extent_of(&section).end).step_by(width) {
            let Some(value) = pointer_at(file, at).filter(|_| !relocated.contains(&at)) else {
                continue;
            };
            let to = pointed_address(file, code, value);
            if value != 0 && holds(&mapped, to) {
                found.expected.push(Expected::at(at, to, Kind::Pointer, Source::PlainWord));
            }
        }
    }
    found
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The code of `path` as `llvm-objdump` prints it, or `None` where the tool
/// is missing. `sections` chooses the code, as `--section=.text`.
fn objdump(path: &Path, family: Family, sections: &[&str]) -> Option<String> {
    let mut command = Command::new("llvm-objdump");
    // With a debuginfod server set, `llvm-objdump` asks it about each file.
    command.env_remove("DEBUGINFOD_URLS").arg("-d").args(sections);
    if family == Family::X86 {
        command.arg("--x86-asm-syntax=intel");
    }
    let output = command.arg(path).output().ok()?;
    assert!(output.status.success(), "llvm-objdump reads {}", path.display());
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Where a call from its own library enters the function `symbol`, which the
/// symbol of an ELFv2 function gives as a power of two in the top bits of
/// `st_other`.
fn local_entry(file: &object::File<'_>, symbol: &object::Symbol<'_, '_>) -> Option<u64> {
    let object::SymbolFlags::Elf { st_other, .. } = symbol.flags() else { return None };
    let power = st_other.0 >> 5;
    (file.architecture() == Architecture::PowerPc64 && power > 1)
        .then(|| symbol.address() + (1 << power))
}

/// The functions that the symbols of `file` name.
fn named_functions(file: &object::File<'_>, code: &[Extent]) -> Vec<NamedFunction> {
    file.symbols()
        .chain(file.dynamic_symbols())
        .filter(|symbol| symbol.kind() == object::SymbolKind::Text && symbol.size() > 0)
        .filter_map(|symbol| {
            let start = pointed_address(file, code, symbol.address());
            let name = symbol.name().ok()?.to_string();
            let local_entry = local_entry(file, &symbol);
            Some(NamedFunction { name, extent: start..start + symbol.size(), local_entry })
        })
        .collect()
}

impl Library {
    /// Read the library at `path` without `hereticus`, or `None` where
    /// `llvm-objdump` is missing.
    fn read(path: PathBuf, family: Family) -> Option<Self> {
        let text = objdump(&path, family, &["--section=.text"])?;
        let bytes = std::fs::read(&path).expect("the fixture is readable");
        let file = object::File::parse(&*bytes).expect("the fixture is an object");
        let code: Vec<Extent> =
            file.section_by_name(".text").iter().map(|section| extent_of(section)).collect();
        let all_code: Vec<Extent> = file
            .sections()
            .filter(|section| loaded_as(section) == Loaded::Code)
            .map(|section| extent_of(&section))
            .collect();
        let data = file
            .sections()
            .filter(|section| has_plain_pointers(&file, section))
            .map(|section| extent_of(&section))
            .collect();

        let CodeReferences { mut expected, mut open } =
            code_references(family, &text, |address| word_at(&file, address));
        let pointers = data_references(&file, &all_code);
        expected.extend(pointers.expected);
        open.extend(pointers.open);
        let functions = named_functions(&file, &all_code);
        let addresses = functions
            .iter()
            .map(|function| (function.name.as_str(), function.extent.start))
            .collect();
        let slots = expected
            .iter()
            .filter(|expected| expected.source == Source::Slot)
            .map(|expected| (expected.from[0], expected.to))
            .collect();
        let whole_text = objdump(&path, family, &[])?;
        let mut stubs = stub_targets(&whole_text, &addresses, &slots);
        stubs.extend(
            functions
                .iter()
                .filter_map(|function| Some((function.local_entry?, function.extent.start))),
        );
        let through_stubs: Vec<Expected> = expected
            .iter()
            .filter(|expected| expected.source == Source::Operand)
            .filter_map(|expected| {
                let to = *stubs.get(&expected.to)?;
                Some(Expected { to, source: Source::Stub, ..expected.clone() })
            })
            .collect();
        expected.extend(through_stubs);
        if file.architecture() == Architecture::PowerPc {
            expected.extend(table_stub_calls(&whole_text, &stubs, &slots));
        }
        // The linker makes a call of a weak function that nothing defines a
        // call of zero, which code never reaches.
        expected.retain(|expected| expected.to != 0);
        let mapped = mapped_extents(&file);
        Some(Self { path, expected, open, code, data, functions, mapped })
    }

    /// The addresses to ask `--xrefs` for: some of each kind and source, and
    /// some functions that nothing here refers to.
    fn targets(&self) -> Vec<u64> {
        let mut groups: BTreeMap<(Kind, Source), BTreeSet<u64>> = BTreeMap::new();
        for expected in &self.expected {
            groups.entry((expected.kind, expected.source)).or_default().insert(expected.to);
        }
        let referenced: BTreeSet<u64> = groups.values().flatten().copied().collect();
        let unreferenced: BTreeSet<u64> = self
            .functions
            .iter()
            .map(|function| function.extent.start)
            .filter(|start| holds(&self.code, *start) && !referenced.contains(start))
            .collect();
        let sampled: BTreeSet<u64> = groups
            .values()
            .flat_map(|targets| spread(targets, TARGETS_PER_GROUP))
            .chain(spread(&unreferenced, UNREFERENCED_TARGETS))
            .collect();
        sampled.into_iter().collect()
    }

    /// Compare what `--xrefs` reports for `target` with what is expected.
    fn compare(&self, target: u64, reported: &[Reported]) -> Tally {
        let expected: Vec<&Expected> =
            self.expected.iter().filter(|expected| expected.to == target).collect();
        let mut tally = Tally::default();
        for expected in &expected {
            let count = tally.found.entry((expected.kind, expected.source)).or_default();
            count.expected += 1;
            if !reported.iter().any(|reported| expected.is(reported)) {
                count.missed += 1;
                tally.faults.push(Fault::Miss((*expected).clone()));
            }
        }
        for reported in reported {
            if !expected.iter().any(|expected| expected.is(reported)) {
                match self.can_judge(reported) {
                    true => {
                        *tally.extra.entry(reported.kind).or_default() += 1;
                        tally.faults.push(Fault::Extra { to: target, reported: reported.clone() });
                    }
                    false => *tally.unproven.entry(reported.kind).or_default() += 1,
                }
            }
            if !self.is_label_correct(reported) {
                tally.faults.push(Fault::Label { to: target, reported: reported.clone() });
            }
        }
        tally
    }

    /// Report whether a reference that is not expected must be wrong.
    ///
    /// An address can be formed in ways that this file does not follow, and
    /// an indirect jump can go through a table.
    fn can_judge(&self, reported: &Reported) -> bool {
        let is_open = self.open.contains(&reported.from);
        match reported.kind {
            Kind::Address => false,
            Kind::Pointer => holds(&self.data, reported.from) && !is_open,
            Kind::Call | Kind::Jump | Kind::Branch => holds(&self.code, reported.from) && !is_open,
        }
    }

    /// Report whether the function of a reference is one whose symbol covers
    /// it. Where no symbol does, each label is accepted.
    fn is_label_correct(&self, reported: &Reported) -> bool {
        let mut names = self
            .functions
            .iter()
            .filter(|function| function.extent.contains(&reported.from))
            .map(|function| function.name.as_str())
            .peekable();
        names.peek().is_none()
            || names.any(|name| {
                // `hereticus` drops a suffix that changes with each build.
                reported.function.as_deref().is_some_and(|label| name.starts_with(label))
            })
    }
}

/// At most `most` of `targets`, spread evenly over them.
fn spread(targets: &BTreeSet<u64>, most: usize) -> impl Iterator<Item = u64> + '_ {
    let step = targets.len().div_ceil(most).max(1);
    targets.iter().step_by(step).copied()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Count {
    expected: usize,
    missed: usize,
}

/// One way in which a report differs from the expected references.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Fault {
    Miss(Expected),
    Extra {
        to: u64,
        reported: Reported,
    },
    /// The report names a function that does not hold the reference.
    Label {
        to: u64,
        reported: Reported,
    },
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Miss(Expected { to, from, kind, source }) => {
                let from: Vec<String> = from.iter().map(|from| format!("{from:#x}")).collect();
                write!(f, "missed {kind:?} ({source:?}) to {to:#x} from {}", from.join(" or "))
            }
            Self::Extra { to, reported: Reported { from, kind, .. } } => {
                write!(f, "extra {kind:?} to {to:#x} from {from:#x}")
            }
            Self::Label { to, reported: Reported { from, function, .. } } => {
                write!(f, "wrong function {function:?} for {from:#x}, which refers to {to:#x}")
            }
        }
    }
}

/// How the references of some targets compare.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Tally {
    found: BTreeMap<(Kind, Source), Count>,
    extra: BTreeMap<Kind, usize>,
    unproven: BTreeMap<Kind, usize>,
    faults: Vec<Fault>,
}

impl Tally {
    fn add(&mut self, other: Self) {
        for (group, count) in other.found {
            let sum = self.found.entry(group).or_default();
            sum.expected += count.expected;
            sum.missed += count.missed;
        }
        for (sums, counts) in [(&mut self.extra, other.extra), (&mut self.unproven, other.unproven)]
        {
            for (kind, count) in counts {
                *sums.entry(kind).or_default() += count;
            }
        }
        self.faults.extend(other.faults);
    }
}

impl fmt::Display for Tally {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for ((kind, source), Count { expected, missed }) in &self.found {
            writeln!(f, "  {kind:?} ({source:?}): {expected} expected, {missed} missed")?;
        }
        for (what, counts) in [("extra", &self.extra), ("unproven", &self.unproven)] {
            for (kind, count) in counts {
                writeln!(f, "  {kind:?}: {count} {what}")?;
            }
        }
        Ok(())
    }
}

/// Run `--xrefs` for `target` in `format`, and return what it prints.
fn run_xrefs(path: &Path, target: u64, format: &str) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_hereticus"))
        .args(["--xrefs", &format!("{target:#x}"), "--format", format])
        .arg(path)
        .output()
        .expect("hereticus runs");
    assert!(
        output.status.success(),
        "--xrefs {target:#x} of {} failed: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("the report is UTF-8")
}

/// Read the lines of `--xrefs --format compact`.
fn parse_report(text: &str) -> Result<Vec<Reported>, String> {
    text.lines()
        .map(|line| {
            let mut fields = line.split('\t');
            let from = fields.next().and_then(hex);
            let kind = fields.next().and_then(Kind::from_name);
            match (from, kind, fields.next(), fields.next()) {
                (Some(from), Some(kind), Some(function), None) => {
                    let function = (function != "-").then(|| function.to_string());
                    Ok(Reported { from, kind, function })
                }
                _ => Err(format!("`{line}` is not a reference")),
            }
        })
        .collect()
}

/// The libraries of [`LIBRARIES`] that `just backports` built, or an empty
/// list, with the reason on standard error, where the test cannot run.
fn libraries() -> Vec<Library> {
    let mut found = Vec::new();
    for (name, family) in LIBRARIES {
        let path = repository().join("fixtures/build").join(name);
        if !path.exists() {
            eprintln!("skipped {name}: run `just backports` first");
            continue;
        }
        let Some(library) = Library::read(path, family) else {
            eprintln!("skipped: llvm-objdump is not installed");
            return Vec::new();
        };
        found.push(library);
    }
    found
}

/// `--xrefs` reports each reference that the other readers show, and no
/// other that they can judge.
#[test]
fn xrefs_agree_with_objdump_and_relocations() {
    let mut failures = String::new();
    for library in libraries() {
        let targets = library.targets();
        let tally = Mutex::new(Tally::default());
        let next = AtomicUsize::new(0);
        let workers = std::thread::available_parallelism().map_or(1, usize::from);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    while let Some(&target) = targets.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let text = run_xrefs(&library.path, target, "compact");
                        let reported = parse_report(&text).expect("the report parses");
                        assert!(
                            reported.is_sorted_by_key(|reported| reported.from),
                            "the report on {target:#x} is sorted: {text}"
                        );
                        let compared = library.compare(target, &reported);
                        tally.lock().expect("no worker failed").add(compared);
                    }
                });
            }
        });
        let mut tally = tally.into_inner().expect("no worker failed");
        // The workers end in any order.
        tally.faults.sort_by_key(ToString::to_string);
        let name = library.path.display();
        eprintln!("{name}: {} targets\n{tally}", targets.len());
        if !tally.faults.is_empty() {
            failures += &format!("{name}: {} faults\n{tally}", tally.faults.len());
            for fault in tally.faults.iter().take(LISTED_PER_LIBRARY) {
                failures += &format!("    {fault}\n");
            }
        }
    }
    assert!(failures.is_empty(), "--xrefs differs from the other readers:\n{failures}");
}

/// The JSON report lists what the compact one does.
#[test]
fn the_json_xrefs_match_the_compact_ones() {
    for library in libraries() {
        for target in library.targets().into_iter().step_by(TARGETS_PER_GROUP) {
            let compact = parse_report(&run_xrefs(&library.path, target, "compact"))
                .expect("the report parses");
            let report: serde_json::Value =
                serde_json::from_str(&run_xrefs(&library.path, target, "json"))
                    .expect("the report is JSON");
            assert_eq!(report["to"].as_u64(), Some(target));
            let listed: Vec<Reported> = report["xrefs"]
                .as_array()
                .expect("a list")
                .iter()
                .map(|xref| Reported {
                    from: xref["from"].as_u64().expect("an address"),
                    kind: xref["kind"].as_str().and_then(Kind::from_name).expect("a kind"),
                    function: xref["function"].as_str().map(str::to_string),
                })
                .collect();
            assert_eq!(listed, compact, "{:#x} of {}", target, library.path.display());
        }
    }
}

/// The other readers find each kind that they can in each library, so a
/// change in what `llvm-objdump` prints cannot empty the check.
#[test]
fn the_other_readers_find_each_kind() {
    for library in libraries() {
        let mut counts: BTreeMap<(Kind, Source), usize> = BTreeMap::new();
        for expected in &library.expected {
            *counts.entry((expected.kind, expected.source)).or_default() += 1;
        }
        let name = library.path.display();
        eprintln!("{name}: {} targets sampled, {counts:?}", library.targets().len());
        for kind in [Kind::Call, Kind::Jump, Kind::Branch, Kind::Pointer] {
            assert!(counts.keys().any(|(found, _)| *found == kind), "{name} has no {kind:?}");
        }
        for expected in &library.expected {
            // Code can form the address just past the end of a table.
            let is_mapped = library
                .mapped
                .iter()
                .any(|extent| extent.contains(&expected.to) || extent.end == expected.to);
            assert!(is_mapped, "{name}: {expected:x?} refers to no mapped address");
        }
    }
}

/// The references of `text`, with each word of memory `pool`.
fn references(family: Family, text: &str, pool: Option<u32>) -> CodeReferences {
    code_references(family, text, |_| pool)
}

/// The one reference of `text`, as its kind, its target and its source.
fn only_reference(family: Family, text: &str) -> (Kind, u64, Source) {
    let found = references(family, text, None).expected;
    let [Expected { to, kind, source, .. }] = &found[..] else {
        panic!("one reference in {text:?}, not {found:?}")
    };
    (*kind, *to, *source)
}

#[test]
fn reads_the_target_of_each_direct_flow() {
    for (family, text, kind, to) in [
        (
            Family::Arm,
            "   14cf8: 1a00000c     \tbne\t0x14d30 <f+0x48> @ imm = #0x30",
            Kind::Branch,
            0x14d30,
        ),
        (
            Family::Arm,
            "   14fd8: ea003e0c     \tb\t0x24810 <f@plt> @ imm = #0xf830",
            Kind::Jump,
            0x24810,
        ),
        (
            Family::Arm,
            "   15018: f00a e92a    \tblx\t0x1f270 <g@plt> @ imm = #0xa254",
            Kind::Call,
            0x1f270,
        ),
        (
            Family::Arm,
            "   14ee8: f00a b96c    \tb.w\t0x1f1c4 <g> @ imm = #0xa2d8",
            Kind::Jump,
            0x1f1c4,
        ),
        (
            Family::Arm,
            "   14d26: b1e9         \tcbz\tr1, 0x14d64 <f+0x7c> @ imm = #0x3a",
            Kind::Branch,
            0x14d64,
        ),
        (
            Family::Arm,
            "   1676c: 9a000021     \tbls\t0x167f8 <f+0x3b0> @ imm = #0x84",
            Kind::Branch,
            0x167f8,
        ),
        (
            Family::Arm,
            "   1676c: 0b000021     \tbleq\t0x167f8 <g> @ imm = #0x84",
            Kind::Call,
            0x167f8,
        ),
        (
            Family::Aarch64,
            "   17e74: b7f805e2     \ttbnz\tx2, #0x3f, 0x17f30 <f+0xbc>",
            Kind::Branch,
            0x17f30,
        ),
        (Family::Aarch64, "   17b48: 54000221     \tb.ne\t0x17b8c <f+0x50>", Kind::Branch, 0x17b8c),
        (Family::Aarch64, "   18048: 940038fa     \tbl\t0x26430 <g@plt>", Kind::Call, 0x26430),
        (
            Family::Mips,
            "   15638: 11 00 c2 14  \tbne\t$6, $2, 0x15680 <f+0x50>",
            Kind::Branch,
            0x15680,
        ),
        (Family::Mips, "   15678: 23 00 00 10  \tb\t0x15708 <f+0xd8>", Kind::Jump, 0x15708),
        (Family::Mips, "   15678: 23 00 11 04  \tbal\t0x15708 <g>", Kind::Call, 0x15708),
        (
            Family::X86,
            "    8fc1: 75 3c                        \tjne\t0x8fff <f+0x4f>",
            Kind::Branch,
            0x8fff,
        ),
        (
            Family::X86,
            "    9056: e9 ab 02 00 00               \tjmp\t0x9306 <f+0x356>",
            Kind::Jump,
            0x9306,
        ),
        (
            Family::X86,
            "    961a: e8 21 f3 00 00               \tcall\t0x18940 <g>",
            Kind::Call,
            0x18940,
        ),
        (
            Family::PowerPc,
            "   15c20: 40 82 00 34  \tbf\t2, 0x15c54 <f+0x4c>",
            Kind::Branch,
            0x15c54,
        ),
        (Family::PowerPc, "   15c80: 42 00 ff f4  \tbdnz 0x15c74 <f+0x6c>", Kind::Branch, 0x15c74),
        (Family::PowerPc, "   15c50: 48 00 03 08  \tb 0x15f58 <f+0x350>", Kind::Jump, 0x15f58),
        (Family::PowerPc, "   15f78: 48 00 f9 99  \tbl 0x25910 <g>", Kind::Call, 0x25910),
        (Family::RiscV, "    7b2c: 0ef56b63 \tbltu\ta0, a5, 0x7c22 <f+0xfa>", Kind::Branch, 0x7c22),
        (Family::RiscV, "    7b2c: a091     \tj\t0x7b70 <f+0x44>", Kind::Jump, 0x7b70),
        (Family::RiscV, "    7b2c: 175090ef \tjal\t0x124a0 <g@plt>", Kind::Call, 0x124a0),
    ] {
        assert_eq!(only_reference(family, text), (kind, to, Source::Operand), "{text}");
    }
}

/// `llvm-objdump` puts a symbol after each constant of MIPS, which is no
/// target.
#[test]
fn reads_no_target_from_a_constant() {
    for (family, text) in [
        (Family::Mips, "   15634: 01 00 02 24  \taddiu\t$2, $zero, 0x1 <write+0x1>"),
        (Family::Mips, "   15684: 00 00 00 00  \tnop <write>"),
        (Family::Mips, "   15bc4: 01 00 17 04  \t<unknown>"),
        (Family::Arm, "   151ec: bc c6 fe ff  \t.word\t0xfffec6bc"),
        (Family::Arm, "   14d2c: e8bd8ff0     \tpop\t{r4, r5, pc}"),
        (Family::X86, "    8fc1: c3    \tret"),
        (Family::PowerPc, "00015c08 <adler32_z>:"),
    ] {
        let found = references(family, text, None);
        assert!(found.expected.is_empty() && found.open.is_empty(), "{text}: {found:?}");
    }
}

/// A call of the next instruction reads `pc`, and a jump through a register
/// has a target that the text does not give.
#[test]
fn leaves_open_a_target_that_the_text_does_not_give() {
    for (family, address, text) in [
        (Family::PowerPc, 0x16180, "   16180: 42 9f 00 05  \tbcl 20, 31, 0x16184 <f+0x3c>"),
        (Family::X86, 0x9564, "    9564: e8 00 00 00 00               \tcall\t0x9569 <f+0x9>"),
        (Family::Mips, 0x9564, "    9564: 09 f8 20 03  \tjalr\t$25"),
        (Family::X86, 0x9564, "    9564: ff e0  \tjmp\trax"),
        (Family::Arm, 0x9564, "    9564: e8df f003  \ttbb\t[pc, r3]"),
    ] {
        let found = references(family, text, None);
        assert!(found.expected.is_empty(), "{text}: {found:?}");
        assert_eq!(found.open, BTreeSet::from([address]), "{text}");
    }
}

#[test]
fn reads_the_address_that_the_text_gives() {
    for (family, text, to, source) in [
        (
            Family::X86,
            "    9608: 48 8d 15 61 8b ff ff \tlea\trdx, [rip - 0x749f]     # 0x2170 <write+0x2170>",
            0x2170,
            Source::Formed,
        ),
        (
            Family::X86,
            "    a4df: 4c 8b 15 6a f9 00 00 \tmov\tr10, qword ptr [rip + 0xf96a] # 0x19e50 <write>",
            0x19e50,
            Source::Accessed,
        ),
        (
            Family::Arm,
            "   15118: e59f20cc     \tldr\tr2, [pc, #0xcc]         @ 0x151ec <f+0xe0>",
            0x151ec,
            Source::Accessed,
        ),
        (
            Family::Aarch64,
            "   18030: 10f50542     \tadr\tx2, 0x20d8 <write+0x20d8>",
            0x20d8,
            Source::Formed,
        ),
    ] {
        assert_eq!(only_reference(family, text), (Kind::Address, to, source), "{text}");
    }
}

#[test]
fn adds_an_offset_to_a_page() {
    let text = "   183c4: d0ffff4a     \tadrp\tx10, 0x2000 <write+0x2000>\n   \
                183c8: 9121a14a     \tadd\tx10, x10, #0x868\n   \
                183cc: f9400149     \tldr\tx9, [x10, #0x8]\n";
    let found = references(Family::Aarch64, text, None).expected;
    let [address] = &found[..] else { panic!("the sum replaces the page: {found:?}") };
    assert_eq!((address.to, address.source), (0x2868, Source::Formed));
    assert_eq!(address.from, [0x183c8, 0x183c4], "either instruction can be named");
}

/// The same for RISC-V, whose `auipc` counts from `pc` and whose offsets
/// have a sign.
#[test]
fn adds_an_offset_to_a_page_of_riscv() {
    let text = "    7ae6: ffffa617     \tauipc\ta2, 0xffffa\n    \
                7aea: 05bd         \taddi\ta1, a1, 0xf\n    \
                7aec: ff063783     \tld\ta5, -0x10(a2)\n";
    let found = references(Family::RiscV, text, None).expected;
    let [address] = &found[..] else { panic!("one address: {found:?}") };
    assert_eq!((address.to, address.source), (0x1ad6, Source::Accessed));
    assert_eq!(address.from, [0x7aec, 0x7ae6]);
}

/// Another path can bring another page to the target of a branch.
#[test]
fn forgets_a_page_where_paths_join() {
    let text = "   183c4: d0ffff4a     \tadrp\tx10, 0x2000 <write+0x2000>\n   \
                183c8: 9121a14a     \tldr\tx9, [x10, #0x868]\n   \
                183cc: 54ffffe1     \tb.ne\t0x183c8 <f>\n";
    let found = references(Family::Aarch64, text, None).expected;
    assert_eq!(found, [Expected::at(0x183cc, 0x183c8, Kind::Branch, Source::Operand)]);
}

/// The instruction starts at the prefix that has a line of its own.
#[test]
fn joins_a_prefix_to_its_instruction() {
    let text = "  4021c0: f0                           \tlock\n  \
                4021c1: 83 2d 18 a5 0a 00 01         \tsub\tdword ptr [rip + 0xaa518], 0x1 \
                # 0x4ac6e0 <n>\n";
    let found = references(Family::X86, text, None).expected;
    assert_eq!(found, [Expected::at(0x4021c0, 0x4ac6e0, Kind::Address, Source::Accessed)]);
}

/// A jump through a table of A32 has a target that the text does not give.
#[test]
fn leaves_open_an_a32_jump_through_a_table() {
    let text = "   15e24: e087f003     \tadd\tpc, r7, r3\n";
    assert_eq!(references(Family::Arm, text, None).open, BTreeSet::from([0x15e24]));
}

#[test]
fn a_stub_leads_to_the_function_it_is_named_for() {
    let functions = BTreeMap::from([("f", 0x100), ("g", 0x200)]);
    let text = "00001494 <.plt>:\n    1494: 4778         \tbx\tpc\n\
                00001498 <f@plt>:\n    1498: e28fc600     \tadd\tr12, pc, #0, #12\n\
                00012030 <00008000.got2.plt_pic32.g>:\n00013000 <__plt_g>:\n\
                00014000 <other@plt>:\n00015000 <f>:\n    \
                2370: f3 0f 1e fa                  \tendbr64\n    \
                2374: ff 25 86 6c 01 00            \tjmp\tqword ptr [rip + 0x16c86] \
                # 0x19000 <T+0x18>\n";
    let slots = BTreeMap::from([(0x19000, 0x200)]);
    let wanted =
        [(0x1494, 0x100), (0x1498, 0x100), (0x2370, 0x200), (0x12030, 0x200), (0x13000, 0x200)];
    assert_eq!(stub_targets(text, &functions, &slots), BTreeMap::from(wanted));
}

/// The table is at 0x1d6c + 0x30000 + 0x60c0, and the slot 0x7dd8 below it.
#[test]
fn a_stub_with_no_label_leads_where_the_table_of_its_caller_says() {
    let text = "    1d68: 42 9f 00 05  \tbcl 20, 31, 0x1d6c <f+0xc>\n    \
                1d70: 7f c8 02 a6  \tmflr 30\n    \
                1d74: 3f de 00 03  \taddis 30, 30, 3\n    \
                1d7c: 3b de 60 c0  \taddi 30, 30, 24768\n    \
                1d80: 48 01 06 a1  \tbl 0x122b0 <00008000.got2.plt_pic32.adler32+0x10>\n   \
                122b0: 81 7e 82 28  \tlwz 11, -32216(30)\n";
    let slots = BTreeMap::from([(0x1d6c + 0x3_0000 + 0x60c0 - 0x7dd8, 0x1d60)]);
    let call = Expected::at(0x1d80, 0x1d60, Kind::Call, Source::Stub);
    assert_eq!(table_stub_calls(text, &BTreeMap::new(), &slots), [call]);
    let labelled = BTreeMap::from([(0x122b0, 0x1d60)]);
    assert_eq!(table_stub_calls(text, &labelled, &slots), []);
}

/// `pc` reads 8 bytes on in A32, and 4 in T32.
#[test]
fn adds_a_pool_word_to_pc() {
    for (add, to) in [("add\tr4, pc, r4", 0x1b78), ("add\tr4, pc", 0x1b74)] {
        let text = format!(
            "   1530c: e59f4514     \tldr\tr4, [pc, #0x514]        @ 0x15828 <f+0x530>\n   \
             1531c: e08f4004     \t{add}\n"
        );
        let found = references(Family::Arm, &text, Some(0xfffe_c854)).expected;
        let formed: Vec<u64> = found
            .iter()
            .filter(|expected| expected.source == Source::Formed)
            .map(|expected| expected.to)
            .collect();
        assert_eq!(formed, [to], "{add}");
    }
}

#[test]
fn reading_any_line_never_panics() {
    bolero::check!().with_type::<(String, u8)>().for_each(|(text, family)| {
        let family = match family % 6 {
            0 => Family::Arm,
            1 => Family::Aarch64,
            2 => Family::Mips,
            3 => Family::X86,
            4 => Family::PowerPc,
            _ => Family::RiscV,
        };
        // The address and the tabs open the way to the rest of the reader.
        references(family, &format!("  10: 00\t{text}"), Some(4));
        let _ = parse_report(text);
    });
}

#[test]
fn reads_the_compact_report() {
    let text = "0x10\tcall\tmain\n0x20\tpointer\t-\n";
    let wanted = [
        Reported { from: 0x10, kind: Kind::Call, function: Some("main".to_string()) },
        Reported { from: 0x20, kind: Kind::Pointer, function: None },
    ];
    assert_eq!(parse_report(text).as_deref(), Ok(&wanted[..]));
    assert_eq!(parse_report("").as_deref(), Ok(&[][..]));
    for bad in ["0x10\tcall", "10\tcall\tmain", "0x10\tread\tmain", "0x10\tcall\tmain\t1"] {
        assert!(parse_report(bad).is_err(), "{bad}");
    }
}

/// A library of one call, one word of data and one indirect jump.
fn small_library() -> Library {
    Library {
        path: PathBuf::new(),
        expected: vec![Expected::at(0x100, 0x200, Kind::Call, Source::Operand)],
        open: BTreeSet::from([0x110]),
        code: std::iter::once(0x100..0x300).collect(),
        data: std::iter::once(0x400..0x500).collect(),
        functions: vec![NamedFunction {
            name: "main".to_string(),
            extent: 0x100..0x120,
            local_entry: None,
        }],
        mapped: Vec::new(),
    }
}

/// The faults and the unproven count of a report on `0x200`.
fn judged(text: &str) -> (Vec<String>, usize) {
    let reported = parse_report(text).expect("the report parses");
    let tally = small_library().compare(0x200, &reported);
    (tally.faults.iter().map(ToString::to_string).collect(), tally.unproven.values().sum())
}

#[test]
fn compares_a_report_with_what_is_expected() {
    let call = "0x100\tcall\tmain\n";
    let missed = "missed Call (Operand) to 0x200 from 0x100".to_string();
    assert_eq!(judged(call), (vec![], 0));
    assert_eq!(judged(""), (vec![missed.clone()], 0));
    let wrong_kind = judged("0x100\tjump\tmain\n");
    assert_eq!(wrong_kind, (vec![missed, "extra Jump to 0x200 from 0x100".to_string()], 0));

    let with = |line: &str| judged(&format!("{call}{line}\n"));
    assert_eq!(with("0x108\tcall\tmain").0, ["extra Call to 0x200 from 0x108"]);
    assert_eq!(with("0x400\tpointer\t-").0, ["extra Pointer to 0x200 from 0x400"]);
    assert_eq!(with("0x110\tjump\tmain"), (vec![], 1), "an indirect jump");
    assert_eq!(with("0x108\taddress\tmain"), (vec![], 1), "an address");
    assert_eq!(with("0x600\tcall\t-"), (vec![], 1), "code that was not read");
    let wrong_label = judged("0x100\tcall\tother\n").0;
    assert_eq!(wrong_label.len(), 1, "{wrong_label:?}");
}

#[test]
fn spreads_a_sample_over_all_targets() {
    let targets: BTreeSet<u64> = (0..100).collect();
    assert_eq!(spread(&targets, 4).collect::<Vec<_>>(), [0, 25, 50, 75]);
    assert_eq!(spread(&targets, 1000).count(), 100);
    assert_eq!(spread(&BTreeSet::new(), 4).count(), 0);
}
