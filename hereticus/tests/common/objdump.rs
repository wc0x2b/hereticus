//! The instructions of this decoder and of `llvm-objdump` in one spelling,
//! so that what still differs is a fault of one of them.

use hereticus::il::arch::Insn;
use hereticus::obj::Isa;

/// The name and the operands `insn` prints with, which this test checks
/// against objdump's.
pub fn printed(insn: &Insn) -> (String, String) {
    let text = insn.to_string();
    match text.split_once(' ') {
        Some((name, operands)) => (name.to_string(), operands.to_string()),
        None => (text, String::new()),
    }
}

/// The arguments that make `llvm-objdump` print x86 in Intel syntax, as
/// this decoder does, and none for another architecture.
pub fn syntax_of(triple: &str) -> &'static [&'static str] {
    match triple.starts_with("x86_64") || triple.starts_with("i386") {
        true => &["--x86-asm-syntax=intel"],
        false => &[],
    }
}

/// The names `yaxpeax` and this decoder give the MIPS floating point
/// registers, by number: those of the o32 ABI. `llvm-objdump` prints
/// `$f0` and on.
const MIPS_FLOAT_REGISTERS: [&str; 32] = [
    "fv0", "fv0f", "fv1", "fv1f", "ft0", "ft0f", "ft1", "ft1f", "ft2", "ft2f", "ft3", "ft3f",
    "fa0", "fa0f", "fa1", "fa1f", "ft4", "ft4f", "ft5", "ft5f", "fs0", "fs0f", "fs1", "fs1f",
    "fs2", "fs2f", "fs3", "fs3f", "fs4", "fs4f", "fs5", "fs5f",
];

/// The MIPS general registers by number, as this decoder names them.
const MIPS_REGISTERS: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp",
    "ra",
];

/// The registers of n32 and n64 by number, with `fp` for `s8` as
/// [`folded`] writes it.
fn mips64_register(number: usize) -> &'static str {
    match hereticus::il::arch::mips64::REGISTERS[number] {
        "s8" => "fp",
        name => name,
    }
}

/// A number in either tool's spelling: hex or decimal, with a sign.
pub fn number(token: &str) -> Option<i128> {
    let (negative, digits) = match token.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, token),
    };
    let value = match digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
        Some(hex) => i128::from_str_radix(hex, 16).ok()?,
        None if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) => {
            digits.parse().ok()?
        }
        None => return None,
    };
    Some(if negative { -value } else { value })
}

/// Reduce one instruction to a form both tools agree on, wherever they only
/// spell the same encoding differently. Each rule names a spelling, not a
/// fault:
///
/// * A comment, after `@` or `//`, and a symbol in `<>` go.
/// * `.w` and `.n` only name the width of a T32 encoding.
/// * A branch target: this decoder prints the distance from the branch,
///   `$+0x54`, and `llvm-objdump` the address. `adrp` counts from the page.
/// * `#` before a constant, hex against decimal, and a 32-bit constant as
///   signed or not.
/// * The A32 names of `r9` to `r12`: `sb`, `sl`, `fp` and `ip`. MIPS
///   registers by number or by name, and `s8` for `fp`.
/// * Aliases of one encoding: `lsr r0, r1, #2` for `mov r0, r1, lsr 2`,
///   `movw` for `mov`, `adr` for `add rd, pc`, `stmia` for `stm`, `addw`
///   for `add`, `pop {r4}` for `ldr r4, [sp], #4`, `move` for `or` with
///   `zero`, `lo` and `hs` for `cc` and `cs`, and a destination written
///   once where it is also the first source, and the MIPS64 `dnegu` for a
///   `dsubu` from `zero`.
/// * A rotation or an extension by 0, which `llvm-objdump` leaves out.
/// * Where a VFP condition goes, `vmovgt.f64` or `vmov.f64gt`, and how a
///   float constant prints.
/// * `trap` for `udf #254`, the code 0 of a MIPS `teq` or `break`, spaces
///   inside braces and after a minus, and an offset of 0, `[pc, #0]`.
/// * `add r2, sp, r2` for `add r2, sp`, and AArch64 `orr w1, wzr, #2` for
///   `mov w1, #2`.
/// * Two names of one thing: `cpsr` and `apsr`, `bti` and its hint number,
///   and the constant `16, 20` that A32 rotates.
pub fn folded(isa: Isa, address: u64, mnemonic: &str, operands: &str) -> String {
    let mips64 = matches!(isa, Isa::Mips64 | Isa::Mips64Be | Isa::MipsN32 | Isa::MipsN32Be);
    let mips = mips64 || matches!(isa, Isa::Mips32 | Isa::Mips32Be | Isa::Mips16 | Isa::Mips16Be);
    let powerpc = matches!(isa, Isa::PowerPc | Isa::PowerPcLe | Isa::PowerPc64 | Isa::PowerPc64Le);
    let (mnemonic, operands) = match isa {
        Isa::X86_64 | Isa::X86 => x86_spelling(isa, mnemonic, operands),
        Isa::PowerPc | Isa::PowerPcLe | Isa::PowerPc64 | Isa::PowerPc64Le => {
            powerpc_spelling(mnemonic, operands)
        }
        Isa::RiscV32 | Isa::RiscV64 => riscv_spelling(mnemonic, operands),
        Isa::Arm32
        | Isa::Thumb2
        | Isa::Arm32Be8
        | Isa::Thumb2Be8
        | Isa::Arm32Be32
        | Isa::Thumb2Be32
        | Isa::Aarch64
        | Isa::Mips32
        | Isa::Mips32Be
        | Isa::Mips16
        | Isa::Mips16Be
        | Isa::Mips64
        | Isa::Mips64Be
        | Isa::MipsN32
        | Isa::MipsN32Be => (mnemonic.to_string(), operands.to_string()),
    };
    let mnemonic = mnemonic.as_str();
    let mut operands = operands;
    while let Some(start) = operands.find('<') {
        let end = operands[start..].find('>').map_or(operands.len(), |end| start + end + 1);
        operands.replace_range(start..end, "");
    }
    for comment in ["@", "//"] {
        if let Some(at) = operands.find(comment) {
            operands.truncate(at);
        }
    }
    let mut mnemonic = mnemonic.split_whitespace().next().unwrap_or_default().to_string();
    for width in [".w", ".n"] {
        if let Some(stem) = mnemonic.strip_suffix(width) {
            mnemonic = stem.to_string();
        }
    }
    if let Some(at) = operands.find("$+").or_else(|| operands.find("$-")) {
        let rest = &operands[at + 1..];
        let end = rest.find([',', ' ']).unwrap_or(rest.len());
        if let Some(distance) = number(&rest[..end].replace('+', "")) {
            let from = if mnemonic == "adrp" { address & !0xfff } else { address };
            operands
                .replace_range(at..at + 1 + end, &format!("{:#x}", i128::from(from) + distance));
        }
    }
    let operands = operands.replace('#', "");

    // Each operand, its words folded one by one.
    let word = |word: &str| -> String {
        if mips {
            // This decoder names a floating point register of MIPS64 by its
            // number, as `f12`.
            if mips64 && word.starts_with("$f") && word != "$fp" {
                return word[1..].to_string();
            }
            if let Some(number) = word.strip_prefix("$f").and_then(|n| n.parse::<usize>().ok()) {
                return MIPS_FLOAT_REGISTERS
                    .get(number)
                    .map_or(word.to_string(), |n| n.to_string());
            }
            if let Some(name) = word.strip_prefix('$') {
                return match name.parse::<usize>() {
                    Ok(number) if number < 32 && mips64 => mips64_register(number).to_string(),
                    Ok(number) if number < 32 => MIPS_REGISTERS[number].to_string(),
                    _ => name.to_string(),
                };
            }
            if word == "s8" {
                return "fp".to_string();
            }
        } else if powerpc {
            if let Some(number) = powerpc_register(word) {
                return number.to_string();
            }
        } else {
            match word {
                "sb" => return "r9".to_string(),
                "sl" => return "r10".to_string(),
                "fp" => return "r11".to_string(),
                "ip" => return "r12".to_string(),
                "-sb" => return "-r9".to_string(),
                "-sl" => return "-r10".to_string(),
                "-fp" => return "-r11".to_string(),
                "-ip" => return "-r12".to_string(),
                "cpsr" => return "apsr".to_string(),
                _ => {}
            }
        }
        if word.contains('.')
            && let Ok(value) = word.parse::<f64>()
        {
            return format!("{value:?}");
        }
        match number(word) {
            Some(value) if value >= 1 << 63 => (value - (1 << 64)).to_string(),
            Some(value) if isa != Isa::Aarch64 && (1 << 31..1 << 32).contains(&value) => {
                (value - (1 << 32)).to_string()
            }
            Some(value) => value.to_string(),
            None => word.to_lowercase(),
        }
    };
    let mut list: Vec<String> = operands
        .split(',')
        .map(|operand| {
            let mut out = String::new();
            let mut current = String::new();
            for c in operand.trim().chars() {
                let part_of_word = c.is_ascii_alphanumeric()
                    || matches!(c, '_' | '$' | '.')
                    || (matches!(c, '-' | '+')
                        && (current.is_empty() || current.ends_with(['e', 'E'])));
                if part_of_word {
                    current.push(c);
                } else {
                    out += &word(&core::mem::take(&mut current));
                    if !c.is_whitespace() {
                        out.push(c);
                    } else if !out.ends_with(' ') {
                        out.push(' ');
                    }
                }
            }
            out += &word(&current);
            out.trim().to_string()
        })
        .filter(|operand| !operand.is_empty())
        .collect();

    if isa == Isa::Aarch64 && list.first().is_some_and(|first| first.starts_with('w')) {
        for operand in &mut list {
            if let Some(value) = number(operand).filter(|v| (1 << 31..1 << 32).contains(v)) {
                *operand = (value - (1 << 32)).to_string();
            }
        }
    }
    for operand in &mut list {
        for extension in ["sxtw", "uxtw", "sxtx", "uxtx"] {
            *operand = operand.replace(&format!("{extension} 0]"), &format!("{extension}]"));
        }
    }
    for operand in &mut list {
        *operand = operand.replace("{ ", "{").replace(" }", "}").replace("- ", "-");
    }
    if mips {
        if matches!(mnemonic.as_str(), "teq" | "tne" | "tge" | "tgeu" | "tlt" | "tltu" | "break")
            && list.last().is_some_and(|l| l == "0")
        {
            list.pop();
        }
        if mnemonic == "move" {
            mnemonic = "or".to_string();
            list.push("zero".to_string());
        }
        if mnemonic == "dnegu" {
            mnemonic = "dsubu".to_string();
            list.insert(1, "zero".to_string());
        }
    } else if !powerpc {
        for (from, to) in [("cc", "lo"), ("cs", "hs")] {
            if mnemonic.len() > 4
                && let Some(stem) = mnemonic.strip_suffix(from)
            {
                mnemonic = format!("{stem}{to}");
            }
        }
        for (from, to) in
            [("stmia", "stm"), ("ldmia", "ldm"), ("subw", "sub"), ("addw", "add"), ("movw", "mov")]
        {
            if let Some(rest) = mnemonic.strip_prefix(from) {
                mnemonic = format!("{to}{rest}");
            }
        }
        if let Some(rest) = mnemonic.strip_prefix("adr") {
            mnemonic = format!("add{rest}");
            if list.len() == 2 {
                list.insert(1, "pc".to_string());
            }
        }
        // `vmovgt.f64` and `vmov.f64gt`: the condition goes before the
        // sizes.
        if let Some((stem, sizes)) = mnemonic.clone().split_once('.')
            && sizes.len() > 2
            && sizes[sizes.len() - 2..].bytes().all(|byte| byte.is_ascii_lowercase())
        {
            let (sizes, condition) = sizes.split_at(sizes.len() - 2);
            mnemonic = format!("{stem}{condition}.{sizes}");
        }
        // `udf 254` of T32 and `udf 65006` of A32 are the trap of LLVM.
        if mnemonic == "udf"
            && matches!(list.as_slice(), [value] if value == "254" || value == "65006")
        {
            mnemonic = "trap".to_string();
            list.clear();
        }
        if (mnemonic.starts_with("uxt") || mnemonic.starts_with("sxt"))
            && list.last().is_some_and(|last| last == "0" || last == "ror 0")
        {
            list.pop();
        }
        // `add r0, r1, 16, 20` names a constant of A32 as it is encoded: 16
        // rotated right by 20.
        if isa != Isa::Aarch64
            && !["bf", "ubf", "sbf", "ssat", "usat"].iter().any(|name| mnemonic.starts_with(name))
            && let [.., value, turn] = list.as_slice()
            && let (Some(value), Some(turn)) = (number(value), number(turn))
            && (0..256).contains(&value)
            && (0..32).contains(&turn)
        {
            let value = (value as u32).rotate_right(turn as u32) as i32;
            list.truncate(list.len() - 2);
            list.push(value.to_string());
        }
        // `movs r1, r0, rrx` is `rrxs r1, r0`.
        if let Some(rest) = mnemonic.strip_prefix("mov")
            && list.last().is_some_and(|last| last == "rrx")
        {
            mnemonic = format!("rrx{rest}");
            list.pop();
        }
        // T32 encodes `movs r1, r0` as `lsls r1, r0, 0`.
        if let Some(rest) = mnemonic.strip_prefix("lsl")
            && list.last().is_some_and(|last| last == "0")
        {
            mnemonic = format!("mov{rest}");
            list.pop();
        }
        // `hint 34` is `bti c`.
        if mnemonic == "hint" {
            let name = match list.first().map(String::as_str) {
                Some("5") => "sevl",
                Some("32") => "bti",
                Some("34") => "bti c",
                Some("36") => "bti j",
                Some("38") => "bti jc",
                _ => "hint",
            };
            if name != "hint" {
                return format!("{name} ");
            }
        }
        if mnemonic == "bti" {
            return format!("bti {} ", list.join(", ")).replace("  ", " ");
        }
        if isa == Isa::Aarch64 && mnemonic == "dup" {
            mnemonic = "mov".to_string();
        }
        for (from, to) in [
            ("fldmdbx", "vldmdb"),
            ("fldmiax", "vldmia"),
            ("fstmdbx", "vstmdb"),
            ("fstmiax", "vstmia"),
        ] {
            mnemonic = mnemonic.replace(from, to);
        }
        // `mov r0, r1, lsr 2` is `lsr r0, r1, 2`.
        if let Some(rest) = mnemonic.strip_prefix("mov")
            && list.len() == 3
            && let Some((shift, amount)) = list[2].clone().split_once(' ')
            && ["lsl", "lsr", "asr", "ror"].contains(&shift)
        {
            mnemonic = format!("{shift}{rest}");
            list[2] = amount.to_string();
        }
        // `ldr r4, [sp], 4` is `pop {r4}`, and `str lr, [sp, -4]!` is
        // `push {lr}`, with a condition or without.
        if list.len() == 3 && mnemonic.len() >= 3 {
            let (stem, condition) = mnemonic.split_at(3);
            let alias = match (stem, list[1].as_str(), list[2].as_str()) {
                ("ldr", "[sp]", "4") => Some("pop"),
                ("str", "[sp", "-4]!") => Some("push"),
                _ => None,
            };
            if let Some(alias) = alias {
                (mnemonic, list) =
                    (format!("{alias}{condition}"), vec![format!("{{{}}}", list[0])]);
            }
        }
        if list.len() >= 3 && list[0] == list[1] {
            list.remove(1);
        }
        // `add r2, sp, r2` is `add r2, sp`: the sum is the same either way.
        if list.len() == 3 && list[0] == list[2] && mnemonic.starts_with("add") {
            list.pop();
        }
        // AArch64 `mov w1, #2` is `orr w1, wzr, #2`.
        if mnemonic == "orr" && list.len() == 3 && matches!(list[1].as_str(), "wzr" | "xzr") {
            mnemonic = "mov".to_string();
            list.remove(1);
        }
    }
    format!("{mnemonic} {}", list.join(", ")).replace(", 0]", "]")
}

/// The x86 spellings in which `llvm-objdump` and this decoder differ, as
/// the one that `llvm-objdump` prints:
///
/// * a comment after `#`, as the address a `rip` operand names, or how a
///   shuffle moves the lanes;
/// * prefixes that it prints on their own line or names first, as `lock`;
/// * `movabs` for a `mov` of a 64-bit constant;
/// * no `notrack` or `bnd` before a jump, and no operands after a string
///   instruction with `rep`;
/// * a segment it names that the instruction uses anyway, as `cs:` before
///   a `nop` and `es:` before `[edi]`, and an index of `eiz`;
/// * a shift or a rotate by 1 with no count;
/// * `nop` for `xchg ax, ax`.
fn x86_spelling(isa: Isa, mnemonic: &str, operands: &str) -> (String, String) {
    let operands = operands.split('#').next().unwrap_or_default();
    let strings = ["stos", "scas", "lods", "movs", "cmps", "ins", "outs"];
    let is_string = |name: &str| name.len() > 3 && strings.contains(&&name[..name.len() - 1]);
    let (mut name, mut rest) = (mnemonic.trim(), operands.trim());
    let mut repeat = "";
    while X86_PREFIXES.contains(&name) && !rest.is_empty() {
        repeat = if name.starts_with("rep") { name } else { repeat };
        (name, rest) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        rest = rest.trim();
    }
    // `repe` is `rep` before a string instruction that compares, and a
    // repeat before any other instruction does nothing, or is `bnd`.
    if is_string(name) && !repeat.is_empty() {
        return (format!("{}_{name}", repeat.replace("repe", "rep")), String::new());
    }
    let (mut mnemonic, mut operands) = (name.to_string(), rest.to_string());
    if mnemonic == "movabs" {
        mnemonic = "mov".to_string();
    }
    if let Some(rest) = operands.strip_prefix("far") {
        mnemonic = if mnemonic == "ret" { "retf".to_string() } else { mnemonic };
        operands = rest.trim().to_string();
    }
    if mnemonic == "retfq" {
        mnemonic = "retf".to_string();
    }
    if mnemonic.starts_with("xlat") || (is_string(&mnemonic) && !operands.contains("xmm")) {
        return (mnemonic.replace("xlatb", "xlat"), String::new());
    }
    for (from, to) in [
        ("cs:", ""),
        ("es:", ""),
        ("ds:", ""),
        (" + eiz", ""),
        ("+eiz", ""),
        (" + riz", ""),
        ("fword ptr ", ""),
        (" {", "{"),
    ] {
        operands = operands.replace(from, to);
    }
    for scale in [1, 2, 4, 8] {
        for index in ["eiz", "riz"] {
            operands = operands.replace(&format!(" + {scale}*{index}"), "");
        }
    }
    if isa == Isa::X86_64 {
        operands = operands.replace("ss:", "");
    }
    let list: Vec<String> = operands.split(',').map(|operand| operand.trim().to_string()).collect();
    let shifts = ["shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr"];
    if shifts.contains(&mnemonic.as_str()) && list.len() == 2 && number(&list[1]) == Some(1) {
        operands = list[0].clone();
    }
    if mnemonic == "xchg" && (list == ["ax", "ax"] || list == ["rax", "rax"]) {
        return ("nop".to_string(), String::new());
    }
    // `xchg` swaps its operands, so their order says nothing.
    if mnemonic == "xchg" && list.len() == 2 {
        let mut sorted = list.clone();
        sorted.sort();
        operands = sorted.join(", ");
    }
    // The name of a `pclmulqdq` can hold its constant.
    for (name, constant) in [("lqlq", 0), ("hqlq", 1), ("lqhq", 16), ("hqhq", 17)] {
        if let Some(prefix) = mnemonic.strip_suffix(&format!("{name}dq"))
            && prefix.ends_with("pclmul")
        {
            return (format!("{prefix}qdq"), format!("{operands}, {constant}"));
        }
    }
    // The 16 bits that `ret` and `enter` name, which `llvm-objdump` prints
    // signed.
    if matches!(mnemonic.as_str(), "ret" | "retf" | "enter") {
        let list: Vec<String> = list
            .iter()
            .map(|operand| {
                number(operand)
                    .map_or(operand.clone(), |value| value.rem_euclid(1 << 16).to_string())
            })
            .collect();
        // The second constant of `enter` is a byte.
        let list: Vec<String> = match list.as_slice() {
            [size, depth] => {
                let depth = number(depth).unwrap_or_default().rem_euclid(1 << 8);
                vec![size.clone(), depth.to_string()]
            }
            _ => list,
        };
        return (mnemonic, list.join(", "));
    }
    if list.len() == 3 && list[2] == "xmm0" && mnemonic == "sha256rnds2" {
        operands = list[..2].join(", ");
    }
    // A constant of a byte or a halfword operation, which `llvm-objdump`
    // prints signed where its encoding extends it from a byte.
    let width = list.first().map_or(0, |first| {
        if first.starts_with("byte ptr") || BYTE_REGISTERS.contains(&first.as_str()) {
            8
        } else if first.starts_with("word ptr") || WORD_REGISTERS.contains(&first.as_str()) {
            16
        } else {
            0
        }
    });
    if width > 0
        && let Some((last, others)) = list.split_last()
        && !others.is_empty()
        && let Some(value) =
            number(last).filter(|value| (1 << (width - 1)..1 << width).contains(value))
    {
        operands = format!("{}, {}", others.join(", "), value - (1 << width));
    }
    if mnemonic.starts_with('f') {
        (mnemonic, operands) = x87_spelling(&mnemonic, &operands);
    }
    (mnemonic, operands.trim().to_string())
}

/// Whether `insn` is VSX work, which this decoder shows as its word and
/// `llvm-objdump` names, as `xsadddp`.
pub fn is_vsx_work(insn: &Insn) -> bool {
    use hereticus::il::arch::powerpc::{vsx::Vsx, vsx_of};
    vsx_of(insn) == Some(Vsx::Work)
}

/// The number of a PowerPC register as this decoder names it, `r3`,
/// `fr1`, `vr2`, `cr7` or `crb30`, which `llvm-objdump` prints alone.
fn powerpc_register(word: &str) -> Option<u32> {
    ["crb", "cr", "fr", "vr", "vs", "r"]
        .iter()
        .find_map(|prefix| word.strip_prefix(prefix))
        .filter(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|number| number.parse().ok())
}

/// The PowerPC spellings in which `llvm-objdump` and this decoder differ,
/// as the one that `llvm-objdump` prints:
///
/// * A branch on one bit of the condition register: `beq cr7, L` is
///   `bt 30, L`, and `bnelr` is `bclr 4, 2`. The bit is 4 times the field
///   plus 0 for less, 1 for greater, 2 for equal and 3 for overflow.
/// * `subi` and `subis` for `addi` and `addis` of the negated constant.
/// * `subf rD, rA, rB` for `sub rD, rB, rA`, and `subfc` for `subc`.
/// * `clrrwi`, `extlwi` and `srwi.` for the `rlwinm` they are, and
///   `srdi`, `rotldi` and `clrrdi` for `rldicl` and `rldicr`.
/// * `iselgt rD, rA, rB` for `isel rD, rA, rB, 1`, the bit of `cr0` it
///   names.
/// * `0(0)` for an offset from no base, which this decoder prints as `0`.
/// * `vmr vD, vA` for `vor vD, vA, vA`.
pub fn powerpc_spelling(mnemonic: &str, operands: &str) -> (String, String) {
    let mnemonic = mnemonic.trim();
    let operands = &operands.replace("(0)", "");
    let list: Vec<&str> =
        operands.split(',').map(str::trim).filter(|operand| !operand.is_empty()).collect();
    let (stem, hint) = match mnemonic.strip_suffix(['+', '-']) {
        Some(stem) => (stem, &mnemonic[stem.len()..]),
        None => (mnemonic, ""),
    };
    let tests: [(&str, u32, bool); 8] = [
        ("lt", 0, true),
        ("gt", 1, true),
        ("eq", 2, true),
        ("so", 3, true),
        ("ge", 0, false),
        ("le", 1, false),
        ("ne", 2, false),
        ("ns", 3, false),
    ];
    for (test, bit, set) in tests {
        let Some(rest) = stem.strip_prefix('b').and_then(|rest| rest.strip_prefix(test)) else {
            continue;
        };
        let field = list
            .first()
            .and_then(|first| first.strip_prefix("cr"))
            .and_then(|n| n.parse::<u32>().ok());
        let (field, others) = match field {
            Some(field) => (field, &list[1..]),
            None => (0, &list[..]),
        };
        let bit = (4 * field + bit).to_string();
        return match rest {
            "" => {
                let name = if set { "bt" } else { "bf" };
                let mut out = vec![bit];
                out.extend(others.iter().map(|other| other.to_string()));
                (format!("{name}{hint}"), out.join(", "))
            }
            "lr" => {
                let bo = if set { "12" } else { "4" };
                (format!("bclr{hint}"), format!("{bo}, {bit}"))
            }
            _ => break,
        };
    }
    let negated = |value: &str| match value.strip_prefix('-') {
        Some(positive) => positive.to_string(),
        None => format!("-{value}"),
    };
    let shift = |value: &str| number(value).unwrap_or_default();
    match (mnemonic, list.as_slice()) {
        ("subi", [dest, source, value]) => {
            ("addi".to_string(), format!("{dest}, {source}, {}", negated(value)))
        }
        ("subis", [dest, source, value]) => {
            ("addis".to_string(), format!("{dest}, {source}, {}", negated(value)))
        }
        ("subf" | "subf." | "subfc" | "subfc.", [dest, subtracted, from]) => {
            (mnemonic.replacen("subf", "sub", 1), format!("{dest}, {from}, {subtracted}"))
        }
        ("clrrwi" | "clrrwi.", [dest, source, bits]) => {
            let record = mnemonic.strip_prefix("clrrwi").unwrap_or_default();
            (format!("rlwinm{record}"), format!("{dest}, {source}, 0, 0, {}", 31 - shift(bits)))
        }
        ("srwi.", [dest, source, bits]) => {
            let bits = shift(bits);
            ("rlwinm.".to_string(), format!("{dest}, {source}, {}, {bits}, 31", 32 - bits))
        }
        ("srdi" | "srdi.", [dest, source, bits]) => {
            let record = mnemonic.strip_prefix("srdi").unwrap_or_default();
            let bits = shift(bits);
            (format!("rldicl{record}"), format!("{dest}, {source}, {}, {bits}", 64 - bits))
        }
        ("vmr", [dest, source]) => ("vor".to_string(), format!("{dest}, {source}, {source}")),
        // A VSX move of a floating point register, which is a VSX register
        // from 0 to 31.
        ("mffprd" | "mffprwz" | "mtfprd" | "mtfprwa" | "mtfprwz", _) => {
            (mnemonic.replacen("fpr", "vsr", 1), operands.to_string())
        }
        ("rotldi", [dest, source, bits]) => {
            ("rldicl".to_string(), format!("{dest}, {source}, {}, 0", shift(bits)))
        }
        ("clrrdi", [dest, source, bits]) => {
            ("rldicr".to_string(), format!("{dest}, {source}, 0, {}", 63 - shift(bits)))
        }
        (name, [dest, left, right]) if name.starts_with("isel") && name.len() > 4 => {
            let bit = ["lt", "gt", "eq", "un"].iter().position(|test| name[4..] == **test);
            match bit {
                Some(bit) => ("isel".to_string(), format!("{dest}, {left}, {right}, {bit}")),
                None => (mnemonic.to_string(), operands.to_string()),
            }
        }
        ("extlwi", [dest, source, length, start]) => (
            "rlwinm".to_string(),
            format!("{dest}, {source}, {}, 0, {}", shift(start), shift(length) - 1),
        ),
        _ => (mnemonic.to_string(), operands.to_string()),
    }
}

/// The prefixes of x86 that one of the two prints as a word before the
/// instruction.
pub const X86_PREFIXES: [&str; 13] = [
    "notrack",
    "bnd",
    "addr32",
    "data16",
    "data64",
    "hint-taken",
    "hint-not-taken",
    "rep",
    "repe",
    "repne",
    "xacquire",
    "xrelease",
    "lock",
];

/// The 16-bit registers of x86.
const WORD_REGISTERS: [&str; 16] = [
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w",
    "r14w", "r15w",
];

/// The 8-bit registers of x86.
const BYTE_REGISTERS: [&str; 20] = [
    "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh", "spl", "bpl", "sil", "dil", "r8b", "r9b",
    "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];

/// An x87 instruction as `llvm-objdump` spells it: with no `st` operand
/// that the instruction implies, and `st(1), st` where it names none.
fn x87_spelling(mnemonic: &str, operands: &str) -> (String, String) {
    let mnemonic = match mnemonic {
        "fucomip" => "fucompi",
        "fcomip" => "fcompi",
        "fwait" => "wait",
        other => other,
    };
    let mut list: Vec<&str> =
        operands.split(',').map(str::trim).filter(|operand| !operand.is_empty()).collect();
    let compares = mnemonic.starts_with("fcom") || mnemonic.starts_with("fucom");
    // `st` first, as in `fld st, qword ptr [eax]` and `fxch st, st(2)`.
    let compares_flags = compares && mnemonic.ends_with('i');
    if list.len() == 2 && list[0] == "st" && !compares_flags {
        list.remove(0);
    }
    // `st` last, as in `fst qword ptr [esp]` and `fstp st(1), st`.
    let stores = ["fst", "fist", "fbst"].iter().any(|stem| mnemonic.starts_with(stem));
    if list.len() == 2 && list[1] == "st" && stores {
        list.pop();
    }
    let operands = match (mnemonic, list.is_empty()) {
        ("fxch", true) => "st(1)".to_string(),
        (name, true) if name.ends_with('p') && name.len() > 3 && !name.starts_with("fcom") => {
            "st(1), st".to_string()
        }
        _ => list.join(", "),
    };
    (mnemonic.to_string(), operands)
}

/// A RISC-V instruction in one spelling. An `addi` that adds a lower part
/// of 0 to an address stays one here, and `llvm-objdump`, which reads each
/// instruction alone, prints it as `mv`.
fn riscv_spelling(mnemonic: &str, operands: &str) -> (String, String) {
    match (mnemonic, operands.strip_suffix(", 0x0")) {
        ("addi", Some(registers)) => ("mv".to_string(), registers.to_string()),
        _ => (mnemonic.to_string(), operands.to_string()),
    }
}
