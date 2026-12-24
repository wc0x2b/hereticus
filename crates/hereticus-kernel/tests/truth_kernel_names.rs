//! Check the names read from shipped kernels against the symbols of their
//! builds.
//!
//! `fixtures/kernels.py` downloads the kernels, about 2.2 GB, and says how
//! each folder is laid out. `just quick-test` skips this file. A kernel that
//! is not in ~/.cache is left out with a message.
//!
//! A name is right where the symbols hold it at the same address. The table
//! that each test prints also counts the functions that a reader missed.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use hereticus_kernel::ByteOrder::{self, Big, Little};
use hereticus_kernel::Width::{self, Bits32, Bits64};
use hereticus_kernel::{FindError, Layout, Position, Symbol, Table, exports, kallsyms};

/// Whether a kernel was built with `CONFIG_KALLSYMS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kallsyms {
    Present,
    Absent,
}

/// Which addresses of the symbols are the addresses of the image too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trusted {
    All,
    /// The addresses of code. OpenWrt links the kernel with symbols apart
    /// from the one it ships, and on ARM the data of the two is 12 MiB apart.
    Code,
}

/// One kernel of `fixtures/kernels.py`.
struct Kernel {
    name: &'static str,
    layout: Layout,
    kallsyms: Kallsyms,
    trusted: Trusted,
}

const fn kernel(name: &'static str, width: Width, order: ByteOrder) -> Kernel {
    let layout = Layout { width, order };
    Kernel { name, layout, kallsyms: Kallsyms::Present, trusted: Trusted::All }
}

const fn openwrt(name: &'static str, width: Width, order: ByteOrder) -> Kernel {
    let layout = Layout { width, order };
    Kernel { name, layout, kallsyms: Kallsyms::Absent, trusted: Trusted::Code }
}

const KERNELS: &[Kernel] = &[
    // An address for each name.
    kernel("x86-64-2.6.26", Bits64, Little),
    kernel("x86-3.2.78", Bits32, Little),
    kernel("mips32-be-3.16.56", Bits32, Big),
    kernel("powerpc-3.16.56", Bits32, Big),
    kernel("powerpc64-3.16.56", Bits64, Big),
    kernel("aarch64-4.4.0", Bits64, Little),
    kernel("x86-64-4.1.12", Bits64, Little),
    kernel("x86-4.2.8", Bits32, Little),
    kernel("arm32-4.4.26", Bits32, Little),
    // An offset from `kallsyms_relative_base`, from Linux 4.6 on.
    kernel("arm32-4.9.88", Bits32, Little),
    kernel("mips32-4.19.118", Bits32, Little),
    kernel("aarch64-5.10.180", Bits64, Little),
    kernel("x86-64-6.1.175", Bits64, Little),
    kernel("powerpc-4.12.6", Bits32, Big),
    kernel("x86-64-4.12.14", Bits64, Little),
    kernel("arm32-4.14.34", Bits32, Little),
    kernel("x86-4.15.17", Bits32, Little),
    kernel("powerpc64-le-4.15.17", Bits64, Little),
    kernel("powerpc64-5.2.17", Bits64, Big),
    kernel("aarch64-5.4.0", Bits64, Little),
    // Built by clang, with link-time optimization.
    kernel("aarch64-5.10-android12", Bits64, Little),
    kernel("aarch64-5.15-android13", Bits64, Little),
    // An order of the names between the markers and the tokens, in Linux 6.2
    // and 6.3.
    kernel("x86-64-6.2.0", Bits64, Little),
    kernel("arm32-6.2.0", Bits32, Little),
    kernel("aarch64-6.3.0", Bits64, Little),
    // The offsets after the names, from Linux 6.4 on.
    kernel("aarch64-6.6.142", Bits64, Little),
    kernel("powerpc64-le-6.12.123", Bits64, Little),
    // An offset from its own entry, with no base in the image, in Linux 7.3.
    kernel("arm32-7.3.11", Bits32, Little),
    kernel("x86-64-7.3.6", Bits64, Little),
    kernel("x86-7.3.10", Bits32, Little),
    kernel("x86-64-7.3.9-clang", Bits64, Little),
    openwrt("openwrt-arm32-5.4.238", Bits32, Little),
    openwrt("openwrt-arm32-5.15.167", Bits32, Little),
    openwrt("openwrt-mips32-be-5.10.146", Bits32, Big),
    openwrt("openwrt-mips32-be-5.15.167", Bits32, Big),
    openwrt("openwrt-mips32-5.15.167", Bits32, Little),
    openwrt("openwrt-arm32-be-6.6.73", Bits32, Big),
    openwrt("openwrt-powerpc-6.6.73", Bits32, Big),
    openwrt("openwrt-aarch64-6.6.73", Bits64, Little),
    openwrt("openwrt-x86-64-6.6.73", Bits64, Little),
];

/// The symbols a kernel was built with.
#[derive(Debug)]
struct Truth {
    /// Each address and letter that a name has.
    symbols: HashMap<String, Vec<(u64, char)>>,
    /// The address of the first byte of the image.
    base: u64,
    text: u64,
    width: Width,
}

impl Truth {
    /// Read a `System.map`: an address, a letter and a name on each line.
    fn read(map: &str, base: u64, width: Width) -> Self {
        let mut symbols: HashMap<String, Vec<(u64, char)>> = HashMap::new();
        for line in map.lines() {
            // A symbol that is not defined has no address.
            let [address, letter, name] = line.split_whitespace().collect::<Vec<_>>()[..] else {
                continue;
            };
            let Ok(address) = u64::from_str_radix(address, 16) else { continue };
            let letter = letter.chars().next().expect("a word is not empty");
            symbols.entry(name.to_string()).or_default().push((address, letter));
        }
        let text = symbols.get("_text").map_or(base, |found| found[0].0);
        Self { symbols, base, text, width }
    }

    /// The address that `position` stands for.
    fn address(&self, position: Position) -> u64 {
        let address = match position {
            Position::Address(address) => address,
            Position::AfterText(distance) => self.text.wrapping_add(distance),
            Position::InImage(offset) => self.base.wrapping_add(offset),
        };
        match self.width {
            Bits32 => address & u64::from(u32::MAX),
            Bits64 => address,
        }
    }

    fn of_name(&self, name: &str) -> &[(u64, char)] {
        self.symbols.get(name).map_or(&[], Vec::as_slice)
    }

    fn holds(&self, name: &str, address: u64) -> bool {
        self.of_name(name).iter().any(|&(at, _)| at == address)
    }

    fn is_code(&self, name: &str) -> bool {
        self.of_name(name).iter().any(|&(_, letter)| is_code(letter))
    }

    /// Report whether the truth can say where `name` is.
    fn can_check(&self, name: &str, trusted: Trusted) -> bool {
        if self.of_name(name).is_empty() {
            // Older kernels drop the local labels from `System.map` with the
            // pattern ` .L`, whose dot matches any letter, so `bLength_show`
            // is dropped too.
            // Android drops the entries of the jump table that clang makes for
            // control-flow integrity.
            return name.chars().nth(1) != Some('L') && !name.ends_with(".cfi_jt");
        }
        trusted == Trusted::All || self.is_code(name)
    }

    /// Every symbol of code.
    fn code(&self) -> Vec<&str> {
        self.symbols.keys().map(String::as_str).filter(|name| self.is_code(name)).collect()
    }

    /// The names of code that `EXPORT_SYMBOL` made an entry for.
    /// The ELFv1 ABI of PowerPC names the descriptor of a function `start`,
    /// which is data, and its code `.start`.
    fn exported_code(&self) -> Vec<&str> {
        self.symbols
            .keys()
            .filter_map(|name| name.strip_prefix("__ksymtab_"))
            .filter(|name| self.is_code(name) || self.is_code(&format!(".{name}")))
            .collect()
    }
}

/// Report whether `letter` of `nm` stands for code, as a weak symbol mostly
/// does.
fn is_code(letter: char) -> bool {
    matches!(letter, 't' | 'T' | 'w' | 'W')
}

/// How the names of a table agree with the truth.
#[derive(Debug, Default, PartialEq, Eq)]
struct Score {
    found: usize,
    right: usize,
    /// The truth has another address for the name, or no such name.
    wrong: Vec<String>,
    /// Names that the truth cannot check: see [`Truth::can_check`].
    unchecked: usize,
    /// Of the names that were wanted, those not found.
    missed: usize,
}

fn score(table: &[Symbol], truth: &Truth, trusted: Trusted, wanted: &[&str]) -> Score {
    let mut score = Score { found: table.len(), ..Score::default() };
    for symbol in table {
        let address = truth.address(symbol.position);
        if truth.holds(&symbol.name, address) {
            score.right += 1;
        } else if truth.can_check(&symbol.name, trusted) {
            score.wrong.push(format!("{} at {address:#x}", symbol.name));
        } else {
            score.unchecked += 1;
        }
    }
    let names: HashSet<&str> = table.iter().map(|symbol| symbol.name.as_str()).collect();
    score.missed = wanted.iter().filter(|name| !names.contains(*name)).count();
    score
}

/// The image and the truth of one kernel, or `None` where it was not
/// downloaded.
fn load(kernel: &Kernel) -> Option<(Vec<u8>, Truth)> {
    let home = std::env::var_os("HOME")?;
    let folder = PathBuf::from(home).join(".cache/hereticus-kernels").join(kernel.name);
    let map = std::fs::read(folder.join("System.map")).ok()?;
    let base = std::fs::read_to_string(folder.join("base")).ok()?;
    let base = u64::from_str_radix(base.trim().trim_start_matches("0x"), 16).expect("an address");
    let image = std::fs::read(folder.join("image.bin")).ok()?;
    Some((image, Truth::read(&String::from_utf8_lossy(&map), base, kernel.layout.width)))
}

/// The number of names that the kernel itself says it holds, where the
/// symbols say where that number is.
fn count_in_image(image: &[u8], truth: &Truth, layout: Layout) -> Option<usize> {
    let &(address, _) = truth.of_name("kallsyms_num_syms").first()?;
    let at = usize::try_from(address.checked_sub(truth.base)?).ok()?;
    let word_at = |at: usize| -> Option<u32> {
        let bytes = image.get(at..at + 4)?.try_into().ok()?;
        Some(match layout.order {
            Little => u32::from_le_bytes(bytes),
            Big => u32::from_be_bytes(bytes),
        })
    };
    // Older kernels store the count as wide as a pointer, so a big-endian
    // one of 64 bits has it in the second word.
    match (word_at(at)?, layout) {
        (0, Layout { width: Bits64, order: Big }) => word_at(at + 4),
        (count, _) => Some(count),
    }
    .map(|count| count as usize)
}

/// What a reader found, and how it scored, for a test to judge.
struct Outcome<'a> {
    kernel: &'a Kernel,
    image: &'a [u8],
    truth: &'a Truth,
    error: Option<FindError>,
    score: Score,
}

/// One table that a kernel can hold, and how to judge its reader.
struct Check {
    title: &'static str,
    find: fn(&[u8], Layout) -> Result<Table, FindError>,
    wanted: fn(&Truth) -> Vec<&str>,
    problem: fn(&Outcome<'_>) -> Option<String>,
}

impl Check {
    /// Read each kernel, print the scores, and fail where one has a problem.
    fn run(&self) {
        let mut problems = Vec::new();
        println!("{}", self.title);
        println!(
            "{:28} {:>7} {:>7} {:>7} {:>9} {:>7} {:>7}",
            "kernel", "found", "right", "wrong", "unchecked", "missed", "time"
        );
        for kernel in KERNELS {
            let Some((image, truth)) = load(kernel) else {
                println!("{:28} skipped: run `python3 fixtures/kernels.py` first", kernel.name);
                continue;
            };
            let started = Instant::now();
            let found = (self.find)(&image, kernel.layout);
            let took = started.elapsed();
            let symbols = found.as_ref().map_or(&[][..], |table| &table.symbols);
            let score = score(symbols, &truth, kernel.trusted, &(self.wanted)(&truth));
            let outcome =
                Outcome { kernel, image: &image, truth: &truth, error: found.err(), score };
            println!("{}", row(&outcome, took));
            problems.extend(
                wrong_names(&outcome.score)
                    .into_iter()
                    .chain((self.problem)(&outcome))
                    .map(|problem| format!("{}: {problem}", kernel.name)),
            );
        }
        assert!(problems.is_empty(), "{}:\n{}", self.title, problems.join("\n"));
    }
}

fn row(outcome: &Outcome<'_>, took: Duration) -> String {
    let score = &outcome.score;
    let mut row = format!(
        "{:28} {:7} {:7} {:7} {:9} {:7} {:6.2}s",
        outcome.kernel.name,
        score.found,
        score.right,
        score.wrong.len(),
        score.unchecked,
        score.missed,
        took.as_secs_f64()
    );
    if let Some(error) = outcome.error {
        let _ = write!(row, "  {error}");
    }
    row
}

/// The first wrong names of `score`, or `None` where all are right.
fn wrong_names(score: &Score) -> Option<String> {
    let first = &score.wrong[..score.wrong.len().min(3)];
    (!first.is_empty()).then(|| format!("{} wrong, as {}", score.wrong.len(), first.join(", ")))
}

/// Why the kallsyms that were found are not those of the kernel.
fn kallsyms_problem(outcome: &Outcome<'_>) -> Option<String> {
    let found = outcome.score.found;
    match (outcome.kernel.kallsyms, outcome.error) {
        (Kallsyms::Absent, Some(FindError::Absent)) => None,
        (Kallsyms::Absent, None) => Some(format!("has no kallsyms, but gave {found} names")),
        (_, Some(error)) => Some(error.to_string()),
        (Kallsyms::Present, None) => {
            let count = count_in_image(outcome.image, outcome.truth, outcome.kernel.layout);
            count
                .filter(|&count| count != found)
                .map(|count| format!("{found} names, but the kernel says {count}"))
        }
    }
}

fn exports_problem(outcome: &Outcome<'_>) -> Option<String> {
    let missed = outcome.score.missed;
    outcome
        .error
        .map(|error| error.to_string())
        .or_else(|| (missed > 0).then(|| format!("{missed} exported functions missed")))
}

#[test]
fn kallsyms_agree_with_the_symbols() {
    Check {
        title: "kallsyms",
        find: kallsyms::find,
        wanted: Truth::code,
        problem: kallsyms_problem,
    }
    .run();
}

#[test]
fn exports_agree_with_the_symbols() {
    Check {
        title: "exports",
        find: exports::find,
        wanted: Truth::exported_code,
        problem: exports_problem,
    }
    .run();
}

const MAP: &str = "\
0000000000000100 D per_cpu
ffffffff81000000 T _text
ffffffff81000010 T start
ffffffff81000020 t helper
ffffffff81000040 t helper
ffffffff82000000 D table
ffffffff82000100 R __ksymtab_start
ffffffff82000110 R __ksymtab_table
";

fn symbol(position: Position, name: &str) -> Symbol {
    Symbol { position, letter: None, name: name.to_string() }
}

#[test]
fn each_position_gives_the_address_of_the_symbol() {
    let truth = Truth::read(MAP, 0xffff_ffff_8000_0000, Bits64);
    let table = [
        symbol(Position::Address(0xffff_ffff_8100_0010), "start"),
        symbol(Position::AfterText(0x20), "helper"),
        symbol(Position::InImage(0x100_0040), "helper"),
        // A distance to a variable of each CPU wraps past the top.
        symbol(Position::InImage(0x8000_0100), "per_cpu"),
    ];
    let score = score(&table, &truth, Trusted::All, &truth.code());
    assert_eq!((score.right, score.missed), (4, 1), "all but _text: {score:?}");
    assert!(score.wrong.is_empty(), "{score:?}");
}

#[test]
fn another_address_or_name_is_wrong() {
    let truth = Truth::read(MAP, 0xffff_ffff_8100_0000, Bits64);
    let table = [
        symbol(Position::AfterText(0x11), "start"),
        symbol(Position::AfterText(0x10), "helper"),
        symbol(Position::AfterText(0), "absent"),
        symbol(Position::AfterText(0), "table"),
    ];
    let all = score(&table, &truth, Trusted::All, &truth.exported_code());
    assert_eq!((all.found, all.right, all.wrong.len(), all.missed), (4, 0, 4, 0));
    let code = score(&table, &truth, Trusted::Code, &[]);
    assert_eq!((code.wrong.len(), code.unchecked), (3, 1), "data is not checked");
}

#[test]
fn a_name_that_the_map_drops_is_not_checked() {
    let truth = Truth::read(MAP, 0, Bits64);
    let table = ["bLength_show", "start.cfi_jt"].map(|name| symbol(Position::Address(8), name));
    let score = score(&table, &truth, Trusted::All, &[]);
    assert_eq!((score.wrong.len(), score.unchecked), (0, 2));
}

#[test]
fn only_exported_code_is_wanted() {
    let truth = Truth::read(MAP, 0, Bits64);
    assert_eq!(truth.exported_code(), ["start"]);
    let descriptor = Truth::read("10 D f\n20 T .f\n30 R __ksymtab_f\n", 0, Bits64);
    assert_eq!(descriptor.exported_code(), ["f"]);
    assert_eq!(score(&[], &truth, Trusted::All, &truth.exported_code()).missed, 1);
}

#[test]
fn an_address_of_32_bits_wraps_at_32_bits() {
    let truth = Truth::read("c0008000 T _text\n00000010 A low\n", 0xc000_8000, Bits32);
    assert_eq!(truth.address(Position::InImage(0x3fff_8010)), 0x10);
}

#[test]
fn the_count_of_the_image_is_read_in_its_width() {
    let map = "1000 T _text\n1008 R kallsyms_num_syms\n";
    let count = |width, order, bytes: [u8; 8]| {
        let image = [[0; 8], bytes].concat();
        count_in_image(&image, &Truth::read(map, 0x1000, width), Layout { width, order })
    };
    assert_eq!(count(Bits64, Little, [5, 1, 0, 0, 0, 0, 0, 0]), Some(0x105));
    assert_eq!(count(Bits64, Big, [0, 0, 0, 0, 0, 0, 1, 5]), Some(0x105), "as wide as a pointer");
    assert_eq!(count(Bits64, Big, [0, 0, 1, 5, 9, 9, 9, 9]), Some(0x105), "four bytes");
    assert_eq!(count(Bits32, Big, [0, 0, 1, 5, 0, 0, 0, 0]), Some(0x105));
}
