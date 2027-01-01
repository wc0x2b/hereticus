//! Command line front end for `hereticus`.
//!
//! The library holds the analysis. This binary reads arguments, prints
//! results, and chooses an exit status.

mod bases;
mod cache;
mod callees;
mod excerpt;
mod formats;
mod functions;
mod html;
mod ioctls;
mod marks;
mod project;
mod reach;
mod reaches;
mod syscalls;
mod tui;
mod xrefs;
mod xrefs_from;

/// The allocator of musl, the default target, serves the threads of the
/// matcher one at a time. Measured with this one in its place, the CLI on
/// two OpenWrt kernels took 30.0 seconds, not 34.8; the kernel test of
/// `tests/truth_kernels.rs` 68 seconds, not 9.6 minutes; and `--ubuntu` of
/// the research bench 81 seconds, not 27 minutes.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use core::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cache::FileBytes;
use clap::{Parser, ValueEnum};
use console::Term;
use excerpt::SetName;
use hereticus::address::Contents;
use hereticus::dyld_cache::SharedCache;
use hereticus::matching::{
    Changed, Confidence, Diff, DiffLine, EditKind, EditKinds, Edits, Evidence, Match, NearMiss,
    Options, PairedLabels, Phase, Progress, UseNames, View, diff_reporting, instruction_diff_in,
    line_places,
};
use hereticus::obj::{Binary, Isa};
use hereticus::raw::check_base;
use hereticus::reach::Depth;
use hereticus_project::{
    ArchName, DataRegions, Feature, Hidden, PartName, Retouched, SliceName, Sort,
};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use marks::{MARK_SIGN, Marks, Side, marked};
use project::Project;
use tabled::settings::object::{Columns, Rows};
use tabled::settings::style::HorizontalLine;
use tabled::settings::{Alignment, Color, Style};
use tabled::{Table, Tabled};

/// Compare two binaries and report the functions that changed.
#[derive(Parser, Clone, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// The earlier binary, or the one binary that `--functions`, `--at`,
    /// `--xrefs`, `--xrefs-from`, `--callees`, `--reaches`, `--syscalls` or
    /// `--ioctls` reads.
    #[arg(required_unless_present = "open")]
    before: Option<PathBuf>,

    /// The later binary.
    #[arg(required_unless_present_any = ["functions", "at", "xrefs", "xrefs_from", "callees", "reaches", "syscalls", "ioctls", "find_base", "list_images", "open"])]
    after: Option<PathBuf>,

    /// Report every function, not only the ones that changed.
    #[arg(short, long)]
    all: bool,

    /// Show the instruction-level diff of one function, then stop.
    ///
    /// Give a name, or `sub_<hex>` for a function the binary did not name. The
    /// function is looked up in the earlier binary and diffed against whatever
    /// it was matched to in the later one.
    #[arg(long, value_name = "FUNCTION", conflicts_with = "diff_all")]
    diff: Option<String>,

    /// Show the instruction-level diff of every changed function, then stop.
    ///
    /// The functions are the ones the report would list, in its order, and
    /// `--all`, `--show-retouched`, `--show-data` and `--sort` choose them as
    /// they do there. Both binaries are read once, which `--diff` for each
    /// function in turn would repeat.
    #[arg(long)]
    diff_all: bool,

    /// Browse the report in the terminal, and change its order, its filters
    /// and the diff it shows without a second run.
    #[arg(long, conflicts_with_all = ["diff", "diff_all", "format", "exit_code"])]
    tui: bool,

    /// Save the comparison as a project, then report as asked.
    ///
    /// The project holds the result of the match, so `--open` reports at once
    /// with no second match. With `--tui`, a save in the browser offers this
    /// path. With `--open`, it copies the project, with its marks.
    #[arg(long, value_name = "PROJECT", conflicts_with = "functions")]
    save: Option<PathBuf>,

    /// Open a project that `--save` or `--tui` saved, in place of two
    /// binaries.
    ///
    /// The project names the two binaries and holds the result of their
    /// match, so the report comes at once. Each other flag acts as it does
    /// on two binaries, and `--tui` opens the browser as it was saved.
    #[arg(
        long,
        value_name = "PROJECT",
        conflicts_with_all = [
            "before", "after", "functions", "xrefs", "syscalls", "ioctls", "raw", "base", "unpack", "arch", "slice",
            "image", "threshold", "ignore_names",
        ]
    )]
    open: Option<PathBuf>,

    /// List the functions of one binary, then stop.
    ///
    /// Each line gives the address, the size, the instruction set and whether
    /// the function holds code or data. With `--format json`, another tool,
    /// such as a Ghidra script, can make a function at each address.
    #[arg(
        long,
        conflicts_with_all = ["after", "diff", "diff_all", "tui", "exit_code"]
    )]
    functions: bool,

    /// Show the code of one binary from an address or a function on, then
    /// stop.
    ///
    /// Give an address, as `0x1f40`, a name, or `sub_<hex>`. The address can
    /// be in the middle of a function, or in code that the scan put in no
    /// function. The code goes to the end of the function that holds the
    /// address. Where none does, it goes to the first return, the next
    /// function or 1024 bytes, whichever is first. `--view` chooses
    /// assembly, IL or high IL.
    #[arg(
        long,
        value_name = "PLACE",
        conflicts_with_all = [
            "after", "diff", "diff_all", "tui", "functions", "xrefs", "syscalls", "ioctls", "find_base", "save", "open",
            "exit_code",
        ]
    )]
    at: Option<String>,

    /// How many bytes of code `--at` shows, in decimal or in hex with `0x`.
    #[arg(long, value_name = "BYTES", value_parser = parse_length, requires = "at")]
    length: Option<u64>,

    /// The instruction set that `--at` reads the code in, on ARM and MIPS.
    ///
    /// Without this flag, code is read in the set of the function that
    /// holds it, or of the function before it. An odd address asks for the
    /// compact set, as a pointer to a Thumb-2 function does.
    #[arg(long, value_enum, requires = "at")]
    set: Option<SetName>,

    /// List each reference in one binary to an address or a function, then
    /// stop.
    ///
    /// Give an address, as `0x1040`, a name, or `sub_<hex>` for a function
    /// the binary did not name. Each row gives where the reference is, its
    /// kind and the function that holds it. A `call`, a `jump` or a `branch`
    /// goes to the address, an `address` is code that forms or loads it, and
    /// a `pointer` is a word of data that holds it. A reference to a
    /// function is one to its first instruction.
    #[arg(
        long,
        value_name = "ADDRESS|FUNCTION",
        conflicts_with_all = [
            "after", "diff", "diff_all", "tui", "functions", "find_base", "save", "exit_code",
        ],
        group = "listed_calls"
    )]
    xrefs: Option<String>,

    /// List everything that one function of a binary refers to, then stop.
    ///
    /// Give a name, `sub_<hex>` for a function the binary did not name, or
    /// an address in the function. The list holds the calls that `--callees`
    /// gives, and each `address` of a text, a variable or a function that
    /// the code forms, reads or writes. Jumps inside the function are not
    /// listed.
    #[arg(
        long,
        value_name = "ADDRESS|FUNCTION",
        conflicts_with_all = [
            "after", "diff", "diff_all", "tui", "functions", "at", "xrefs", "callees", "syscalls",
            "ioctls", "find_base", "list_images", "save", "open", "exit_code",
        ]
    )]
    xrefs_from: Option<String>,

    /// List each call that one function of a binary makes, then stop.
    ///
    /// Give a name, `sub_<hex>` for a function the binary did not name, or
    /// an address in the function. Each row gives where the call is, its
    /// kind, and the address and the name of the function that it reaches. A
    /// `jump` or a `branch` is a tail call. A function of another library has
    /// a name and no address. A call through a pointer is not listed where
    /// the code does not show what the pointer holds.
    #[arg(
        long,
        value_name = "ADDRESS|FUNCTION",
        conflicts_with_all = [
            "after", "diff", "diff_all", "tui", "functions", "at", "xrefs", "syscalls", "ioctls",
            "find_base", "list_images", "save", "open", "exit_code",
        ],
        group = "listed_calls"
    )]
    callees: Option<String>,

    /// Report whether untrusted input can reach one function, then stop.
    ///
    /// Give a name, `sub_<hex>` for a function the binary did not name, or an
    /// address in the function, or the address of data. A route starts at the
    /// syscall and `ioctl` handlers of a kernel, the exported functions of any
    /// other binary, or the functions that `--from` names. It follows the calls
    /// that the code shows, and the function pointers of a struct whose base
    /// reached code forms. Each step says whether it is a
    /// `call` or a `struct`. A function that a struct holds but that no route
    /// reaches is `possible`, because the init code can reach it. A
    /// kernel must not be compressed.
    #[arg(
        long,
        value_name = "ADDRESS|FUNCTION",
        conflicts_with_all = [
            "after", "diff", "diff_all", "tui", "functions", "at", "xrefs", "xrefs_from",
            "callees", "syscalls", "ioctls", "find_base", "list_images", "save", "open",
            "exit_code",
        ]
    )]
    reaches: Option<String>,

    /// The entry points that `--reaches` starts a route from.
    ///
    /// Give names, `sub_<hex>` for functions the binary did not name, or
    /// addresses in them, apart with a comma. Without this, a kernel uses its
    /// syscall and `ioctl` handlers, and any other binary uses the functions
    /// that it exports.
    #[arg(long, value_name = "ADDRESS|FUNCTION", value_delimiter = ',', requires = "reaches")]
    from: Vec<String>,

    /// How many levels `--xrefs` or `--callees` follows, or `all`.
    ///
    /// With 2, `--xrefs` also lists the references to each function that
    /// calls the place, and `--callees` the calls of each function that it
    /// lists. The result is a tree. What follows a function shows once.
    /// `--xrefs` does not follow a `pointer`, or an `address` of a function.
    #[arg(
        long,
        value_name = "LEVELS",
        value_parser = parse_depth,
        default_value = "1",
        requires = "listed_calls"
    )]
    depth: Depth,

    /// List the syscall tables of a Linux kernel, then stop.
    ///
    /// The kernel needs no symbols. Each row gives the number and the name of
    /// a syscall that the kernel implements, and the address of its handler.
    /// A kernel that also runs 32-bit programs has a second table for them.
    /// The kernel must not be compressed.
    #[arg(
        long,
        conflicts_with_all = [
            "after", "diff", "diff_all", "tui", "functions", "xrefs", "find_base", "save",
            "exit_code",
        ]
    )]
    syscalls: bool,

    /// List the `ioctl` handlers of a Linux kernel and their commands, then
    /// stop.
    ///
    /// The kernel needs no symbols. Each row gives a handler and one command
    /// that it takes: the number, which way the argument goes, the type, the
    /// number in the type, and the size of the argument. The kernel must not
    /// be compressed.
    #[arg(
        long,
        conflicts_with_all = [
            "after", "diff", "diff_all", "tui", "functions", "xrefs", "syscalls", "find_base",
            "save", "exit_code",
        ]
    )]
    ioctls: bool,

    /// List the bases a raw image could load at, the best first, then stop.
    ///
    /// An image holds the full addresses of its own strings and functions.
    /// At the right base, many words point at the start of one, and at any
    /// other base, few do. Each row gives these hits, the hits that chance
    /// gives near the base, and the evidence: the hits above chance. The
    /// line after the table gives the base where one stands out. Needs
    /// `--raw` and `--arch`.
    #[arg(
        long,
        requires = "raw",
        conflicts_with_all = [
            "after", "diff", "diff_all", "tui", "functions", "exit_code", "base", "save", "open",
        ]
    )]
    find_base: bool,

    /// How `--diff`, `--diff-all`, `--tui` and `--at` show each instruction.
    #[arg(long, value_enum, default_value_t = ViewName::Asm)]
    view: ViewName,

    /// Ignore symbol names, as though both binaries were stripped.
    ///
    /// Useful to see what `hereticus` finds from the code alone.
    #[arg(long)]
    ignore_names: bool,

    /// List functions that differ in nothing but a constant.
    ///
    /// A function whose shape is identical and whose instruction counts are
    /// all zero changed only a stored value. These outnumber the real edits on
    /// a whole kernel, so they are hidden by default.
    #[arg(long)]
    show_retouched: bool,

    /// List regions that look like data rather than code.
    ///
    /// A raw image holds tables and zero fill after its code, and a scan
    /// reads them as long functions. Every release changes thousands of
    /// their words, so they are hidden by default.
    #[arg(long)]
    show_data: bool,

    /// List the changed functions whose high IL reads the same on both
    /// sides.
    ///
    /// Such a function moved only registers, stack slots or the order of
    /// its code, as a compiler does on its own, so it counts as unchanged.
    /// On the Ubuntu security updates, 17% of the changed functions were
    /// so, and no fix was. This flag also saves the time that the high IL
    /// of each changed function takes, which is a second or two on a large
    /// binary.
    #[arg(long)]
    show_same_hil: bool,

    /// List only the changed pairs that have every feature given.
    ///
    /// Give a feature more than once, or separate features with commas. A
    /// function gone or new has none of these, so only marked ones are
    /// listed. `--all` lists the unchanged pairs too, but still only those
    /// with the features.
    #[arg(long, value_enum, value_delimiter = ',')]
    only: Vec<Feature>,

    /// Lowest similarity that still counts as a match, from 0.0 to 1.0.
    #[arg(long, default_value_t = 0.65, value_parser = parse_threshold)]
    threshold: f64,

    /// Exit with a failure status when anything changed.
    ///
    /// For use as a build gate.
    #[arg(long)]
    exit_code: bool,

    /// Lowest score at which an unmatched function names its closest
    /// candidate, from 0.0 to 1.0.
    ///
    /// A function that no stage could pair still has a nearest neighbour.
    /// Naming it says whether the function was removed or only compiled
    /// differently. Raise this to hide weak guesses, lower it to see them all.
    #[arg(long, default_value_t = 0.25, value_parser = parse_threshold)]
    near_miss: f64,

    /// Read the inputs as raw code with no container format.
    ///
    /// For a firmware image dumped from flash, which has no ELF header. Needs
    /// `--base`, because nothing in the file says where it loads.
    #[arg(long)]
    raw: bool,

    /// Address a raw image loads at, for example `0x08000000`, or `auto`.
    ///
    /// Required with `--raw`. Branch targets and reported addresses are all
    /// relative to this, so a wrong value produces a report against the wrong
    /// addresses. `auto` takes the base that the words of each image show,
    /// as `--find-base` lists them, and stops where no base stands out.
    /// Without `--base`, the tool stops, and names the base where one
    /// stands out.
    #[arg(long, value_parser = parse_base, requires = "raw")]
    base: Option<Base>,

    /// Take one part out of each firmware image before reading it raw.
    ///
    /// Reads the containers OpenWrt builds: a zImage, alone or in a FIT
    /// image or a sysupgrade tar, a uImage, an ELF lzma-loader and a TP-Link
    /// v2 image. `stub` is the decompressor that runs first, and `kernel`
    /// the kernel it holds, decompressed. Where the container says where the
    /// part loads, that is the base unless `--base` gives one.
    #[arg(long, value_enum, requires = "raw")]
    unpack: Option<PartName>,

    /// Architecture of a raw image.
    #[arg(long, value_enum, default_value_t = ArchName::Arm32, requires = "raw")]
    arch: ArchName,

    /// Slice of a universal Mach-O binary to read.
    ///
    /// A universal binary holds the code of more than one architecture.
    /// Without this flag, the AArch64 slice is read, or the x86-64 slice
    /// where there is no other. A file that is not universal is read whole.
    #[arg(long, value_enum, conflicts_with = "raw")]
    slice: Option<SliceName>,

    /// Library to read of a dyld shared cache, as `ImageIO`.
    ///
    /// macOS and iOS keep most of their libraries in one cache. Give the
    /// main file of each cache as the binary, as `dyld_shared_cache_arm64e`,
    /// with its other files beside it. The library is its path in the
    /// cache, or the last part of the path. `--list-images` lists them.
    #[arg(long, value_name = "LIBRARY", conflicts_with_all = ["raw", "slice"])]
    image: Option<String>,

    /// List the libraries of a dyld shared cache, then stop.
    #[arg(
        long,
        conflicts_with_all = [
            "after", "diff", "diff_all", "tui", "functions", "at", "xrefs", "syscalls", "ioctls", "find_base",
            "save", "open", "exit_code", "raw", "slice", "image",
        ]
    )]
    list_images: bool,

    /// How to print the result.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// How to order the changed functions.
    ///
    /// The default puts the most instructions added first. A security fix
    /// adds a check, so it rises above the many functions that changed only
    /// a value or a text. Measured on four Apple CVE fixes, this put each fix
    /// in the top 19 rows, where `confidence` put each near the bottom.
    /// Above them all goes a function that turned a call into its bounded
    /// form, as `strcmp` into `strncmp`, a fix that adds almost nothing.
    #[arg(long, value_enum, default_value_t = Sort::Added, verbatim_doc_comment)]
    sort: Sort,

    /// When to show a progress bar.
    ///
    /// The bar goes to standard error, so it never mixes with the report.
    #[arg(long, value_enum, default_value_t = When::Auto, verbatim_doc_comment)]
    progress: When,

    /// When to color the report.
    ///
    /// Color goes to standard output with the report, so it is off by default
    /// unless standard output is a terminal. A redirected report stays plain
    /// text that another tool can read.
    #[arg(long, value_enum, default_value_t = When::Auto, verbatim_doc_comment)]
    color: When,
}

/// Whether to show a display that only a terminal can use.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum When {
    /// Show it when standard error is a terminal.
    Auto,
    /// Show it even when standard error is redirected.
    Always,
    /// Never show it.
    Never,
}

/// Take the asked part out of a firmware image, with where it loads if the
/// container says.
fn unpack_part(
    bytes: FileBytes,
    part: Option<PartName>,
    path: &Path,
) -> Result<(FileBytes, Option<u64>), String> {
    let Some(part) = part else { return Ok((bytes, None)) };
    let unpacked = hereticus::unpack::unpack(&bytes)
        .map_err(|error| format!("cannot unpack {}: {error}", path.display()))?;
    let found = match part {
        PartName::Stub => unpacked
            .stub
            .ok_or_else(|| format!("{} holds no stub, only a kernel", path.display()))?,
        PartName::Kernel => unpacked.kernel,
    };
    Ok((FileBytes::Read(found.bytes), found.load))
}

/// Where `--base` says a raw image loads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Base {
    Address(u64),
    /// Where the words of the image show that it loads.
    Auto,
}

/// Read `--base`: `auto`, or an address.
fn parse_base(text: &str) -> Result<Base, String> {
    if text.trim() == "auto" { Ok(Base::Auto) } else { parse_address(text).map(Base::Address) }
}

/// Read a load address, in hex with `0x` or in decimal.
fn parse_address(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.map_err(|_| format!("`{text}` is not an address"))
}

/// Read `--length`: a number of bytes, as [`parse_address`] reads one.
fn parse_length(text: &str) -> Result<u64, String> {
    match parse_address(text) {
        Ok(0) => Err("a length is at least 1".to_string()),
        Ok(length) => Ok(length),
        Err(_) => Err(format!("`{text}` is not a number of bytes")),
    }
}

/// Read `--depth`: a number of levels, or `all`.
fn parse_depth(text: &str) -> Result<Depth, String> {
    match text {
        "all" => Ok(Depth::All),
        levels => levels
            .parse()
            .map(Depth::Levels)
            .map_err(|_| "give a number of levels from 1, or `all`".to_string()),
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Format {
    /// A table for a person to read.
    Text,
    /// One line per function, for a script to read.
    Compact,
    /// A markdown table, to paste into a document.
    Markdown,
    /// One JSON object, for another tool to read.
    Json,
    /// One HTML page, with the diff of each pair, to read in a browser.
    Html,
}

/// How a diff shows each instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum ViewName {
    /// As the decoder prints it.
    Asm,
    /// As the IL reads it, one statement each, the same on every
    /// architecture, as `w0 = w1 + 0x10` and `if (w2 u> 0x3f) goto $+0x40`.
    Il,
    /// As the high IL reads it: the IL, with each call on one line with
    /// its arguments, as `ret = strcmp(arg1, "admin")`, and each register
    /// and stack place named for what it holds.
    Hil,
}

impl From<ViewName> for View {
    fn from(name: ViewName) -> Self {
        match name {
            ViewName::Asm => Self::Assembly,
            ViewName::Il => Self::Il,
            ViewName::Hil => Self::Hil,
        }
    }
}

/// Report whether `pair` has every feature of `only`. An empty list asks
/// for none, so every pair has it.
fn has_features(pair: &Match, only: &[Feature]) -> bool {
    only.iter().all(|&feature| has_feature(pair, feature))
}

/// Report whether `pair` has `feature`.
fn has_feature(pair: &Match, feature: Feature) -> bool {
    let kinds = pair.kinds;
    let count = match feature {
        Feature::AddedCall => kinds.calls_added,
        Feature::RemovedCall => kinds.calls_removed,
        Feature::AddedBranch => kinds.branches_added,
        Feature::RemovedBranch => kinds.branches_removed,
        Feature::OtherCallee => kinds.callees,
        Feature::BoundedCall => pair.bounded_calls,
        Feature::EarlyExit => pair.early_exits,
        Feature::Text => kinds.texts,
        Feature::Constant => kinds.constants,
    };
    count > 0
}

/// The measure of a pair that `sort` ranks by, if any.
///
/// `Confidence` ranks by no measure, so it returns nothing and the report
/// keeps the order the library gave it.
fn sort_key(sort: Sort, pair: &Match) -> Option<f64> {
    match sort {
        Sort::Confidence => None,
        Sort::Added => Some(pair.edits.added as f64 + early_exit_weight(pair)),
        Sort::Removed => Some(pair.edits.removed as f64),
        Sort::Modified => Some(pair.edits.edited as f64),
        Sort::Rare => Some(pair.rarity),
        Sort::Hil => Some(new_code(pair) as f64 + early_exit_weight(pair)),
    }
}

/// The instructions a pair added, or its new lines of high IL where those
/// are fewer: code that both views see as new. See
/// [`hereticus::matching::Diff::count_new_high_il`].
fn new_code(pair: &Match) -> usize {
    pair.new_high_il.map_or(pair.edits.added, |lines| lines.min(pair.edits.added))
}

/// The quiet changes that the flags hide. `--all` asks for every function,
/// so it lists every quiet change too.
fn hidden_from_args(args: &Args) -> Hidden {
    Hidden {
        retouched: Retouched::from(args.show_retouched || args.all),
        data: DataRegions::from(args.show_data || args.all),
    }
}

/// Reject a threshold outside the range a similarity score can take.
fn parse_threshold(text: &str) -> Result<f64, String> {
    let value: f64 = text.parse().map_err(|_| format!("`{text}` is not a number"))?;
    if (0.0..=1.0).contains(&value) {
        Ok(value)
    } else {
        Err(format!("threshold must be between 0.0 and 1.0, but is {value}"))
    }
}

/// A progress bar on standard error, one phase at a time.
///
/// The library reports steps; this draws them. Keeping the bar on standard
/// error leaves standard output holding only the report, so a pipe still works
/// while a person still sees the tool is alive.
struct Bar {
    bar: ProgressBar,
}

impl Bar {
    fn new(when: When) -> Self {
        // A hidden bar still accepts every call, so the reporting code needs no
        // test for whether anything is drawn. `stderr` hides itself when
        // standard error is not a terminal, which is the behavior `Auto` wants.
        let target = match when {
            When::Auto => ProgressDrawTarget::stderr(),
            // `stderr` draws nothing when standard error is redirected, which
            // is what `Auto` wants and what `Always` must override. A
            // `TermLike` target skips that test, so the bar is written whatever
            // standard error happens to be.
            When::Always => ProgressDrawTarget::term_like(Box::new(Term::stderr())),
            When::Never => ProgressDrawTarget::hidden(),
        };

        Self { bar: ProgressBar::with_draw_target(None, target) }
    }
}

impl Progress for Bar {
    fn start(&self, phase: Phase, total: usize) {
        self.bar.reset();
        self.bar.set_length(total as u64);
        self.bar.set_message(phase.label());
        self.bar.set_style(
            ProgressStyle::with_template("{msg:26} [{bar:32}] {pos}/{len} {elapsed_precise}")
                .expect("the template is a constant")
                .progress_chars("=> "),
        );
    }

    fn advance(&self, steps: usize) {
        self.bar.inc(steps as u64);
    }

    fn finish(&self) {
        // Clear rather than leave the bar behind: six finished bars above a
        // report is noise, and the report is what a reader came for.
        self.bar.finish_and_clear();
    }
}

fn main() -> ExitCode {
    end_quietly_on_a_closed_pipe();
    let args = Args::parse();

    match run(&args) {
        Ok(changed) => {
            // A build gate wants a failure status when something changed.
            if args.exit_code && changed { ExitCode::from(1) } else { ExitCode::SUCCESS }
        }
        Err(error) => {
            eprintln!("hereticus: {error}");
            ExitCode::from(2)
        }
    }
}

/// Let a closed pipe end the tool, as it ends other Unix tools.
///
/// Rust ignores `SIGPIPE`, so each write to a pipe that the reader closed
/// fails, and `println!` panics: `hereticus --functions lib.so | head`
/// printed a panic after the first lines.
fn end_quietly_on_a_closed_pipe() {
    #[cfg(unix)]
    // SAFETY: no other thread runs yet, and the default action for
    // `SIGPIPE` needs no handler.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

/// Compare the two binaries and print the result.
///
/// Returns whether anything changed.
fn run(args: &Args) -> Result<bool, String> {
    // Fail before the comparison, which can take minutes.
    if args.tui && !Term::stdout().is_term() {
        return Err("--tui needs a terminal on standard output".to_string());
    }
    if args.format == Format::Html
        && (args.functions
            || args.xrefs.is_some()
            || args.xrefs_from.is_some()
            || args.callees.is_some()
            || args.reaches.is_some()
            || args.syscalls
            || args.ioctls
            || args.find_base
            || args.list_images)
    {
        return Err("--format html shows a comparison; give it two binaries".to_string());
    }
    if let Some(place) = &args.at {
        if matches!(args.format, Format::Html | Format::Markdown) {
            return Err("--at prints --format text, compact or json".to_string());
        }
        let path = args.before.as_deref().ok_or("needs a binary to read")?;
        let request = excerpt::Request {
            place,
            length: args.length,
            set: args.set,
            view: args.view.into(),
            format: args.format,
        };
        return excerpt::print_excerpt(&read_one(args, path)?, request).map(|()| false);
    }
    if args.list_images {
        let path = args.before.as_deref().ok_or("needs a cache to list")?;
        return cache::print_images(path, args.format).map(|()| false);
    }
    if args.functions {
        let path = args.before.as_deref().ok_or("needs a binary to list")?;
        let binary = read_one(args, path)?;
        functions::print_functions(&binary, args.format);
        return Ok(false);
    }
    if let Some(wanted) = &args.xrefs {
        let path = args.before.as_deref().ok_or("needs a binary to list")?;
        let binary = read_one(args, path)?;
        return match args.depth {
            Depth::Levels(NonZeroUsize::MIN) => xrefs::print_xrefs(&binary, wanted, args.format),
            depth => reach::print_callers(&binary, wanted, depth, args.format),
        }
        .map(|()| false);
    }
    if let Some(wanted) = &args.xrefs_from {
        let path = args.before.as_deref().ok_or("needs a binary to list")?;
        let binary = read_one(args, path)?;
        return xrefs_from::print_references(&binary, wanted, args.format).map(|()| false);
    }
    if let Some(wanted) = &args.callees {
        let path = args.before.as_deref().ok_or("needs a binary to list")?;
        let binary = read_one(args, path)?;
        return match args.depth {
            Depth::Levels(NonZeroUsize::MIN) => {
                callees::print_callees(&binary, wanted, args.format)
            }
            depth => reach::print_callees(&binary, wanted, depth, args.format),
        }
        .map(|()| false);
    }
    if let Some(wanted) = &args.reaches {
        let path = args.before.as_deref().ok_or("needs a binary to read")?;
        let binary = read_one(args, path)?;
        return reaches::print_reaches(&binary, wanted, &args.from, args.format).map(|()| false);
    }
    if args.syscalls {
        let path = args.before.as_deref().ok_or("needs a kernel to read")?;
        return syscalls::print_syscalls(&read_one(args, path)?, args.format).map(|()| false);
    }
    if args.ioctls {
        let path = args.before.as_deref().ok_or("needs a kernel to read")?;
        return ioctls::print_ioctls(&read_one(args, path)?, args.format).map(|()| false);
    }
    if args.find_base {
        let path = args.before.as_deref().ok_or("needs an image to find the base of")?;
        let (bytes, _) = unpack_part(read_input(args, path)?, args.unpack, path)?;
        bases::print_bases(&bytes, args.arch.into(), args.format);
        return Ok(false);
    }
    let opened = args.open.as_deref().map(Project::read).transpose()?;
    let replayed = opened.as_ref().map(|project| project::replay(&project.source, args));
    let args = replayed.as_ref().unwrap_or(args);
    let before_path = args.before.as_deref().ok_or("needs an earlier binary to compare")?;
    let after_path = args.after.as_deref().ok_or("needs a later binary to compare with")?;
    let (before_file, after_file) = (read_input(args, before_path)?, read_input(args, after_path)?);
    // Only a project needs the hashes, and a large image takes a moment.
    let hashes = (args.tui || args.save.is_some() || opened.is_some())
        .then(|| [project::sha256_hex(&before_file), project::sha256_hex(&after_file)]);
    if let (Some(project), Some([before_hash, after_hash])) = (&opened, &hashes) {
        let [earlier, later] = &project.source.inputs;
        earlier.check_hash(before_hash)?;
        later.check_hash(after_hash)?;
    }
    let (before_bytes, load) = unpack_part(before_file, args.unpack, before_path)?;
    let (after_bytes, _) = unpack_part(after_file, args.unpack, after_path)?;
    // Comparing a file with itself is a normal way to inspect one image,
    // and saying the same thing twice about it helps nobody.
    let after_check = if after_path == before_path { BaseCheck::Skip } else { BaseCheck::Report };
    // A large raw image takes seconds to read, and the two do not depend on
    // each other.
    let (before, after) = std::thread::scope(|scope| {
        let after = scope.spawn(|| read_binary(args, &after_bytes, load, after_path, after_check));
        let before = read_binary(args, &before_bytes, load, before_path, BaseCheck::Report);
        (before, joined(after))
    });
    let (before, after) = (before.report()?, after.report()?);
    warn_if_raw(args);

    if before.isa != after.isa {
        return Err(format!(
            "the two binaries are for different architectures: {:?} and {:?}",
            before.isa, after.isa
        ));
    }

    let (diff, saved) = match opened {
        Some(project) => {
            project.check_binaries(&before, &after)?;
            let saved = tui::Saved { browser: project.browser, marks: project.marks };
            (project.diff.into_owned(), Some((project.source, saved)))
        }
        None => {
            let options = Options {
                threshold: args.threshold,
                use_names: if args.ignore_names { UseNames::No } else { UseNames::Yes },
            };
            (diff_reporting(&before, &after, options, &Bar::new(args.progress)), None)
        }
    };

    let state = match saved {
        Some(state) => Some(state),
        None if args.tui || args.save.is_some() => {
            let [before_hash, after_hash] = hashes.expect("a project hashes both files");
            let inputs = [
                project::Input::new(before_path, before_hash, &before),
                project::Input::new(after_path, after_hash, &after),
            ];
            let saved = tui::Saved { browser: tui::browser_from_args(args), marks: Vec::new() };
            Some((project::source_of(args, inputs), saved))
        }
        None => None,
    };
    if let (Some(path), Some((source, saved))) = (&args.save, &state) {
        let saved = saved.clone();
        Project::new(source.clone(), saved.browser, saved.marks, &diff).write(path)?;
    }

    // After the save, so that a project keeps each changed pair. `--all`
    // lists each quiet change, and `--diff` shows one pair whatever it is.
    let kept = args.tui.then(|| diff.clone());
    let mut diff = diff;
    let settles = !(args.show_same_hil || args.all || args.diff.is_some());
    let same_high_il = if settles { diff.settle_same_high_il(&before, &after) } else { 0 };
    let saved_sort = state.as_ref().map(|(_, saved)| saved.browser.sort);
    if args.sort == Sort::Hil || saved_sort == Some(Sort::Hil) {
        diff.count_new_high_il(&before, &after);
    }

    let marks = state.as_ref().map_or_else(Marks::default, |(_, saved)| Marks::new(&saved.marks));
    let listing = Listing { same_high_il, ..Listing::from_args(args, &marks) };
    // `--diff` asks about one function, so it answers and stops rather than
    // printing the whole report.
    if let Some(wanted) = &args.diff {
        let paint = Paint::resolve(args.color);
        let binaries = [&before, &after];
        return print_one_diff(&diff, binaries, &marks, wanted, args.view.into(), paint)
            .map(|()| false);
    }
    if args.tui {
        let (source, saved) = state.expect("the browser has a project to save");
        let start =
            tui::Start { source, project: args.save.clone().or_else(|| args.open.clone()), saved };
        let kept = kept.as_ref().unwrap_or(&diff);
        return tui::run(&diff, kept, &before, &after, start).map(|()| false);
    }
    if args.diff_all {
        let shown = listing.pairs(&diff);
        let paint = Paint::resolve(args.color);
        let paired = diff.paired_labels(&before, &after);
        for (index, pair) in shown.iter().enumerate() {
            if index > 0 {
                println!();
            }
            let label = marks.of_pair(pair);
            print_pair_diff(pair, label, &paired, &before, &after, args.view.into(), paint);
        }
        return Ok(!shown.is_empty());
    }

    match args.format {
        Format::Text => {
            let view = TextView {
                listing,
                near_miss_floor: args.near_miss,
                paint: Paint::resolve(args.color),
            };
            print_text(&diff, &before, &after, view)
        }
        Format::Compact => print_compact(&diff, &before, &after, listing),
        Format::Markdown => {
            formats::print_markdown(&diff, &before, &after, listing, args.near_miss)
        }
        Format::Json => formats::print_json(&diff, &before, &after, listing),
        Format::Html => {
            let paths = [before_path, after_path].map(|path| path.display().to_string());
            let report = html::HtmlReport {
                listing,
                near_miss_floor: args.near_miss,
                view: args.view.into(),
                paths: [&paths[0], &paths[1]],
            };
            html::print_html(&diff, &before, &after, report);
        }
    }

    Ok(diff.changed().count() > 0 || !diff.removed.is_empty() || !diff.added.is_empty())
}

/// The name of the file at `path`, as a project to save is named for it.
pub fn file_name(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| path.display().to_string(), |name| name.to_string_lossy().into_owned())
}

/// Whether to warn when the load address looks wrong for an image.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum BaseCheck {
    Report,
    Skip,
}

/// Say once that the functions of a raw image are only approximate.
fn warn_if_raw(args: &Args) {
    if args.raw {
        eprintln!(
            "hereticus: a raw image has no exception index, so function boundaries \
             are recovered from the code and are approximate"
        );
    }
}

/// Read one binary for a flag that takes one, unpacked and raw as the
/// arguments say.
fn read_one(args: &Args, path: &Path) -> Result<Binary, String> {
    let (bytes, load) = unpack_part(read_input(args, path)?, args.unpack, path)?;
    let binary = read_binary(args, &bytes, load, path, BaseCheck::Report).report()?;
    warn_if_raw(args);
    Ok(binary)
}

/// A binary as read, and what reading it has to tell the reader.
struct ReadBinary {
    notes: Vec<String>,
    binary: Result<Binary, String>,
}

impl ReadBinary {
    fn from(binary: Result<Binary, String>) -> Self {
        Self { notes: Vec::new(), binary }
    }

    /// Print the notes, then give the binary.
    fn report(self) -> Result<Binary, String> {
        for note in &self.notes {
            eprintln!("{note}");
        }
        self.binary
    }
}

/// The result of a thread, or the panic of the thread, raised again here.
fn joined<T>(handle: std::thread::ScopedJoinHandle<'_, T>) -> T {
    handle.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Read `bytes` as a binary, or as a raw image at the base the arguments or
/// its container, `load`, give.
///
/// The notes wait in the result, so that the reads of two binaries at once
/// print them in the order of the binaries.
fn read_binary(
    args: &Args,
    bytes: &[u8],
    load: Option<u64>,
    path: &Path,
    check: BaseCheck,
) -> ReadBinary {
    if let Some(image) = &args.image {
        return ReadBinary::from(cache::read_image(bytes, path, image));
    }
    if !args.raw {
        return ReadBinary::from(parse(bytes, args.slice, path));
    }
    let isa: Isa = args.arch.into();
    let base = match (args.base, load) {
        (Some(Base::Address(base)), _) => base,
        // The base comes from the same evidence that the check reads, so
        // a check has nothing to add.
        (Some(Base::Auto), _) => {
            return match found_base(bytes, isa, path) {
                Ok((base, note)) => {
                    ReadBinary { notes: vec![note], binary: parse_raw(bytes, base, isa, path) }
                }
                Err(error) => ReadBinary::from(Err(error)),
            };
        }
        (None, Some(load)) => load,
        (None, None) => return ReadBinary::from(Err(missing_base(bytes, isa))),
    };
    // The check reads the image apart from the scan, and takes about as
    // long on a raw kernel.
    std::thread::scope(|scope| {
        let note = scope.spawn(|| match check {
            BaseCheck::Report => base_warning(bytes, base, isa, path),
            BaseCheck::Skip => None,
        });
        let binary = parse_raw(bytes, base, isa, path);
        ReadBinary { notes: joined(note).into_iter().collect(), binary }
    })
}

/// The bytes of an input: the file, or the main file of a cache.
fn read_input(args: &Args, path: &Path) -> Result<FileBytes, String> {
    if args.image.is_some() {
        return cache::map_file(path);
    }
    std::fs::read(path)
        .map(FileBytes::Read)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn parse(data: &[u8], slice: Option<SliceName>, path: &Path) -> Result<Binary, String> {
    if SharedCache::is_cache(data) {
        return Err(format!(
            "{} is a dyld shared cache. Give one of its libraries with --image. \
             --list-images lists them",
            path.display()
        ));
    }
    let binary = match slice {
        Some(slice) => Binary::parse_slice(data, slice.into()),
        None => Binary::parse(data),
    };
    binary.map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn parse_raw(data: &[u8], base: u64, isa: Isa, path: &Path) -> Result<Binary, String> {
    Binary::parse_raw(data, base, isa)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

/// The base that the words of an image show, for `--base auto`, and the
/// note that says so, or why there is none.
fn found_base(data: &[u8], isa: Isa, path: &Path) -> Result<(u64, String), String> {
    let base = bases::load_base(data, isa).ok_or_else(|| {
        format!(
            "--base auto finds no base that stands out in {}. See what --find-base lists, \
             and give --base",
            path.display()
        )
    })?;
    let note = format!(
        "hereticus: {} loads at {base:#x}, as the words that point into it show",
        path.display()
    );
    Ok((base, note))
}

/// Say that `--raw` needs `--base`, and suggest one when the image shows it.
///
/// The suggestion is not used in place of `--base`, so that a reader sees
/// it first: a wrong base gives a report against the wrong addresses with
/// no other sign. `--base auto` takes it.
fn missing_base(data: &[u8], isa: Isa) -> String {
    let needed = "--raw needs --base, because a raw image does not say where it loads";
    match bases::load_base(data, isa) {
        Some(base) => format!(
            "{needed}. The words that point into it show that it loads at --base {base:#x}, \
             which --base auto takes"
        ),
        None => format!("{needed}. See what --find-base lists"),
    }
}

/// The warning to give when the load address looks wrong for an image.
///
/// A wrong base does not stop anything: the code still decodes and every
/// branch still resolves, because a relative branch moves with the base it is
/// read at. Only the reported addresses are wrong, and silently so. This is
/// the one chance to notice.
fn base_warning(data: &[u8], base: u64, isa: Isa, path: &Path) -> Option<String> {
    let fit = check_base(data, base, isa.arch());
    fit.is_suspect()
        .then(|| format!("hereticus: {} may not load at {base:#x}: {fit}", path.display()))
}

/// Name a function, falling back to its address when it has no symbol.
fn name_of(binary: &Binary, index: usize) -> String {
    binary.functions[index].label()
}

/// The name `--view` takes for a view.
fn name_of_view(view: View) -> &'static str {
    match view {
        View::Assembly => "asm",
        View::Il => "il",
        View::Hil => "hil",
    }
}

/// Describe what happened to a matched pair.
fn describe(change: Changed) -> &'static str {
    match change {
        Changed::No => "same",
        Changed::Reordered => "reordered",
        Changed::InDetail => "changed values",
        Changed::Data => "changed data",
        Changed::Unreadable => "changed unread",
        Changed::Yes => "changed",
    }
}

/// Render an edit as added, removed and rewritten instructions.
///
/// A dash rather than three zeros where nothing was counted, so the eye finds
/// the functions that did change.
///
/// A function whose constants changed shows a dash, and that is right: no
/// instruction was touched. The `CHANGE` column names what did change, and
/// the two columns answer different questions.
///
/// Each count carries the color of its own kind, not of the row, because the
/// three numbers say three different things. The colors follow a patch: green
/// added, red removed, yellow rewritten. The separators stay plain, so the
/// field still reads as one value.
fn describe_edits(edits: Edits, paint: Paint) -> String {
    if edits.total() == 0 {
        return "-".to_string();
    }

    let added = paint.pick(ADDED_COLOR).colorize(edits.added.to_string());
    let removed = paint.pick(REMOVED_COLOR).colorize(edits.removed.to_string());
    let edited = paint.pick(EDITED_COLOR).colorize(edits.edited.to_string());
    format!("{added}/{removed}/{edited}")
}

/// Name what kind of code an edit touched, most telling kind first.
///
/// Reads as `2 branch, 1 const`. Control flow leads, because a branch that
/// appeared can change what the function does for some input, which a moved
/// load cannot. A dash where nothing was touched, as in the `+/-/~` column.
///
/// This is the one place a changed constant shows inside a larger edit. Once a
/// rewrite is big enough the `CHANGE` column only says `changed`, and the
/// value that moved with it would otherwise not appear at all.
///
/// Plain data instructions are left out. They are the bulk of any rewrite and
/// name nothing a reader can act on, so listing them would crowd out the kinds
/// that do. The `+/-/~` column already reports the size of the edit.
///
/// The names are short so that the column stays narrow. `const` rather than
/// `constant` keeps the common case to one short word.
///
/// The column stays quiet where it would only repeat the `CHANGE` word beside
/// it. `changed values` already says a constant moved and `changed unread`
/// already says the difference is unreadable, so naming that one kind again
/// fills the column on every row of a report and tells the reader nothing. A
/// second kind alongside it is new information, and then the whole list shows.
fn describe_kinds(kinds: EditKinds, change: Changed) -> String {
    let named: Vec<(EditKind, usize)> =
        kinds.present().filter(|(kind, _)| *kind != EditKind::Other).collect();

    if let [(only, _)] = named[..]
        && restates(change, only)
    {
        return "-".to_string();
    }

    let listed: Vec<String> =
        named.iter().map(|(kind, count)| format!("{count} {}", name_of_kind(*kind))).collect();

    if listed.is_empty() { "-".to_string() } else { listed.join(", ") }
}

/// Report whether naming this kind would only repeat the `CHANGE` column.
fn restates(change: Changed, kind: EditKind) -> bool {
    matches!(
        (change, kind),
        (Changed::InDetail, EditKind::Constant) | (Changed::Unreadable, EditKind::Opaque)
    )
}

/// The short name of one kind, for the `TOUCHED` column.
fn name_of_kind(kind: EditKind) -> &'static str {
    match kind {
        EditKind::Branch => "branch",
        EditKind::Call => "call",
        EditKind::Callee => "callee",
        EditKind::Jump => "jump",
        EditKind::Memory => "mem",
        EditKind::Constant => "const",
        EditKind::Text => "text",
        EditKind::Other => "other",
        EditKind::Opaque => "unread",
    }
}

/// The color of each count in the `+/-/~` column.
const ADDED_COLOR: Color = Color::FG_GREEN;
const REMOVED_COLOR: Color = Color::FG_RED;
const EDITED_COLOR: Color = Color::FG_YELLOW;
/// The color of the lines of a jump that both sides hold, and of a line in
/// a block of code that moved.
const GUTTER_COLOR: Color = Color::FG_BRIGHT_BLACK;

/// Describe why two functions were paired.
fn describe_confidence(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::IdenticalCode => "identical bytes",
        Confidence::IdenticalShape => "identical shape",
        Confidence::SameName => "same name",
        Confidence::SameRowText => "twin, by the text in its row",
        Confidence::SameClassSlot => "twin, by the class of its vtable",
        Confidence::TwinByValues => "twin, by its offsets and constants",
        Confidence::TwinInOrder => "twin, in order",
        Confidence::SameTable => "same slot of a table",
        Confidence::SameImport => "same import",
        Confidence::SameReferences => "same references",
        Confidence::SameCallers => "same callers",
        Confidence::SameLayout => "same place",
        Confidence::Similar => "similar",
    }
}

/// Report whether a pair should appear when only changes are wanted.
///
/// A pair that scores a perfect 1.00 and touched no instruction has nothing a
/// reader can act on: the shape is identical and only a constant moved. On a
/// whole kernel these crowd out the real edits, so they are hidden unless
/// asked for. Measured on a whole-kernel pair, hiding them drops
/// the report from 8744 rows to 6375 while keeping every function that added,
/// removed or rewrote an instruction.
fn is_interesting(pair: &Match, hidden: Hidden) -> bool {
    match pair.changed {
        Changed::No => false,
        Changed::Data => hidden.data == DataRegions::Show,
        Changed::Reordered | Changed::InDetail | Changed::Unreadable | Changed::Yes => {
            hidden.retouched == Retouched::Show || !is_retouched(pair)
        }
    }
}

/// Report whether a function that went or came should appear.
///
/// A raw image holds its headers and read-only data among its code, and they
/// move when the code before them grows. Data goes and comes as code does, so
/// it is hidden as a changed data region is.
fn is_shown_unmatched(contents: Contents, hidden: Hidden) -> bool {
    contents == Contents::Code || hidden.data == DataRegions::Show
}

/// Which functions a report lists, and in which order.
#[derive(Clone, Copy, Debug)]
struct Listing<'a> {
    /// List every function, as `--all` asks.
    show_all: bool,
    hidden: Hidden,
    sort: Sort,
    /// The features each listed pair must have, as `--only` names them.
    only: &'a [Feature],
    /// Listed first, whatever would hide them.
    marks: &'a Marks,
    /// The changed pairs that the high IL counted as unchanged, which
    /// `--show-same-hil` lists.
    same_high_il: usize,
}

impl<'a> Listing<'a> {
    fn from_args(args: &'a Args, marks: &'a Marks) -> Self {
        Self {
            show_all: args.all,
            hidden: hidden_from_args(args),
            sort: args.sort,
            only: &args.only,
            marks,
            same_high_il: 0,
        }
    }

    /// The pairs the report lists, in its order.
    fn pairs<'d>(&self, diff: &'d Diff) -> Vec<&'d Match> {
        let mut shown: Vec<&Match> = diff
            .matched
            .iter()
            .filter(|pair| {
                self.marks.of_pair(pair).is_some()
                    || ((self.show_all || is_interesting(pair, self.hidden))
                        && has_features(pair, self.only))
            })
            .collect();
        sort_shown(&mut shown, self.sort);
        self.marks.first_pairs(&mut shown);
        shown
    }

    /// The functions gone, or new, that the report lists, in its order.
    fn unmatched(&self, diff: &Diff, side: Side) -> Vec<(usize, Contents)> {
        let all: Vec<(usize, Contents)> = match side {
            Side::Gone => diff.removed_with_contents().collect(),
            Side::New => diff.added_with_contents().collect(),
        };
        let mut shown: Vec<(usize, Contents)> = all
            .into_iter()
            .filter(|&(function, contents)| {
                self.marks.of_unmatched(side, function).is_some()
                    || (self.only.is_empty()
                        && (self.show_all || is_shown_unmatched(contents, self.hidden)))
            })
            .collect();
        self.marks.first_unmatched(side, &mut shown);
        shown
    }
}

/// The word that says a function went, or came, for what it holds.
fn unmatched_word(word: &'static str, contents: Contents) -> String {
    match contents {
        Contents::Code => word.to_string(),
        Contents::Data => format!("{word} data"),
    }
}

/// Report whether a pair differs in nothing but its constants.
///
/// The score and the edit counts must both be clean. A function that rewrote
/// an instruction is a real edit whatever it scores, and one that scores below
/// a perfect match differs in shape even if the counts round to nothing.
fn is_retouched(pair: &Match) -> bool {
    pair.edits.total() == 0 && pair.kinds.callees == 0 && pair.kinds.texts == 0 && pair.score >= 1.0
}

/// Whether the report is colored.
///
/// Resolved once, before anything prints, so every line agrees.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Paint {
    On,
    Off,
}

impl Paint {
    /// Decide from the flag and, for `Auto`, from what standard output is.
    ///
    /// Color belongs to a person reading a terminal. A report sent to a file
    /// or a pipe must stay plain, or the escape codes become part of whatever
    /// reads it next.
    fn resolve(when: When) -> Self {
        match when {
            When::Always => Self::On,
            When::Never => Self::Off,
            When::Auto => {
                if console::colors_enabled() && Term::stdout().is_term() {
                    Self::On
                } else {
                    Self::Off
                }
            }
        }
    }

    /// Give a color, or an empty one that prints no escape codes.
    fn pick(self, color: Color) -> Color {
        match self {
            Self::On => color,
            Self::Off => Color::empty(),
        }
    }
}

/// Where the change sits in [`Row`], which is the one column to color.
const CHANGE_COLUMN: usize = 1;

/// Where the score sits in [`Row`], which is the one column to align right.
const SCORE_COLUMN: usize = 2;

/// One line of the text report.
///
/// The column headings are short because the table sizes itself to the widest
/// cell, and a long heading would widen a column that holds nothing wide.
#[derive(Tabled)]
struct Row {
    #[tabled(rename = "FUNCTION")]
    function: String,
    #[tabled(rename = "CHANGE")]
    change: &'static str,
    #[tabled(rename = "SCORE")]
    score: String,
    /// Added, removed and rewritten instructions.
    #[tabled(rename = "+/-/~")]
    edits: String,
    /// What kind of code the edit touched.
    #[tabled(rename = "TOUCHED")]
    kinds: String,
    #[tabled(rename = "MATCHED BY")]
    matched_by: &'static str,
}

/// Color a row by what happened to the function.
///
/// The severity runs from an unread difference, through a changed constant, to
/// a rewritten body. A reader scanning a long report finds the real edits by
/// color before reading a word.
fn color_of(change: Changed) -> Color {
    match change {
        Changed::Yes => Color::FG_RED,
        Changed::Unreadable => Color::FG_MAGENTA,
        Changed::InDetail => Color::FG_YELLOW,
        Changed::Reordered => Color::FG_CYAN,
        Changed::Data => Color::FG_BLUE,
        Changed::No => Color::FG_GREEN,
    }
}

/// Find a function in a binary by the name the report would print for it.
///
/// A named function matches its name. A stripped one matches `sub_<hex>`, the
/// same label the report shows, so a reader can copy a name straight out of the
/// table.
fn find_function(binary: &Binary, wanted: &str) -> Option<usize> {
    let by_address = wanted
        .strip_prefix("sub_")
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .and_then(|address| binary.functions.iter().position(|f| f.address == address));

    by_address
        .or_else(|| binary.functions.iter().position(|f| !f.name.is_empty() && f.name == wanted))
        .or_else(|| only_clone_of(binary, wanted))
}

/// The one function that is a copy the compiler made of `wanted`, as
/// `wanted.constprop.0`. Of two copies, neither is the one meant.
fn only_clone_of(binary: &Binary, wanted: &str) -> Option<usize> {
    let is_clone = |name: &str| {
        !wanted.is_empty()
            && name.strip_prefix(wanted).is_some_and(|suffix| suffix.starts_with('.'))
    };
    let mut clones = (0..binary.functions.len()).filter(|&at| is_clone(&binary.functions[at].name));
    let first = clones.next()?;
    clones.next().is_none().then_some(first)
}

/// Print the instruction-level diff of one function.
///
/// The function is looked up in the earlier binary, by its name or by the
/// label of its mark. If it was matched, the diff runs against its
/// counterpart; if it was removed, there is nothing to diff against and the
/// tool says so.
fn print_one_diff(
    diff: &Diff,
    [before, after]: [&Binary; 2],
    marks: &Marks,
    wanted: &str,
    view: View,
    paint: Paint,
) -> Result<(), String> {
    let by_label = match marks.find(wanted) {
        Some(tui::Key::Pair { before, .. } | tui::Key::Gone { function: before }) => Some(before),
        Some(tui::Key::New { .. }) => {
            return Err(format!("`{wanted}` is new in the later binary, so it has no diff"));
        }
        None => None,
    };
    let index = find_function(before, wanted)
        .or(by_label)
        .ok_or_else(|| format!("no function `{wanted}` in the earlier binary"))?;

    let pair = diff.matched.iter().find(|pair| pair.before == index).ok_or_else(|| {
        // A removed function has no counterpart, so say that rather than print
        // an empty diff.
        match diff.near_miss(index).and_then(|miss| miss.best) {
            Some(best) => format!(
                "`{wanted}` was not matched; its closest candidate is {}",
                name_of(after, best)
            ),
            None => format!("`{wanted}` was not matched to anything in the later binary"),
        }
    })?;

    let label = marks.of_pair(pair);
    print_pair_diff(pair, label, &diff.paired_labels(before, after), before, after, view, paint);
    Ok(())
}

/// Print the name of a pair, with the label of its mark, then its
/// instruction-level diff.
fn print_pair_diff(
    pair: &Match,
    label: Option<&str>,
    paired: &PairedLabels,
    before: &Binary,
    after: &Binary,
    view: View,
    paint: Paint,
) {
    println!("{}", marked(pair_name(pair, before, after), label));

    let lines = instruction_diff_in(view, Some(paired), before, pair.before, after, pair.after);
    let places = tui::Places {
        before: line_places(view, before, pair.before),
        after: line_places(view, after, pair.after),
    };
    for row in diff_rows(&lines, &places, view, paint) {
        println!("{row}");
    }
}

/// Each row of the diff `lines`, laid out as a patch, with the lines of its
/// jumps at the left as the TUI draws them: each jump, marked `<`, goes to
/// its target, marked `>`. The IL view indents each line by its depth in
/// the jumps of the function. A function that draws no jump shows no
/// lines at the left.
fn diff_rows(lines: &[DiffLine], places: &tui::Places, view: View, paint: Paint) -> Vec<String> {
    let motions = hereticus::matching::motions(lines, view);
    let halves = tui::unified(lines, places, &motions);
    let gutter = tui::Gutter::of(&halves);
    let drawn = (0..halves.len())
        .any(|row| gutter.row(row).iter().any(|cell| cell.glyph != tui::Glyph::Blank));
    halves
        .iter()
        .enumerate()
        .map(|(row, half)| {
            let flow = match drawn {
                true => format!("{} ", render_gutter(gutter.row(row), paint)),
                false => String::new(),
            };
            format!("{flow}{}", render_half(*half, paint))
        })
        .collect()
}

/// Draw the cells of the gutter of one row, each in the color of its jump.
fn render_gutter(cells: &[tui::Cell], paint: Paint) -> String {
    cells
        .iter()
        .map(|cell| {
            let color = match cell.tint {
                tui::Tint::Same => GUTTER_COLOR,
                tui::Tint::Removed => REMOVED_COLOR,
                tui::Tint::Added => ADDED_COLOR,
                tui::Tint::Changed => EDITED_COLOR,
            };
            match cell.glyph {
                tui::Glyph::Blank => " ".to_string(),
                glyph @ (tui::Glyph::Vertical
                | tui::Glyph::Horizontal
                | tui::Glyph::Cross
                | tui::Glyph::Top
                | tui::Glyph::Bottom
                | tui::Glyph::TopCrossed
                | tui::Glyph::BottomCrossed
                | tui::Glyph::Source
                | tui::Glyph::Target) => {
                    paint.pick(color).colorize(glyph.symbol().to_string()).to_string()
                }
            }
        })
        .collect()
}

/// Draw one line of a diff with a leading sign, in the color of its kind.
///
/// The signs follow a patch: a space for an unchanged line, `+` added, `-`
/// removed, `~` for a line kept but retouched. Color repeats the sign so the
/// line reads on a terminal that drops it and on one that keeps it. A
/// removed or added line in a block of code that moved is gray, as `git
/// diff --color-moved` dims one: the code is the same, in another place.
fn render_half(half: tui::Half<'_>, paint: Paint) -> String {
    let indent = half.indent();
    let moved = half.motion == hereticus::matching::Motion::Moved;
    let (added, removed) = match moved {
        true => (GUTTER_COLOR, GUTTER_COLOR),
        false => (ADDED_COLOR, REMOVED_COLOR),
    };
    match half.side {
        tui::Side::Empty => String::new(),
        tui::Side::Same(text) => format!("  {indent}{text}"),
        tui::Side::Added(text) => {
            paint.pick(added).colorize(format!("+ {indent}{text}")).to_string()
        }
        tui::Side::Removed(text) => {
            paint.pick(removed).colorize(format!("- {indent}{text}")).to_string()
        }
        tui::Side::Changed(text) => {
            paint.pick(EDITED_COLOR).colorize(format!("~ {indent}{text}")).to_string()
        }
    }
}

/// Order the shown pairs by the chosen edit count, most first.
///
/// `Confidence` keeps the order the library gave, which is already strongest
/// match first. The count orders put a rescheduled pair last (see
/// [`is_rescheduled`]), and break a tie by the lowest score, so the least
/// certain of an equal-sized edit sits on top, where it wants the most
/// attention. The sort is stable, so pairs that tie on all keep their place.
fn sort_shown(shown: &mut [&Match], sort: Sort) {
    if sort == Sort::Confidence {
        return;
    }

    shown.sort_by(|a, b| rank(a, b, sort));
}

/// Which of two pairs a count order puts first: see [`sort_shown`].
fn rank(a: &Match, b: &Match, sort: Sort) -> core::cmp::Ordering {
    let a_key = sort_key(sort, a).unwrap_or(0.0);
    let b_key = sort_key(sort, b).unwrap_or(0.0);
    is_rescheduled(a)
        .cmp(&is_rescheduled(b))
        .then_with(|| match sort {
            Sort::Added | Sort::Hil => bounds_a_call(b).cmp(&bounds_a_call(a)),
            Sort::Confidence | Sort::Removed | Sort::Modified | Sort::Rare => {
                core::cmp::Ordering::Equal
            }
        })
        .then_with(|| b_key.total_cmp(&a_key))
        .then_with(|| a.score.partial_cmp(&b.score).unwrap_or(core::cmp::Ordering::Equal))
}

/// What a check before an early exit adds to the count of instructions
/// added: as much as five instructions, once for each pair.
///
/// A fix that narrows what a function accepts adds a test and an early
/// return where it fails, as the fix of `luaZ_fill` in Lua does, and adds
/// few instructions. Measured on the backports, this cut the rank sum of
/// the fixes from 2970 to 2489, and on the Ubuntu updates from 304 to 300,
/// with one more first; on the published fixes it moved one fix from row 3
/// to row 5. A larger weight, or more for an edit that removes nothing,
/// lifted Lua further but sank tinyxml2 and more published fixes. See
/// RESEARCH.md, "Checks before an early exit".
fn early_exit_weight(pair: &Match) -> f64 {
    const WEIGHT: f64 = 5.0;
    if pair.early_exits > 0 { WEIGHT } else { 0.0 }
}

/// Report whether a pair turned a call into its bounded form, as `strcmp`
/// into `strncmp`.
///
/// Such a fix adds only the instruction that loads the limit, so a count
/// of the instructions added put the `procd` fix of CVE-2026-30874 on row
/// 18 to 20. Measured on the published fixes, this put it on row 1 for all
/// four builds, and moved no fix of the backports or the Ubuntu updates.
/// See RESEARCH.md, "Calls swapped for their bounded form".
fn bounds_a_call(pair: &Match) -> bool {
    pair.bounded_calls > 0
}

/// Report whether a pair only moved instructions that are not control
/// flow: the shape of a compiler scheduling the same code another way.
///
/// Under LTO, GCC schedules the code of many functions anew in each build:
/// most rows of an arm64 Ubuntu update are such pairs, and one put a
/// libssh fix on row 66. A fix that moves code moves branches or calls,
/// as the fix of CVE-2023-28484 in libxml2 does, so it stays in place.
/// Measured on the Ubuntu updates, this cut the rank sum of the fixes
/// from 342 to 303 and put 2 more in the first five; on the backports it
/// cut it from 3179 to 3035, with the first row and the first five the
/// same. See RESEARCH.md, "The Ubuntu updates, checked again".
fn is_rescheduled(pair: &Match) -> bool {
    pair.changed == Changed::Reordered && !pair.kinds.touches_control_flow()
}

/// How the text report shows a comparison.
#[derive(Copy, Clone, Debug)]
struct TextView<'a> {
    listing: Listing<'a>,
    /// The lowest score at which an unpaired function names its nearest
    /// neighbour.
    near_miss_floor: f64,
    paint: Paint,
}

/// The name of a pair: one name, or `old -> new` for a function renamed.
fn pair_name(pair: &Match, before: &Binary, after: &Binary) -> String {
    let name = name_of(before, pair.before);
    let renamed = name_of(after, pair.after);
    if name == renamed { name } else { format!("{name} -> {renamed}") }
}

fn print_text(diff: &Diff, before: &Binary, after: &Binary, view: TextView<'_>) {
    let TextView { listing, near_miss_floor, paint } = view;
    let shown = listing.pairs(diff);
    let marks = listing.marks;

    if !shown.is_empty() {
        let rows = shown.iter().map(|pair| {
            // The table sizes the column to the widest label, so a rename
            // or a mark cannot push it out of line.
            Row {
                function: marked(pair_name(pair, before, after), marks.of_pair(pair)),
                change: describe(pair.changed),
                score: format!("{:.2}", pair.score),
                edits: describe_edits(pair.edits, paint),
                kinds: describe_kinds(pair.kinds, pair.changed),
                matched_by: describe_confidence(pair.confidence),
            }
        });

        let mut table = Table::new(rows);
        table
            // `rounded` draws no line under the heading, so borrow one from
            // `modern_rounded`, which uses the same corner characters.
            .with(
                Style::rounded()
                    .horizontals([(1, HorizontalLine::inherit(Style::modern_rounded()))]),
            )
            .with(Alignment::left())
            // The score is a number, so it reads better against the decimal
            // point than against the left edge.
            .modify(Columns::one(SCORE_COLUMN), Alignment::right())
            .modify(Rows::first(), paint.pick(Color::BOLD));

        // Only the `CHANGE` cell takes the severity color. A whole colored row
        // buries the one word a reader is looking for, and the counts beside it
        // carry colors of their own. Row 0 is the heading, so the pairs start
        // at row 1.
        for (offset, pair) in shown.iter().enumerate() {
            let cell = (offset + 1, CHANGE_COLUMN);
            table.modify(cell, paint.pick(color_of(pair.changed)));
        }

        println!("{table}");
    }

    // Only the status word takes a color, as in the `CHANGE` column. The name
    // beside it stays plain, so the word is what the eye finds.
    for (index, contents) in listing.unmatched(diff, Side::Gone) {
        let name = marked(name_of(before, index), marks.of_unmatched(Side::Gone, index));
        let gone = paint.pick(REMOVED_COLOR).colorize(unmatched_word("gone", contents));
        let notes = [
            near_miss_note(diff, index, after, near_miss_floor),
            place_note(diff.near_miss(index), after),
        ];
        println!("{name}: {gone}{}", joined_notes(notes));
    }
    for (index, contents) in listing.unmatched(diff, Side::New) {
        let name = marked(name_of(after, index), marks.of_unmatched(Side::New, index));
        let new = paint.pick(ADDED_COLOR).colorize(unmatched_word("new", contents));
        let notes = [
            added_near_miss_note(diff, index, before, near_miss_floor),
            place_note(diff.added_near_miss(index), before),
        ];
        println!("{name}: {new}{}", joined_notes(notes));
    }

    summarize(diff, listing);
}

/// Describe the closest candidate for a function that went unmatched.
///
/// A function can go unmatched because it was removed, or because the two
/// builds compiled it too differently to recognize. The score separates those
/// two, and naming the candidate turns a dead end into somewhere to look.
fn near_miss_note(diff: &Diff, index: usize, after: &Binary, floor: f64) -> Option<String> {
    let miss = diff.near_miss(index)?;
    let best = miss.best?;
    if miss.score < floor {
        return None;
    }
    Some(format!("closest {} at {:.2}", name_of(after, best), miss.score))
}

/// Describe the closest candidate for a function that appears to be new.
///
/// The mirror of [`near_miss_note`]: the candidate is on the first binary. A
/// new function with a close candidate is likely one the cascade could not
/// pair, not truly new code, which is the distinction the finding needed.
fn added_near_miss_note(diff: &Diff, index: usize, before: &Binary, floor: f64) -> Option<String> {
    let miss = diff.added_near_miss(index)?;
    let best = miss.best?;
    if miss.score < floor {
        return None;
    }
    Some(format!("closest {} at {:.2}", name_of(before, best), miss.score))
}

/// Name the unpaired function of the other binary that sits in the same
/// place, between the same two pairs.
///
/// A fix that rewrites a function past any score, or splits it in two, leaves
/// a function gone and another new where it was. The place links the two
/// without a claim that they are one. See [`NearMiss::in_place`].
fn place_note(miss: Option<&NearMiss>, other: &Binary) -> Option<String> {
    Some(format!("same place as {}", name_of(other, miss?.in_place?)))
}

/// The notes that are present, each after a comma.
fn joined_notes<Notes: IntoIterator<Item = Option<String>>>(notes: Notes) -> String {
    notes.into_iter().flatten().map(|note| format!(", {note}")).collect()
}

/// Print one line per function, with no header or alignment.
///
/// A marked function has one more column, last, so a reader of the others
/// keeps working: the sign of a mark and its label, as `◆ fix`.
fn print_compact(diff: &Diff, before: &Binary, after: &Binary, listing: Listing<'_>) {
    let marks = listing.marks;
    let mark_column = |label: Option<&str>| match label {
        None => String::new(),
        Some(label) => format!("\t{MARK_SIGN}{label}").trim_end().to_string(),
    };
    for pair in listing.pairs(diff) {
        // The edit counts go last so a reader of the first four columns keeps
        // working.
        println!(
            "{}\t{}\t{}\t{:.2}\t{}\t{}\t{}{}",
            describe(pair.changed),
            name_of(before, pair.before),
            name_of(after, pair.after),
            pair.score,
            pair.edits.added,
            pair.edits.removed,
            pair.edits.edited,
            mark_column(marks.of_pair(pair)),
        );
    }
    for (index, contents) in listing.unmatched(diff, Side::Gone) {
        // The fourth column holds the near-miss score, so a script reading
        // this format finds it where a matched pair keeps its score.
        let miss = diff.near_miss(index);
        let closest =
            miss.and_then(|miss| miss.best).map(|best| name_of(after, best)).unwrap_or_default();
        let score = miss.map_or(0.0, |miss| miss.score);
        let gone = unmatched_word("gone", contents);
        let mark = mark_column(marks.of_unmatched(Side::Gone, index));
        println!("{gone}\t{}\t{closest}\t{score:.2}\t\t\t{mark}", name_of(before, index));
    }
    for (index, contents) in listing.unmatched(diff, Side::New) {
        // The candidate on the first binary and its score go in the same two
        // columns a removed line uses, so one reader parses both.
        let miss = diff.added_near_miss(index);
        let closest =
            miss.and_then(|miss| miss.best).map(|best| name_of(before, best)).unwrap_or_default();
        let score = miss.map_or(0.0, |miss| miss.score);
        let new = unmatched_word("new", contents);
        let mark = mark_column(marks.of_unmatched(Side::New, index));
        println!("{new}\t{closest}\t{}\t{score:.2}\t\t\t{mark}", name_of(after, index));
    }
}

fn summarize(diff: &Diff, listing: Listing<'_>) {
    let lines = summary_lines(diff, listing);
    // A table or a list comes before the totals, so a blank line parts them.
    if lines.len() > 1 || !nothing_happened(diff) {
        println!();
    }
    for line in lines {
        println!("{line}");
    }
}

/// Report whether nothing changed, went or came.
fn nothing_happened(diff: &Diff) -> bool {
    diff.changed().count() == 0 && diff.removed.is_empty() && diff.added.is_empty()
}

/// The totals of a report, and how many rows it held back, a line each.
fn summary_lines(diff: &Diff, listing: Listing<'_>) -> Vec<String> {
    let (hidden, only) = (listing.hidden, listing.only);
    let changed = diff.changed().count();
    let same = diff.matched.len() - changed;

    // Say so plainly when there is nothing to report. A bare count after an
    // empty table reads like the tool failed.
    if nothing_happened(diff) {
        return vec![format!("No functions changed. {} matched.", diff.matched.len())];
    }

    // A count that disagrees with the table reads like a bug, so say how many
    // rows were held back and how to see them.
    let hidden_retouched = if hidden.retouched == Retouched::Hide {
        diff.changed().filter(|pair| pair.changed != Changed::Data && is_retouched(pair)).count()
    } else {
        0
    };
    // A data region that went or came is a change too, so it counts here.
    let hidden_data = if hidden.data == DataRegions::Hide {
        let changed = diff.changed().filter(|pair| pair.changed == Changed::Data).count();
        let unmatched = diff.removed_contents.iter().chain(&diff.added_contents);
        changed + unmatched.filter(|&&contents| contents == Contents::Data).count()
    } else {
        0
    };

    // A function gone or new has no feature, so `--only` hides each one
    // that the report would list.
    let lacking = if only.is_empty() {
        0
    } else {
        let pairs = diff
            .matched
            .iter()
            .filter(|pair| is_interesting(pair, hidden) && !has_features(pair, only))
            .count();
        let unmatched = diff.removed_contents.iter().chain(&diff.added_contents);
        pairs + unmatched.filter(|&&contents| is_shown_unmatched(contents, hidden)).count()
    };

    let mut lines = vec![format!(
        "{} matched ({same} unchanged, {changed} changed), {} gone, {} new",
        diff.matched.len(),
        diff.removed.len(),
        diff.added.len()
    )];
    if hidden_retouched > 0 {
        lines.push(format!(
            "{hidden_retouched} changed only a constant, hidden. Use --show-retouched to list them."
        ));
    }
    if hidden_data > 0 {
        let regions = if hidden_data == 1 { "region" } else { "regions" };
        lines.push(format!(
            "{hidden_data} data {regions} changed, hidden. Use --show-data to list them."
        ));
    }
    if lacking > 0 {
        lines.push(format!("{lacking} without each feature --only names, hidden."));
    }
    let on_context = diff
        .matched
        .iter()
        .filter(|pair| {
            is_interesting(pair, hidden) && (only.is_empty() || has_features(pair, only))
        })
        .filter(|pair| pair.confidence.evidence() == Evidence::Context)
        .count();
    if on_context > 0 {
        let (pairs, rest, they) = match on_context {
            1 => ("pair", "rests", "its diff"),
            _ => ("pairs", "rest", "their diffs"),
        };
        lines.push(format!(
            "{on_context} changed {pairs} {rest} only on callers, references or place, not on the code. Such pairs are wrong more often than pairs by code: read {they}."
        ));
    }
    if listing.same_high_il > 0 {
        lines.push(format!(
            "{} read the same as high IL, counted as unchanged. Use --show-same-hil to list them.",
            listing.same_high_il
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use hereticus::obj::{Function, Isa};

    use super::*;

    #[test]
    fn a_name_finds_the_one_clone_of_its_function() {
        // ret; ret; ret
        let code = [0xc0, 0x03, 0x5f, 0xd6].repeat(3);
        let mut binary = Binary::parse_raw(&code, 0x1000, Isa::Aarch64).expect("the code reads");
        let first = binary.functions[0].clone();
        let named = |name: &str| Function { name: name.to_string(), ..first.clone() };
        binary.functions = vec![named("expand.constprop.0"), named("expander")];
        assert_eq!(find_function(&binary, "expand"), Some(0));
        assert_eq!(find_function(&binary, "exp"), None);
        assert_eq!(find_function(&binary, ""), None);

        binary.functions.push(named("expand.cold"));
        assert_eq!(find_function(&binary, "expand"), None, "two clones");
        binary.functions.push(named("expand"));
        assert_eq!(find_function(&binary, "expand"), Some(3), "the function itself");
    }

    #[test]
    fn rejects_a_threshold_outside_its_range() {
        assert!(parse_threshold("-0.1").is_err());
        assert!(parse_threshold("1.5").is_err());
        assert!(parse_threshold("not a number").is_err());
    }

    #[test]
    fn accepts_a_threshold_inside_its_range() {
        assert_eq!(parse_threshold("0.0"), Ok(0.0));
        assert_eq!(parse_threshold("0.65"), Ok(0.65));
        assert_eq!(parse_threshold("1.0"), Ok(1.0));
    }

    #[test]
    fn every_change_has_a_description() {
        for change in [
            Changed::No,
            Changed::Reordered,
            Changed::Data,
            Changed::InDetail,
            Changed::Unreadable,
            Changed::Yes,
        ] {
            assert!(!describe(change).is_empty());
        }
    }

    /// Build a pair with a given edit count and score, for the sort tests.
    fn pair_with(edits: Edits, score: f64) -> Match {
        Match { score, edits, ..edited_pair(Changed::Yes) }
    }

    /// A pair that only moved loads and arithmetic goes after the other
    /// changes, however many it moved; one that moved a branch does not.
    #[test]
    fn a_rescheduled_pair_goes_last() {
        let edits = Edits { added: 40, removed: 40, edited: 0 };
        let rescheduled = Match {
            kinds: EditKinds { memory: 40, ..EditKinds::default() },
            ..pair_with(edits, 1.0)
        };
        let rescheduled = Match { changed: Changed::Reordered, ..rescheduled };
        let moved_branch = Match {
            changed: Changed::Reordered,
            kinds: EditKinds { branches: 1, memory: 39, ..EditKinds::default() },
            ..pair_with(edits, 1.0)
        };
        let small = pair_with(Edits { added: 1, removed: 0, edited: 0 }, 0.9);
        let mut shown = vec![&rescheduled, &small, &moved_branch];

        sort_shown(&mut shown, Sort::Added);
        let order: Vec<_> = shown.iter().map(|pair| pair.kinds).collect();
        assert_eq!(order, [moved_branch.kinds, small.kinds, rescheduled.kinds]);
    }

    /// `--sort modified` puts the most-rewritten function first.
    #[test]
    fn sort_by_modified_ranks_by_rewritten_count() {
        let small = pair_with(Edits { added: 0, removed: 0, edited: 1 }, 0.9);
        let large = pair_with(Edits { added: 0, removed: 0, edited: 9 }, 0.9);
        let mut shown = vec![&small, &large];

        sort_shown(&mut shown, Sort::Modified);
        assert_eq!(shown[0].edits.edited, 9, "the largest edit is first");
    }

    /// Each count order ranks by its own column.
    #[test]
    fn each_sort_ranks_by_its_own_column() {
        let grew = pair_with(Edits { added: 5, removed: 0, edited: 0 }, 0.9);
        let shrank = pair_with(Edits { added: 0, removed: 5, edited: 0 }, 0.9);
        let mut shown = vec![&grew, &shrank];

        sort_shown(&mut shown, Sort::Added);
        assert_eq!(shown[0].edits.added, 5, "added ranks by the + column");

        sort_shown(&mut shown, Sort::Removed);
        assert_eq!(shown[0].edits.removed, 5, "removed ranks by the - column");
    }

    /// A call turned into its bounded form goes first under `added`, and
    /// only there.
    #[test]
    fn a_bounded_call_goes_first_under_added() {
        let large = pair_with(Edits { added: 30, removed: 0, edited: 0 }, 0.9);
        let bounded =
            Match { bounded_calls: 1, ..pair_with(Edits { added: 1, removed: 0, edited: 0 }, 1.0) };
        let mut shown = vec![&large, &bounded];

        sort_shown(&mut shown, Sort::Added);
        assert_eq!(shown[0].bounded_calls, 1, "the bounded call is first");
        sort_shown(&mut shown, Sort::Removed);
        sort_shown(&mut shown, Sort::Rare);
        assert_eq!(shown[0].edits.added, 30, "another order ignores it");
    }

    /// A check before an early exit weighs as five instructions added
    /// under `added`, once for each pair.
    #[test]
    fn a_check_before_an_early_exit_weighs_five_instructions() {
        let larger = pair_with(Edits { added: 6, removed: 0, edited: 0 }, 0.9);
        let checked =
            Match { early_exits: 2, ..pair_with(Edits { added: 2, removed: 0, edited: 0 }, 0.9) };
        let mut shown = vec![&larger, &checked];
        sort_shown(&mut shown, Sort::Added);
        assert_eq!(shown[0].edits.added, 2, "2 + 5 is more than 6");

        let much_larger = pair_with(Edits { added: 8, removed: 0, edited: 0 }, 0.9);
        let mut shown = vec![&checked, &much_larger];
        sort_shown(&mut shown, Sort::Added);
        assert_eq!(shown[0].edits.added, 8, "two checks weigh as one");
    }

    /// `--sort hil` counts the smaller of the instructions added and the
    /// new lines of the high IL, so another allocation of the registers,
    /// which adds instructions and no new line, sinks.
    #[test]
    fn sort_by_hil_ranks_by_what_both_views_see_as_new() {
        let moved = Match {
            new_high_il: Some(0),
            ..pair_with(Edits { added: 40, removed: 40, edited: 0 }, 0.9)
        };
        let check = Match {
            new_high_il: Some(3),
            ..pair_with(Edits { added: 5, removed: 0, edited: 0 }, 0.9)
        };
        let mut shown = vec![&moved, &check];
        sort_shown(&mut shown, Sort::Hil);
        assert_eq!(shown[0].edits.added, 5, "the check is first");
        sort_shown(&mut shown, Sort::Added);
        assert_eq!(shown[0].edits.added, 40, "added still ranks by the count");
    }

    #[test]
    fn new_code_is_the_smaller_count() {
        let edits = Edits { added: 5, removed: 0, edited: 0 };
        assert_eq!(new_code(&Match { new_high_il: Some(9), ..pair_with(edits, 0.9) }), 5);
        assert_eq!(new_code(&Match { new_high_il: Some(2), ..pair_with(edits, 0.9) }), 2);
        assert_eq!(new_code(&pair_with(edits, 0.9)), 5, "uncounted, the instructions count");
    }

    /// The rules of `added` hold under `hil`: a bounded call goes first,
    /// and a check before an early exit weighs five.
    #[test]
    fn sort_by_hil_keeps_the_rules_of_added() {
        let large = pair_with(Edits { added: 30, removed: 0, edited: 0 }, 0.9);
        let bounded =
            Match { bounded_calls: 1, ..pair_with(Edits { added: 1, removed: 0, edited: 0 }, 1.0) };
        let mut shown = vec![&large, &bounded];
        sort_shown(&mut shown, Sort::Hil);
        assert_eq!(shown[0].bounded_calls, 1);

        let larger = Match {
            new_high_il: Some(6),
            ..pair_with(Edits { added: 6, removed: 0, edited: 0 }, 0.9)
        };
        let checked = Match {
            early_exits: 1,
            new_high_il: Some(2),
            ..pair_with(Edits { added: 2, removed: 0, edited: 0 }, 0.9)
        };
        let mut shown = vec![&larger, &checked];
        sort_shown(&mut shown, Sort::Hil);
        assert_eq!(shown[0].early_exits, 1, "2 + 5 is more than 6");
    }

    /// `--sort rare` ranks by the weighted additions, not by their count.
    #[test]
    fn sort_by_rare_ranks_by_rarity() {
        let common =
            Match { rarity: 6.0, ..pair_with(Edits { added: 6, removed: 0, edited: 0 }, 0.9) };
        let rare =
            Match { rarity: 9.5, ..pair_with(Edits { added: 4, removed: 0, edited: 0 }, 0.9) };
        let mut shown = vec![&common, &rare];

        sort_shown(&mut shown, Sort::Rare);
        assert_eq!(shown[0].edits.added, 4, "the rarer addition is first");
        sort_shown(&mut shown, Sort::Added);
        assert_eq!(shown[0].edits.added, 6, "added still ranks by the count");
    }

    /// An equal-sized edit is broken by the lowest score, which wants the most
    /// attention.
    #[test]
    fn an_equal_edit_puts_the_least_certain_first() {
        let sure = pair_with(Edits { added: 0, removed: 0, edited: 3 }, 0.95);
        let unsure = pair_with(Edits { added: 0, removed: 0, edited: 3 }, 0.60);
        let mut shown = vec![&sure, &unsure];

        sort_shown(&mut shown, Sort::Modified);
        assert_eq!(shown[0].score, 0.60, "the least certain of an equal edit is first");
    }

    /// The default order leaves the pairs as the library gave them.
    #[test]
    fn sort_by_confidence_keeps_the_order() {
        let first = pair_with(Edits { added: 0, removed: 0, edited: 1 }, 0.9);
        let second = pair_with(Edits { added: 0, removed: 0, edited: 9 }, 0.9);
        let mut shown = vec![&first, &second];

        sort_shown(&mut shown, Sort::Confidence);
        assert_eq!(shown[0].edits.edited, 1, "the library's order is untouched");
    }

    /// Each feature holds for a pair that does only that, and for no other
    /// feature: the pair a fix makes is not taken for another.
    #[test]
    fn each_feature_holds_only_for_what_it_names() {
        let kinds = |kinds: EditKinds| Match { kinds, ..edited_pair(Changed::Yes) };
        let doing = |feature| match feature {
            Feature::AddedCall => kinds(EditKinds { calls_added: 1, ..EditKinds::default() }),
            Feature::RemovedCall => kinds(EditKinds { calls_removed: 1, ..EditKinds::default() }),
            Feature::AddedBranch => kinds(EditKinds { branches_added: 1, ..EditKinds::default() }),
            Feature::RemovedBranch => {
                kinds(EditKinds { branches_removed: 1, ..EditKinds::default() })
            }
            Feature::OtherCallee => kinds(EditKinds { callees: 1, ..EditKinds::default() }),
            Feature::BoundedCall => Match { bounded_calls: 1, ..edited_pair(Changed::Yes) },
            Feature::EarlyExit => Match { early_exits: 1, ..edited_pair(Changed::Yes) },
            Feature::Text => kinds(EditKinds { texts: 1, ..EditKinds::default() }),
            Feature::Constant => kinds(EditKinds { constants: 1, ..EditKinds::default() }),
        };
        for feature in Feature::ALL {
            let pair = doing(feature);
            for other in Feature::ALL {
                assert_eq!(has_feature(&pair, other), other == feature, "{other:?} of {feature:?}");
            }
        }
        assert!(
            !Feature::ALL.iter().any(|&feature| has_feature(&edited_pair(Changed::Yes), feature))
        );
    }

    /// `--only` takes the name each feature gives itself.
    #[test]
    fn each_feature_is_named_as_only_takes_it() {
        for feature in Feature::ALL {
            assert_eq!(Feature::from_str(feature.name(), false), Ok(feature));
        }
        assert_eq!(Feature::value_variants().len(), Feature::ALL.len(), "ALL holds each one");
    }

    /// A pair must have every feature listed, and an empty list asks for
    /// none.
    #[test]
    fn a_pair_has_the_features_only_when_it_has_each() {
        let pair = Match {
            kinds: EditKinds { calls_added: 1, ..EditKinds::default() },
            ..edited_pair(Changed::Yes)
        };
        assert!(has_features(&pair, &[]));
        assert!(has_features(&pair, &[Feature::AddedCall]));
        assert!(!has_features(&pair, &[Feature::AddedCall, Feature::AddedBranch]));
    }

    /// `--only` hides the pairs without the feature, and every function
    /// gone or new, and the summary says how many.
    #[test]
    fn only_lists_the_pairs_with_the_features_and_counts_the_rest() {
        let with_call = Match {
            kinds: EditKinds { calls_added: 1, ..EditKinds::default() },
            ..edited_pair(Changed::Yes)
        };
        let diff = Diff {
            matched: vec![with_call, edited_pair(Changed::Yes)],
            removed: vec![1],
            removed_contents: vec![Contents::Code],
            added: Vec::new(),
            added_contents: Vec::new(),
            near_misses: Vec::new(),
            added_near_misses: Vec::new(),
        };
        let marks = Marks::default();
        let only = [Feature::AddedCall];
        let listing = Listing {
            show_all: false,
            hidden: DEFAULT,
            sort: Sort::Added,
            only: &only,
            marks: &marks,
            same_high_il: 0,
        };

        let shown = listing.pairs(&diff);
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].kinds.calls_added, 1);
        assert!(listing.unmatched(&diff, Side::Gone).is_empty());
        let lines = summary_lines(&diff, listing);
        assert_eq!(lines.last().unwrap(), "2 without each feature --only names, hidden.");
        let unfiltered = Listing { only: &[], ..listing };
        assert!(summary_lines(&diff, unfiltered).iter().all(|line| !line.contains("--only")));
        assert!(summary_lines(&diff, listing).iter().all(|line| !line.contains("high IL")));
        let settled = Listing { same_high_il: 3, ..listing };
        assert_eq!(
            summary_lines(&diff, settled).last().unwrap(),
            "3 read the same as high IL, counted as unchanged. Use --show-same-hil to list them."
        );
    }

    /// The summary counts the changed pairs that rest only on context, and
    /// says nothing where each rests on the code or did not change.
    #[test]
    fn the_summary_counts_the_changed_pairs_that_rest_on_context() {
        let by =
            |confidence: Confidence, changed: Changed| Match { confidence, ..edited_pair(changed) };
        let diff_of = |matched: Vec<Match>| Diff {
            matched,
            removed: Vec::new(),
            removed_contents: Vec::new(),
            added: Vec::new(),
            added_contents: Vec::new(),
            near_misses: Vec::new(),
            added_near_misses: Vec::new(),
        };
        let marks = Marks::default();
        let listing = Listing {
            show_all: false,
            hidden: DEFAULT,
            sort: Sort::Added,
            only: &[],
            marks: &marks,
            same_high_il: 0,
        };
        let note = |diff: &Diff| {
            summary_lines(diff, listing).into_iter().find(|line| line.contains("not on the code"))
        };

        let two = diff_of(vec![
            by(Confidence::SameCallers, Changed::Yes),
            by(Confidence::SameLayout, Changed::Yes),
            by(Confidence::Similar, Changed::Yes),
        ]);
        assert!(note(&two).unwrap().starts_with("2 changed pairs rest only on callers"));
        let one = diff_of(vec![by(Confidence::SameReferences, Changed::Yes)]);
        assert!(note(&one).unwrap().starts_with("1 changed pair rests only on"));
        assert!(note(&one).unwrap().ends_with("read its diff."));

        let unchanged = diff_of(vec![
            by(Confidence::SameCallers, Changed::No),
            by(Confidence::Similar, Changed::Yes),
        ]);
        assert_eq!(note(&unchanged), None);
    }

    /// Build a pair that scores below a perfect match and rewrote one
    /// instruction, so only its [`Changed`] decides whether it is shown.
    fn edited_pair(changed: Changed) -> Match {
        Match {
            rarity: 0.0,
            bounded_calls: 0,
            early_exits: 0,
            new_high_il: None,
            before: 0,
            after: 0,
            confidence: Confidence::IdenticalCode,
            score: 0.9,
            changed,
            edits: Edits { added: 0, removed: 0, edited: 1 },
            kinds: EditKinds { other: 1, ..EditKinds::default() },
        }
    }

    /// Build a pair that changed nothing but a constant.
    fn retouched_pair(changed: Changed) -> Match {
        Match { score: 1.0, edits: Edits::default(), ..edited_pair(changed) }
    }

    /// A lone changed constant is left to the `CHANGE` column to report.
    #[test]
    fn a_constant_alone_does_not_repeat_the_change_column() {
        let kinds = EditKinds { constants: 1, ..EditKinds::default() };
        assert_eq!(describe_kinds(kinds, Changed::InDetail), "-");
    }

    /// The same for a difference that sits in unreadable bytes.
    #[test]
    fn unreadable_bytes_alone_do_not_repeat_the_change_column() {
        let kinds = EditKinds { opaque: 3, ..EditKinds::default() };
        assert_eq!(describe_kinds(kinds, Changed::Unreadable), "-");
    }

    /// A second kind makes the whole list worth printing.
    ///
    /// `changed unread` says the difference is unreadable, but it cannot say a
    /// branch went with it, so the column speaks up.
    #[test]
    fn a_second_kind_brings_the_list_back() {
        let kinds = EditKinds { opaque: 3, branches: 1, ..EditKinds::default() };
        assert_eq!(describe_kinds(kinds, Changed::Unreadable), "1 branch, 3 unread");
    }

    /// A constant inside a larger rewrite is the case the column exists for.
    ///
    /// Here `CHANGE` says only `changed`, so nothing else reports the value.
    #[test]
    fn a_constant_inside_a_rewrite_is_still_named() {
        let kinds = EditKinds { constants: 1, branches: 2, ..EditKinds::default() };
        assert_eq!(describe_kinds(kinds, Changed::Yes), "2 branch, 1 const");
    }

    /// The suppression follows the `CHANGE` word, not the kind alone.
    ///
    /// A lone constant under a plain `changed` is not a repeat of anything, so
    /// it must still be named.
    #[test]
    fn a_constant_under_a_plain_change_is_not_suppressed() {
        let kinds = EditKinds { constants: 1, ..EditKinds::default() };
        assert_eq!(describe_kinds(kinds, Changed::Yes), "1 const");
    }

    /// Plain data instructions never reach the column.
    #[test]
    fn other_instructions_are_left_out() {
        let kinds = EditKinds { other: 12, ..EditKinds::default() };
        assert_eq!(describe_kinds(kinds, Changed::Yes), "-");
    }

    /// What the report hides when no flag asks for more.
    const DEFAULT: Hidden = Hidden { retouched: Retouched::Hide, data: DataRegions::Hide };

    /// Data that went or came is hidden by the flag that hides changed data,
    /// and code never is.
    #[test]
    fn unmatched_data_is_hidden_as_changed_data_is() {
        assert!(is_shown_unmatched(Contents::Code, DEFAULT));
        assert!(!is_shown_unmatched(Contents::Data, DEFAULT));
        assert!(is_shown_unmatched(Contents::Data, Hidden { data: DataRegions::Show, ..DEFAULT }));
        assert!(
            !is_shown_unmatched(Contents::Data, Hidden { retouched: Retouched::Show, ..DEFAULT }),
            "--show-retouched does not show data"
        );
    }

    #[test]
    fn unmatched_data_says_it_is_data() {
        assert_eq!(unmatched_word("gone", Contents::Code), "gone");
        assert_eq!(unmatched_word("gone", Contents::Data), "gone data");
        assert_eq!(unmatched_word("new", Contents::Data), "new data");
    }

    /// Only unchanged functions and quiet changes are hidden when a reader
    /// wants changes.
    #[test]
    fn unchanged_functions_are_the_only_ones_hidden() {
        let shown = |changed| is_interesting(&edited_pair(changed), DEFAULT);

        assert!(!shown(Changed::No));
        assert!(!shown(Changed::Data), "data is hidden too, by its own flag");
        assert!(shown(Changed::Reordered));
        assert!(shown(Changed::InDetail));
        assert!(shown(Changed::Unreadable));
        assert!(shown(Changed::Yes));
    }

    /// A function that only changed a constant is held back by default.
    #[test]
    fn a_retouched_function_is_hidden_unless_asked_for() {
        let pair = retouched_pair(Changed::InDetail);

        assert!(is_retouched(&pair));
        assert!(!is_interesting(&pair, DEFAULT), "hidden by default");
        assert!(
            is_interesting(&pair, Hidden { retouched: Retouched::Show, ..DEFAULT }),
            "--show-retouched lists it"
        );
        assert!(
            !is_interesting(&pair, Hidden { data: DataRegions::Show, ..DEFAULT }),
            "--show-data does not"
        );
    }

    /// A pair that looks like data is held back by default, even with a
    /// perfect score, and `--show-data` lists it.
    #[test]
    fn a_data_region_is_hidden_unless_asked_for() {
        for pair in [edited_pair(Changed::Data), retouched_pair(Changed::Data)] {
            assert!(!is_interesting(&pair, DEFAULT), "hidden by default");
            assert!(
                !is_interesting(&pair, Hidden { retouched: Retouched::Show, ..DEFAULT }),
                "--show-retouched does not list it"
            );
            assert!(
                is_interesting(&pair, Hidden { data: DataRegions::Show, ..DEFAULT }),
                "--show-data lists it"
            );
        }
    }

    /// A rewritten instruction is a real edit whatever the pair scores.
    ///
    /// `do_mount` in a measured kernel pair scores 1.00 and rewrote
    /// one instruction. Hiding it would lose a real finding.
    #[test]
    fn a_perfect_score_with_an_edit_is_still_shown() {
        let pair = Match { score: 1.0, ..edited_pair(Changed::Yes) };

        assert!(!is_retouched(&pair), "an edited instruction is not a retouch");
        assert!(is_interesting(&pair, DEFAULT));
    }

    /// A pair below a perfect score differs in shape, so it is shown even
    /// when its counts round to nothing.
    #[test]
    fn an_imperfect_score_without_counts_is_still_shown() {
        let pair = Match { score: 0.9, edits: Edits::default(), ..edited_pair(Changed::Yes) };

        assert!(!is_retouched(&pair));
        assert!(is_interesting(&pair, DEFAULT));
    }

    /// The two flags that do not ask about the terminal always agree.
    #[test]
    fn the_color_flag_overrides_what_standard_output_is() {
        assert_eq!(Paint::resolve(When::Always), Paint::On);
        assert_eq!(Paint::resolve(When::Never), Paint::Off);
    }

    /// A test suite captures standard output through a pipe, so `Auto` must
    /// decide against color while these tests run.
    #[test]
    fn auto_gives_no_color_when_standard_output_is_not_a_terminal() {
        assert_eq!(Paint::resolve(When::Auto), Paint::Off);
    }

    /// The places of lines at `0x10 + 4 * index`, each with its depth and
    /// the index of the line it jumps to.
    fn places_of(lines: &[(usize, Option<u64>)]) -> Vec<hereticus::matching::LinePlace> {
        (0..)
            .zip(lines)
            .map(|(index, &(depth, jump))| hereticus::matching::LinePlace {
                address: 0x10 + 4 * index,
                depth,
                jump: jump.map(|to| 0x10 + 4 * to),
            })
            .collect()
    }

    /// `--diff` draws the jumps of a function at the left, as the TUI does,
    /// and indents the IL by its depth.
    #[test]
    fn a_diff_draws_each_jump_from_its_line_to_its_target() {
        let lines = [
            DiffLine::Same("if (r0 == 0) goto $+0xc".into()),
            DiffLine::Same("r1 = 1".into()),
            DiffLine::Removed("r2 = 2".into()),
            DiffLine::Added("r2 = 3".into()),
            DiffLine::Same("return".into()),
        ];
        let before = places_of(&[(0, Some(3)), (1, None), (1, None), (0, None)]);
        let after = places_of(&[(0, Some(3)), (1, None), (1, None), (0, None)]);
        let places = tui::Places { before, after };
        assert_eq!(
            diff_rows(&lines, &places, View::Il, Paint::Off),
            [
                "┌───<   if (r0 == 0) goto $+0xc",
                "│         r1 = 1",
                "│     -   r2 = 2",
                "│     +   r2 = 3",
                "└───>   return",
            ]
        );
    }

    /// A function with no jump prints as a plain patch.
    #[test]
    fn a_diff_with_no_jump_shows_no_lines_at_the_left() {
        let lines = [DiffLine::Same("r0 = 1".into()), DiffLine::Added("return".into())];
        let places = tui::Places {
            before: places_of(&[(0, None)]),
            after: places_of(&[(0, None), (0, None)]),
        };
        assert_eq!(diff_rows(&lines, &places, View::Il, Paint::Off), ["  r0 = 1", "+ return"]);
        assert!(diff_rows(&[], &tui::Places::default(), View::Il, Paint::Off).is_empty());
    }

    /// A block of code that moved prints gray, and a line that changed
    /// prints red or green.
    #[test]
    fn a_block_that_moved_prints_gray() {
        let mut lines: Vec<DiffLine> =
            ["a", "b", "c"].iter().map(|text| DiffLine::Removed(text.to_string())).collect();
        lines.push(DiffLine::Same("x".into()));
        lines.extend(["a", "b", "c"].iter().map(|text| DiffLine::Added(text.to_string())));
        lines.push(DiffLine::Added("d".into()));
        let places =
            tui::Places { before: places_of(&[(0, None); 4]), after: places_of(&[(0, None); 5]) };
        let rows = diff_rows(&lines, &places, View::Il, Paint::On);
        let gray = Paint::On.pick(GUTTER_COLOR).colorize("- a").to_string();
        let green = Paint::On.pick(ADDED_COLOR).colorize("+ d").to_string();
        assert_eq!(rows[0], gray);
        assert_eq!(rows[7], green);
        let plain = diff_rows(&lines, &places, View::Il, Paint::Off);
        assert_eq!(plain[0], "- a", "the sign stays");
    }

    /// The line of an added jump takes the color of an added line.
    #[test]
    fn the_line_of_a_changed_jump_takes_the_color_of_the_change() {
        let lines = [DiffLine::Added("goto $+0x8".into()), DiffLine::Same("return".into())];
        let places = tui::Places {
            before: places_of(&[(0, None)]),
            after: places_of(&[(0, Some(1)), (0, None)]),
        };
        let rows = diff_rows(&lines, &places, View::Il, Paint::On);
        let green = Paint::On.pick(ADDED_COLOR).colorize("<").to_string();
        assert!(rows[0].contains(&green), "{rows:?}");
    }

    /// An unpainted report must write no escape codes at all.
    #[test]
    fn no_color_prints_nothing_around_the_text() {
        let painted = Paint::On.pick(Color::FG_RED).colorize("do_mount").to_string();
        let plain = Paint::Off.pick(Color::FG_RED).colorize("do_mount").to_string();

        assert_eq!(plain, "do_mount");
        assert_ne!(painted, plain, "a painted cell carries escape codes");
    }

    /// The counts read the same with color as without.
    #[test]
    fn color_does_not_change_what_the_counts_say() {
        let edits = Edits { added: 1, removed: 2, edited: 3 };

        assert_eq!(describe_edits(edits, Paint::Off), "1/2/3");
        assert_eq!(describe_edits(Edits::default(), Paint::Off), "-");
        // A dash is not a count, so no color applies to it.
        assert_eq!(describe_edits(Edits::default(), Paint::On), "-");
    }

    /// Each count carries the color of its own kind.
    ///
    /// Coloring the three numbers alike would waste the column: the point is
    /// to tell an addition from a removal at a glance.
    #[test]
    fn each_count_carries_its_own_color() {
        let painted = describe_edits(Edits { added: 1, removed: 2, edited: 3 }, Paint::On);

        assert!(painted.contains(&ADDED_COLOR.colorize("1").to_string()));
        assert!(painted.contains(&REMOVED_COLOR.colorize("2").to_string()));
        assert!(painted.contains(&EDITED_COLOR.colorize("3").to_string()));
        // The separators stay plain, so the field still reads as one value.
        assert_eq!(painted.matches('/').count(), 2);
    }

    /// Each kind of change must be told apart by color.
    ///
    /// Two kinds sharing a color would hide the difference the report exists
    /// to show.
    #[test]
    fn every_change_has_its_own_color() {
        let changes = [
            Changed::No,
            Changed::Reordered,
            Changed::Data,
            Changed::InDetail,
            Changed::Unreadable,
            Changed::Yes,
        ];

        for (index, change) in changes.iter().enumerate() {
            for other in &changes[index + 1..] {
                assert_ne!(
                    color_of(*change).colorize("x").to_string(),
                    color_of(*other).colorize("x").to_string(),
                    "{change:?} and {other:?} must not share a color"
                );
            }
        }
    }
}
