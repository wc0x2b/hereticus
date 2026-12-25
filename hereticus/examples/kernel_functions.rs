//! Score the functions found in the kernels of `fixtures/kernels.py` against
//! the symbols of each, with the names that the kernel holds and without.
//!
//! ```sh
//! cargo run --release -p hereticus --example kernel_functions -- aarch64-6.6.142 [--list | --named]
//! ```
//!
//! `--list` prints each start that was missed or invented without names.
//! `--named` scores only with the names, for a kernel that takes too much
//! memory or time without.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::Path;
use std::time::Instant;

use hereticus::obj::{Binary, Isa};

/// Opens the banner that a kernel is known by. Without it, the names that
/// the kernel holds are not read.
const BANNER: &[u8] = b"Linux version ";

/// The instruction set of a kernel, from the name of its folder.
fn isa_of(kernel: &str) -> Option<Isa> {
    let sets = [
        ("x86-64-", Isa::X86_64),
        ("x86-", Isa::X86),
        ("aarch64-", Isa::Aarch64),
        // The one of the corpus is for an ARMv5, whose code is big-endian too.
        ("arm32-be-", Isa::Arm32Be32),
        ("arm32-", Isa::Arm32),
        ("mips32-be-", Isa::Mips32Be),
        ("mips32-", Isa::Mips32),
        ("powerpc64-le-", Isa::PowerPc64Le),
        ("powerpc64-", Isa::PowerPc64),
        ("mips64-be-", Isa::Mips64Be),
        ("powerpc-", Isa::PowerPc),
        ("riscv64-", Isa::RiscV64),
    ];
    let name = kernel.strip_prefix("openwrt-").unwrap_or(kernel);
    sets.into_iter().find(|(prefix, _)| name.starts_with(prefix)).map(|(_, isa)| isa)
}

fn without_names(image: &[u8]) -> Vec<u8> {
    let mut image = image.to_vec();
    let banners: Vec<usize> =
        (0..image.len()).filter(|&at| image[at..].starts_with(BANNER)).collect();
    for at in banners {
        image[at] = b'l';
    }
    image
}

/// The ranges that `map` says hold code: the text, and the text that runs
/// only at the start. Old kernels put data in the section of the second, and
/// mark it as code.
fn code_of(map: &str) -> Vec<Range<u64>> {
    let address_of = |wanted: &str| {
        map.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            let address = u64::from_str_radix(fields.next()?, 16).ok()?;
            (fields.nth(1)? == wanted).then_some(address)
        })
    };
    [("_text", "_etext"), ("_sinittext", "_einittext")]
        .into_iter()
        .filter_map(|(start, end)| Some(address_of(start)?..address_of(end)?))
        .collect()
}

/// The code symbols of `map` by address.
fn truth_of(map: &str) -> BTreeMap<u64, &str> {
    map.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address = u64::from_str_radix(fields.next()?, 16).ok()?;
            let is_code = matches!(fields.next()?, "t" | "T" | "w" | "W");
            let name = fields.next()?;
            // On ARM and AArch64, `$a` and `$x` mark code after data inside a
            // function too, and no name of C holds a `$`.
            (is_code && !name.contains('$')).then_some((address, name))
        })
        .collect()
}

/// Report whether `name` is that of the padding before a function, which the
/// build of an x86 kernel names apart from the function.
fn is_padding(name: &str) -> bool {
    name.starts_with("__pfx_") || name.starts_with("__cfi_")
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let lists = arguments.iter().any(|argument| argument == "--list");
    let named_only = arguments.iter().any(|argument| argument == "--named");
    let home = std::env::var("HOME").expect("HOME is set");
    for kernel in arguments.iter().filter(|argument| !argument.starts_with("--")) {
        let folder = Path::new(&home).join(".cache/hereticus-kernels").join(kernel);
        let read = |name: &str| {
            std::fs::read(folder.join(name))
                .unwrap_or_else(|error| panic!("{kernel}/{name}: {error}"))
        };
        let image = read("image.bin");
        let base = String::from_utf8(read("base")).expect("a base");
        let base = u64::from_str_radix(base.trim().trim_start_matches("0x"), 16).expect("hex");
        let map = String::from_utf8_lossy(&read("System.map")).into_owned();
        let code = code_of(&map);
        let in_code = |at: &u64| code.iter().any(|range| range.contains(at));
        let (padding, truth): (BTreeMap<u64, &str>, BTreeMap<u64, &str>) = truth_of(&map)
            .into_iter()
            .filter(|(at, _)| in_code(at))
            .partition(|(_, name)| is_padding(name));
        let isa = isa_of(kernel).unwrap_or_else(|| panic!("no instruction set for {kernel}"));
        let blind = (!named_only).then(|| ("blind", without_names(&image)));
        for (mode, image) in blind.into_iter().chain([("named", image)]) {
            let start = Instant::now();
            let binary = Binary::parse_raw(&image, base, isa).expect("the kernel reads");
            let time = start.elapsed().as_secs_f64();
            let (found, in_data): (BTreeSet<u64>, BTreeSet<u64>) = binary
                .functions
                .iter()
                .map(|function| function.address)
                .filter(|at| !padding.contains_key(at))
                .partition(in_code);
            let hit = found.iter().filter(|at| truth.contains_key(at)).count();
            println!(
                "{kernel:28} {mode} symbols {:6} found {hit:6} ({:5.1}%) other starts {:6} in data {:6} {time:6.1}s",
                truth.len(),
                100.0 * hit as f64 / truth.len() as f64,
                found.len() - hit,
                in_data.len(),
            );
            if lists && mode == "blind" {
                truth
                    .iter()
                    .filter(|(at, _)| !found.contains(at))
                    .for_each(|(at, name)| println!("missed {at:#x} {name}"));
                found
                    .iter()
                    .filter(|at| !truth.contains_key(at))
                    .filter_map(|at| Some((at, truth.range(..at).next_back()?)))
                    .for_each(|(at, (start, name))| {
                        println!("invented {at:#x} {name}+{:#x}", at - start);
                    });
            }
        }
    }
}
