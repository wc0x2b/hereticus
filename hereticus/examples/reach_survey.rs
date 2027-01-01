//! Measure how far a reverse, table-aware reach search gets on real kernels.
//!
//! The direct search (`reach::Routes`) follows only calls that the code shows.
//! On a kernel that reaches 20-23% of named functions, because the rest run
//! through tables of function pointers. This harness adds one rule: if a
//! reachable function forms the address of a pointer table, the functions in
//! that table become reachable too. It reports how far that raises the reach,
//! and how many functions each such table step pulls in.
//!
//! Run: `cargo run --release --example reach_survey -- <kernel dir> ...`
//! Each dir holds `image.bin`, `base` (hex load address) and `System.map`.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use hereticus::ioctls::ioctl_handlers;
use hereticus::obj::{Binary, Isa};
use hereticus::reach::Routes;
use hereticus::references::{Destination, references_of};
use hereticus::syscalls::syscall_tables;
use hereticus::xrefs::{code_address, function_at};
use rayon::prelude::*;

#[global_allocator]
static A: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// The most bytes from the base of a struct to a function pointer that belongs
/// to it. A kernel struct with function pointers (`file_operations`) is a few
/// hundred bytes; beyond this a pointer belongs to a later object.
const LARGEST_STRUCT: u64 = 0x800;

/// The most functions a struct may hold to follow it. The kallsyms and ksymtab
/// arrays list most of the kernel; to follow one would call everything
/// reachable, which is no finding.
const LARGEST_TABLE: usize = 256;

fn main() {
    println!(
        "{:28} {:>7} {:>8} {:>8} {:>8}  {}",
        "kernel", "funcs", "direct", "+tables", "tables", "median table step (funcs pulled in)"
    );
    for dir in std::env::args().skip(1) {
        survey(&dir);
    }
}

fn survey(dir: &str) {
    let name = dir.rsplit('/').next().unwrap_or(dir).to_string();
    let isa = isa_of(&name);
    let image = std::fs::read(format!("{dir}/image.bin")).expect("image.bin reads");
    let base_text = std::fs::read_to_string(format!("{dir}/base")).expect("base reads");
    let base = parse_hex(base_text.trim());
    let binary = Binary::parse_raw(&image, base, isa).expect("the image reads");

    let starts = start_functions(&binary);
    let formed = formed_addresses(&binary);
    let structs = struct_members(&binary, &formed);
    let routes = Routes::from_functions(&binary, &starts).expect("a start names one place");
    let (reached, steps) = reach_with_tables(&binary, &starts, &formed, &structs);

    let total = binary.functions.len();
    let direct =
        binary.functions.iter().filter(|f| routes.to(&binary, f.address).is_some()).count();
    let possible: HashSet<usize> =
        structs.values().flatten().copied().chain(reached.iter().copied()).collect();
    let mut pulled: Vec<usize> = steps.values().copied().collect();
    pulled.sort_unstable();
    let median = if pulled.is_empty() { 0 } else { pulled[pulled.len() / 2] };
    println!(
        "{name:28} {total:>7} {:>7.0}% {:>7.0}% {:>8.0}%  steps {} (median {}, largest {})",
        percent(direct, total),
        percent(reached.len(), total),
        percent(possible.len(), total),
        structs.len(),
        median,
        pulled.last().copied().unwrap_or(0),
    );

    check_known(dir, &binary, &routes, &reached, &possible);
}

/// The functions that untrusted input first reaches: the syscall handlers and
/// the `ioctl` handlers.
fn start_functions(binary: &Binary) -> Vec<usize> {
    let mut addresses: BTreeSet<u64> = BTreeSet::new();
    for table in syscall_tables(&binary.links, binary.isa) {
        for &handler in &table.handlers {
            addresses.insert(code_address(binary, handler));
        }
    }
    for handler in ioctl_handlers(binary) {
        addresses.insert(handler.address);
    }
    addresses
        .into_iter()
        .filter_map(|address| function_at(&binary.functions, address))
        .filter(|&index| binary.functions[index].address == address_of(binary, index))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn address_of(binary: &Binary, index: usize) -> u64 {
    binary.functions[index].address
}

/// For each function, the addresses that its code forms. A struct whose base
/// a function forms is a table step from that function.
fn formed_addresses(binary: &Binary) -> Vec<Vec<u64>> {
    (0..binary.functions.len())
        .into_par_iter()
        .map(|index| {
            references_of(binary, index)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|reference| match reference.to {
                    Destination::Address(address) => Some(address),
                    _ => None,
                })
                .collect()
        })
        .collect()
}

/// The function pointers held in each struct, by its base address. A struct
/// base is an address that some function forms; a function pointer belongs to
/// the nearest base at or before it, within [`LARGEST_STRUCT`] bytes.
fn struct_members(binary: &Binary, formed: &[Vec<u64>]) -> BTreeMap<u64, Vec<usize>> {
    let bases: Vec<u64> =
        formed.iter().flatten().copied().collect::<BTreeSet<_>>().into_iter().collect();
    let width = binary.isa.address_width();
    let at_start = |value: u64| {
        let address = code_address(binary, value);
        function_at(&binary.functions, address).filter(|&i| binary.functions[i].address == address)
    };
    let mut members: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (address, value) in binary.links.words(width, binary.isa.byte_order()) {
        let Some(index) = at_start(value) else { continue };
        let before = bases.partition_point(|&base| base <= address);
        if before == 0 {
            continue;
        }
        let base = bases[before - 1];
        if address - base < LARGEST_STRUCT {
            members.entry(base).or_default().push(index);
        }
    }
    members
}

/// Follow calls from `starts`, and, each time a reached function forms the base
/// of a struct, the function pointers in that struct. Give the reached set and,
/// for each struct that a step followed, how many new functions it pulled in.
fn reach_with_tables(
    binary: &Binary,
    starts: &[usize],
    formed: &[Vec<u64>],
    structs: &BTreeMap<u64, Vec<usize>>,
) -> (HashSet<usize>, HashMap<u64, usize>) {
    let mut reached: HashSet<usize> = starts.iter().copied().collect();
    let mut steps: HashMap<u64, usize> = HashMap::new();
    let mut frontier: Vec<usize> = starts.to_vec();
    while !frontier.is_empty() {
        let routes = Routes::from_functions(binary, &frontier).expect("a start names one place");
        let mut next: Vec<usize> = Vec::new();
        for (index, function) in binary.functions.iter().enumerate() {
            if routes.to(binary, function.address).is_none() {
                continue;
            }
            if reached.insert(index) {
                next.push(index);
            }
            for &address in &formed[index] {
                let Some(members) = structs.get(&address) else { continue };
                if members.len() > LARGEST_TABLE || steps.contains_key(&address) {
                    continue;
                }
                let mut pulled = 0;
                for &member in members {
                    if reached.insert(member) {
                        next.push(member);
                        pulled += 1;
                    }
                }
                steps.insert(address, pulled);
            }
        }
        frontier = next;
    }
    (reached, steps)
}

/// Check a few calls that a kernel is known to make through a table, by the
/// names in `System.map`: the start must not reach the target by a direct
/// call, but must reach it once tables are followed.
fn check_known(
    dir: &str,
    binary: &Binary,
    routes: &Routes,
    reached: &HashSet<usize>,
    possible: &HashSet<usize>,
) {
    let cases = [
        ("vfs_read", "ext4_file_read_iter"),
        ("vfs_write", "ext4_file_write_iter"),
        ("sock_sendmsg", "tcp_sendmsg"),
        ("sock_recvmsg", "tcp_recvmsg"),
    ];
    let Ok(map) = std::fs::read_to_string(format!("{dir}/System.map")) else { return };
    let address_of: HashMap<&str, u64> = map
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let address = parse_hex(parts.next()?);
            let _kind = parts.next()?;
            Some((parts.next()?, address))
        })
        .collect();
    for (from, to) in cases {
        let (Some(&_from), Some(&to_address)) = (address_of.get(from), address_of.get(to)) else {
            continue;
        };
        let to_index = function_at(&binary.functions, code_address(binary, to_address));
        let verdict = match to_index {
            None => "no function".to_string(),
            Some(index) if routes.to(binary, binary.functions[index].address).is_some() => {
                "direct (unexpected)".to_string()
            }
            Some(index) if reached.contains(&index) => "reached by table".to_string(),
            Some(index) if possible.contains(&index) => "possible (in an ops struct)".to_string(),
            Some(index) => format!("missed ({})", why_missed(binary, index)),
        };
        println!("    {from} -> {to}: {verdict}");
    }
}

/// Why the reach search does not connect to a function: is its address held in
/// data as a function pointer at all, and if so, who forms the base of the
/// struct that holds it.
fn why_missed(binary: &Binary, index: usize) -> String {
    let target = binary.functions[index].address;
    let width = binary.isa.address_width();
    let held_at: Vec<u64> = binary
        .links
        .words(width, binary.isa.byte_order())
        .filter(|&(_, value)| code_address(binary, value) == target)
        .map(|(address, _)| address)
        .collect();
    if held_at.is_empty() {
        return "not a function pointer in data".to_string();
    }
    let formers: usize = (0..binary.functions.len())
        .into_par_iter()
        .filter(|&former| {
            references_of(binary, former).unwrap_or_default().iter().any(|reference| {
                matches!(reference.to, Destination::Address(base)
                    if held_at.iter().any(|&at| (base..base + LARGEST_STRUCT).contains(&at)))
            })
        })
        .count();
    format!("held at {} slot(s), {formers} function(s) form the struct base", held_at.len())
}

fn isa_of(name: &str) -> Isa {
    let bare = name.trim_start_matches("openwrt-");
    let by_prefix = [
        ("aarch64", Isa::Aarch64),
        ("arm32-be", Isa::Arm32Be32),
        ("arm32", Isa::Arm32),
        ("mips32-be", Isa::Mips32Be),
        ("mips32", Isa::Mips32),
        ("powerpc64", Isa::PowerPc),
        ("powerpc", Isa::PowerPc),
        ("x86-64", Isa::X86_64),
        ("x86", Isa::X86),
    ];
    by_prefix.iter().find(|(prefix, _)| bare.starts_with(prefix)).expect("a known isa").1
}

fn parse_hex(text: &str) -> u64 {
    u64::from_str_radix(text.trim().trim_start_matches("0x"), 16).expect("a hex number")
}

fn percent(part: usize, whole: usize) -> f64 {
    if whole == 0 { 0.0 } else { 100.0 * part as f64 / whole as f64 }
}
