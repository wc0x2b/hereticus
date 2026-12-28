//! Find the syscall tables of shipped kernels with no symbols, and check each
//! slot against the symbols of their builds.
//!
//! The kernels are in ~/.cache/hereticus-kernels, a folder for each with
//! `image.bin`, `base` and `System.map`, as `fixtures/kernels.py` leaves them.
//! `just quick-test` skips this file. A kernel that is not there is left out
//! with a message.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use hereticus::callee::Links;
use hereticus::obj::Isa;
use hereticus::syscalls::{Abi, SyscallTable, handler_names, syscall_tables};
use rayon::prelude::*;

/// The symbols of a kernel.
struct SystemMap(BTreeMap<u64, Vec<String>>);

impl SystemMap {
    /// Read an address, a letter and a name from each line.
    fn read(map: &str) -> Self {
        let mut names: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        for line in map.lines() {
            let mut fields = line.split_whitespace();
            let Some(Ok(address)) = fields.next().map(|hex| u64::from_str_radix(hex, 16)) else {
                continue;
            };
            if let Some(name) = fields.nth(1) {
                names.entry(address).or_default().push(name.to_string());
            }
        }
        Self(names)
    }

    fn names_at(&self, address: u64) -> &[String] {
        self.0.get(&address).map_or(&[], Vec::as_slice)
    }

    /// The address of each syscall table, in order, with how many bytes it
    /// has up to the next symbol.
    fn tables(&self) -> Vec<(u64, u64)> {
        const TABLES: [&str; 4] = [
            "sys_call_table",
            "compat_sys_call_table",
            "ia32_sys_call_table",
            "sys_oabi_call_table",
        ];
        self.0
            .iter()
            .filter(|(_, names)| names.iter().any(|name| TABLES.contains(&name.as_str())))
            .map(|(&address, _)| {
                let next = self.0.range(address + 1..).next().expect("a symbol ends the table");
                (address, next.0 - address)
            })
            .collect()
    }
}

fn load(kernel: &str, isa: Isa) -> Option<(Links, SystemMap)> {
    let home = std::env::var_os("HOME")?;
    let folder = PathBuf::from(home).join(".cache/hereticus-kernels").join(kernel);
    let image = std::fs::read(folder.join("image.bin")).ok()?;
    let base = std::fs::read_to_string(folder.join("base")).ok()?;
    let base = u64::from_str_radix(base.trim().trim_start_matches("0x"), 16).expect("an address");
    let map = std::fs::read(folder.join("System.map")).ok()?;
    let map = SystemMap::read(&String::from_utf8_lossy(&map));
    Some((Links::of_raw_image(base, &image, isa), map))
}

/// The name of the function in the kernel, where it is not that of the
/// syscall. `umount2` is `sys_umount`, and `lchown32` is `sys_lchown`.
fn function_name(syscall: &str) -> &str {
    match syscall {
        "umount2" => "umount",
        "_newselect" => "select",
        "ugetrlimit" => "getrlimit",
        "oldstat" => "stat",
        "oldfstat" => "fstat",
        "oldlstat" => "lstat",
        "oldolduname" | "unused59" => "olduname",
        "olduname" | "unused109" => "uname",
        "arm_fadvise64_64" => "fadvise64_64",
        "arm_sync_file_range" => "sync_file_range2",
        "mmap2" => "mmap",
        "vm86old" => "vm86",
        "preadv2" => "preadv",
        "pwritev2" => "pwritev",
        _ => ["_time64", "32", "64"]
            .iter()
            .find_map(|end| syscall.strip_suffix(end))
            .unwrap_or(syscall),
    }
}

/// Where the code at `address` goes on, where it is an entry of the table
/// that clang makes for control-flow integrity: an AArch64 `b`.
fn after_jump(links: &Links, address: u64) -> Option<u64> {
    let bytes = links.bytes_at(address)?.get(..8)?;
    bytes.as_chunks().0.iter().zip([address, address + 4]).find_map(|(&word, at)| {
        let word = u32::from_le_bytes(word);
        let distance = i64::from((word << 6).cast_signed() >> 4);
        (word >> 26 == 0b00_0101).then(|| at.wrapping_add_signed(distance))
    })
}

/// The slots of `table` whose symbol does not hold the name of the syscall.
fn misnamed(table: &SyscallTable, links: &Links, map: &SystemMap) -> Vec<String> {
    let symbols_of = |handler: u64| -> BTreeSet<String> {
        let jumps_to = after_jump(links, handler).map_or(&[][..], |to| map.names_at(to));
        [map.names_at(handler), map.names_at(handler & !1), jumps_to]
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    };
    let joined = |symbols: &BTreeSet<String>| {
        symbols.iter().map(String::as_str).collect::<Vec<_>>().join("/")
    };
    let not_implemented = symbols_of(table.not_implemented);
    let is_ni = |symbol: &String| symbol.contains("ni_syscall");
    let shared = (!not_implemented.iter().any(is_ni))
        .then(|| format!("not implemented: {}", joined(&not_implemented)));
    let handlers = table.implemented().filter_map(|(number, syscall, handler)| {
        let symbols = symbols_of(handler);
        let name = syscall.map_or("-", |known| known.name);
        let is_named = symbols.iter().any(|symbol| symbol.contains(function_name(name)));
        (!is_named).then(|| format!("{number} {name}: {}", joined(&symbols)))
    });
    shared.into_iter().chain(handlers).collect()
}

/// The slots that the kernel has more than were found, up to the next symbol.
fn missed_slots(table: &SyscallTable, end: u64, links: &Links, isa: Isa, map: &SystemMap) -> usize {
    (table.address..end)
        .step_by(table.stride)
        .skip(table.handlers.len())
        .filter_map(|slot| links.word_at(slot, isa.address_width(), isa.byte_order()))
        .filter(|&word| map.names_at(word & !1).iter().any(|name| name.contains("sys_")))
        .count()
}

/// The kernels, with the slots of each that are wrong: pointers to other code
/// follow the table of two with no gap, and read as slots of it.
const KERNELS: [(&str, Isa, &[&str]); 40] = [
    (
        "x86-64-2.6.26",
        Isa::X86_64,
        &[
            "327 signalfd4: ",
            "328 eventfd2: ",
            "329 epoll_create1: ",
            "330 dup3: ",
            "331 pipe2: ",
            "332 inotify_init1: ",
        ],
    ),
    (
        "powerpc64-le-6.12.123",
        Isa::PowerPc64Le,
        &["463 setxattrat: gpr32_get", "464 getxattrat: gpr32_set"],
    ),
    ("x86-3.2.78", Isa::X86, &[]),
    ("mips32-be-3.16.56", Isa::Mips32Be, &[]),
    ("powerpc-3.16.56", Isa::PowerPc, &[]),
    ("powerpc64-3.16.56", Isa::PowerPc64, &[]),
    ("aarch64-4.4.0", Isa::Aarch64, &[]),
    ("x86-64-4.1.12", Isa::X86_64, &[]),
    ("x86-4.2.8", Isa::X86, &[]),
    ("arm32-4.4.26", Isa::Arm32, &[]),
    ("arm32-4.9.88", Isa::Thumb2, &[]),
    ("mips32-4.19.118", Isa::Mips32, &[]),
    ("aarch64-5.10.180", Isa::Aarch64, &[]),
    ("x86-64-6.1.175", Isa::X86_64, &[]),
    ("powerpc-4.12.6", Isa::PowerPc, &[]),
    ("x86-64-4.12.14", Isa::X86_64, &[]),
    ("arm32-4.14.34", Isa::Arm32, &[]),
    ("x86-4.15.17", Isa::X86, &[]),
    ("powerpc64-le-4.15.17", Isa::PowerPc64Le, &[]),
    ("powerpc64-5.2.17", Isa::PowerPc64, &[]),
    ("aarch64-5.4.0", Isa::Aarch64, &[]),
    ("aarch64-5.10-android12", Isa::Aarch64, &[]),
    ("aarch64-5.15-android13", Isa::Aarch64, &[]),
    ("x86-64-6.2.0", Isa::X86_64, &[]),
    ("arm32-6.2.0", Isa::Arm32, &[]),
    ("aarch64-6.3.0", Isa::Aarch64, &[]),
    ("aarch64-6.6.142", Isa::Aarch64, &[]),
    ("arm32-7.3.11", Isa::Arm32, &[]),
    ("x86-64-7.3.6", Isa::X86_64, &[]),
    ("x86-7.3.10", Isa::X86, &[]),
    ("x86-64-7.3.9-clang", Isa::X86_64, &[]),
    ("openwrt-arm32-5.4.238", Isa::Arm32, &[]),
    ("openwrt-arm32-5.15.167", Isa::Arm32, &[]),
    ("openwrt-mips32-be-5.10.146", Isa::Mips32Be, &[]),
    ("openwrt-mips32-be-5.15.167", Isa::Mips32Be, &[]),
    ("openwrt-mips32-5.15.167", Isa::Mips32, &[]),
    ("openwrt-arm32-be-6.6.73", Isa::Arm32Be8, &[]),
    ("openwrt-powerpc-6.6.73", Isa::PowerPc, &[]),
    ("openwrt-aarch64-6.6.73", Isa::Aarch64, &[]),
    ("openwrt-x86-64-6.6.73", Isa::X86_64, &[]),
];

/// What was found over all the kernels, as the book quotes it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Totals {
    kernels: usize,
    tables: usize,
    slots_past_the_end: usize,
}

#[test]
fn each_syscall_table_is_found() {
    let found: Vec<usize> = KERNELS
        .par_iter()
        .filter_map(|&(name, isa, wrong)| {
            let Some((links, map)) = load(name, isa) else {
                println!("{name} skipped: run `python3 fixtures/kernels.py` first");
                return None;
            };
            Some(check(name, isa, wrong, &links, &map))
        })
        .collect();
    if found.len() < KERNELS.len() {
        return;
    }
    let totals = Totals {
        kernels: found.len(),
        tables: found.iter().sum(),
        slots_past_the_end: KERNELS.iter().map(|(_, _, wrong)| wrong.len()).sum(),
    };
    assert_eq!(totals, Totals { kernels: 40, tables: 56, slots_past_the_end: 8 });
}

/// Check the tables of the kernel `name`, where only the slots `wrong` are
/// misnamed, and count them.
fn check(name: &str, isa: Isa, wrong: &[&str], links: &Links, map: &SystemMap) -> usize {
    let found = syscall_tables(links, isa);
    let truth = map.tables();
    // The symbols name one table where the slots of two alternate.
    let addresses: Vec<u64> = found
        .iter()
        .filter(|table| !(table.abi == Abi::PowerPc && table.stride == 16))
        .map(|table| table.address)
        .collect();
    let expected: Vec<u64> = truth.iter().map(|&(address, _)| address).collect();
    assert_eq!(addresses, expected, "{name}: {found:x?}");
    let misnamed: Vec<String> =
        found.iter().flat_map(|table| misnamed(table, links, map)).collect();
    assert_eq!(misnamed, wrong, "{name}");
    for (address, size) in truth {
        let table = found.iter().find(|table| table.address == address).expect("it was found");
        let missed = missed_slots(table, address + size, links, isa, map);
        assert_eq!(missed, 0, "{name}: {:?}", table.abi);
    }
    found.len()
}

/// How many handlers have a name over the kernels without kallsyms, as the
/// book quotes it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Named {
    handlers: usize,
    as_the_symbols: usize,
}

#[test]
fn each_handler_of_a_kernel_without_kallsyms_has_its_name() {
    const OTHER_NAMES: [(&str, &[&str]); 9] = [
        ("openwrt-arm32-5.4.238", &["sys__sysctl"]),
        ("openwrt-arm32-5.15.167", &[]),
        ("openwrt-mips32-be-5.10.146", &[]),
        ("openwrt-mips32-be-5.15.167", &[]),
        ("openwrt-mips32-5.15.167", &["sys_sched_getaffinity", "sys_sched_setaffinity"]),
        ("openwrt-arm32-be-6.6.73", &[]),
        ("openwrt-powerpc-6.6.73", &[]),
        ("openwrt-aarch64-6.6.73", &["sys_personality"]),
        ("openwrt-x86-64-6.6.73", &[]),
    ];

    let mut named = Named::default();
    for (kernel, expected) in OTHER_NAMES {
        let isa = KERNELS.iter().find(|(name, ..)| *name == kernel).expect("it is listed").1;
        let Some((links, map)) = load(kernel, isa) else {
            println!("{kernel} skipped: run `python3 fixtures/kernels.py` first");
            return;
        };
        let names = handler_names(&syscall_tables(&links, isa), isa);
        let mut other: Vec<&str> = names
            .iter()
            .filter(|&(&address, name)| {
                let holds = |symbol: &String| {
                    let bare = ["__arm64_", "__x64_", "."]
                        .iter()
                        .find_map(|wrapper| symbol.strip_prefix(wrapper));
                    bare.unwrap_or(symbol) == name
                };
                !map.names_at(address).iter().any(holds)
            })
            .map(|(_, name)| name.as_str())
            .collect();
        other.sort_unstable();
        assert_eq!(other, expected, "{kernel}");
        named.handlers += names.len();
        named.as_the_symbols += names.len() - other.len();
    }
    assert_eq!(named, Named { handlers: 3260, as_the_symbols: 3256 });
}
