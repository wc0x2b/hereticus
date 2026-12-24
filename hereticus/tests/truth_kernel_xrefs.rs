//! Find the code that uses the tables of `kallsyms` in shipped kernels, and
//! check it against the symbols of their builds.
//!
//! A kernel image has no symbols, but a search finds the compressed names in
//! it. The code that refers to that address is the code that reads the names.
//! `kallsyms_expand_symbol` does, in every release, and so does each function
//! that a compiler inlines it or `get_symbol_offset` into.
//!
//! The kernels are in ~/.cache/hereticus-kernels, a folder for each with
//! `image.bin`, `base` and `System.map`. `just quick-test` skips this file. A
//! kernel that is not there is left out with a message.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use hereticus::obj::{Binary, Isa};
use hereticus::xrefs::{XrefKind, xrefs_to};
use rstest::rstest;

/// The functions whose source reads the names or the tokens, or passes on
/// the address of a table. The last writes the addresses to the crash notes.
const READERS: [&str; 10] = [
    "kallsyms_expand_symbol",
    "get_symbol_offset",
    "update_iter",
    "kallsyms_lookup",
    "kallsyms_lookup_buildid",
    "kallsyms_lookup_name",
    "kallsyms_on_each_symbol",
    "lookup_symbol_name",
    "lookup_symbol_attrs",
    "crash_save_vmcoreinfo_init",
];

/// The symbols of a kernel.
struct SystemMap {
    addresses: BTreeMap<String, u64>,
    /// The name of each function, by its address.
    functions: BTreeMap<u64, String>,
}

impl SystemMap {
    /// Read an address, a letter and a name from each line.
    fn read(map: &str) -> Self {
        let symbols = map.lines().filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address = u64::from_str_radix(fields.next()?, 16).ok()?;
            Some((address, fields.next()?, fields.next()?))
        });
        let mut addresses = BTreeMap::new();
        let mut functions = BTreeMap::new();
        for (address, letter, name) in symbols {
            addresses.entry(name.to_string()).or_insert(address);
            if letter.eq_ignore_ascii_case("t") {
                functions.insert(address, name.to_string());
            }
        }
        Self { addresses, functions }
    }

    /// The name in the source of the function that holds `address`: without
    /// the dot of ELFv1, and without the suffix of a clone, as
    /// `.constprop.0`.
    fn function_at(&self, address: u64) -> &str {
        let (_, name) = self.functions.range(..=address).next_back().expect("a function");
        let name = name.trim_start_matches('.');
        name.split('.').next().unwrap_or(name)
    }
}

#[rstest]
#[case("aarch64-4.4.0", Isa::Aarch64)]
#[case("aarch64-5.10.180", Isa::Aarch64)]
#[case("arm32-4.4.26", Isa::Arm32)]
#[case("arm32-4.9.88", Isa::Arm32)]
#[case("arm32-7.3.11", Isa::Arm32)]
#[case("mips32-4.19.118", Isa::Mips32)]
#[case("mips32-be-3.16.56", Isa::Mips32Be)]
#[case("powerpc-3.16.56", Isa::PowerPc)]
#[case("powerpc-4.12.6", Isa::PowerPc)]
#[case("powerpc64-3.16.56", Isa::PowerPc64)]
#[case("powerpc64-5.2.17", Isa::PowerPc64)]
#[case("powerpc64-le-4.15.17", Isa::PowerPc64Le)]
#[case("powerpc64-le-6.12.123", Isa::PowerPc64Le)]
#[case("x86-3.2.78", Isa::X86)]
#[case("x86-4.2.8", Isa::X86)]
#[case("x86-64-2.6.26", Isa::X86_64)]
#[case("x86-64-6.1.175", Isa::X86_64)]
fn the_code_that_reads_kallsyms_refers_to_its_tables(#[case] kernel: &str, #[case] isa: Isa) {
    let home = std::env::var_os("HOME").expect("a home folder");
    let folder = PathBuf::from(home).join(".cache/hereticus-kernels").join(kernel);
    let Ok(image) = std::fs::read(folder.join("image.bin")) else {
        eprintln!("skipped {kernel}: it is not in ~/.cache/hereticus-kernels");
        return;
    };
    let text =
        |name: &str| std::fs::read_to_string(folder.join(name)).expect("the kernel is whole");
    let base = text("base");
    let base = u64::from_str_radix(base.trim().trim_start_matches("0x"), 16).expect("an address");
    let map = SystemMap::read(&text("System.map"));
    let binary = Binary::parse_raw(&image, base, isa).expect("the kernel holds code");

    for table in ["kallsyms_token_table", "kallsyms_names"] {
        let address = *map.addresses.get(table).unwrap_or_else(|| panic!("no {table}"));
        let xrefs = xrefs_to(&binary, address).expect("the table is loaded");
        let users: BTreeSet<&str> = xrefs
            .iter()
            .filter(|xref| xref.kind == XrefKind::Address)
            .map(|xref| map.function_at(xref.from))
            .collect();
        eprintln!("{kernel}: {table} at {address:#x}: {users:?}");
        assert!(
            ["kallsyms_expand_symbol", "get_symbol_offset"].iter().any(|user| users.contains(user)),
            "{kernel}: the reader of {table} is not among {users:?}"
        );
        assert!(
            users.iter().all(|user| READERS.contains(user)),
            "{kernel}: a user of {table} does not read it: {users:?}"
        );
    }
}
