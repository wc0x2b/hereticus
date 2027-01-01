//! Check the references that `references` lists against those that `xrefs`
//! finds, on Lua built for each architecture.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use hereticus::obj::Binary;
use hereticus::references::{Destination, call_sites_of, references_of};
use hereticus::xrefs::{XrefKind, xrefs_to};

/// As in `hereticus-cli`: the allocator of musl serves one thread at a time.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// `xrefs_to` reads the whole library for each function, so the test asks
/// for the references of one function in this many.
const FUNCTIONS_PER_CHECK: usize = 24;

/// The same for the addresses of data, of which there are more.
const ADDRESSES_PER_CHECK: usize = 160;

/// How many bytes of code lie between the load of a callee and its call.
const LONGEST_TO_CALL: u64 = 0x100;

fn builds() -> Vec<PathBuf> {
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/backports/lua-before");
    let builds = std::fs::read_dir(directory).expect("run `just backports` first");
    let mut builds: Vec<PathBuf> = builds
        .map(|build| build.expect("a build").path())
        .filter(|build| build.to_string_lossy().ends_with("-O2"))
        .collect();
    builds.sort();
    assert!(builds.len() > 20, "a build for each architecture: {builds:?}");
    builds
}

fn read(path: &Path) -> Binary {
    let data = std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    Binary::parse(&data).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Whether the linker gives `name` to a stub: LLD writes `__plt_strcmp` on
/// 64-bit PowerPC.
fn is_stub(name: &str) -> bool {
    name.ends_with("@plt") || name.starts_with("__plt_")
}

/// Each place where the lists of calls and the lists of references of
/// `binary` differ, as a line to print.
fn differences(binary: &Binary) -> Vec<String> {
    let calls: BTreeSet<(usize, u64, XrefKind)> = (0..binary.functions.len())
        .flat_map(|caller| call_sites_of(binary, caller).expect("the library is linked"))
        .filter_map(|call| match call.to {
            Destination::Function(callee) => Some((callee, call.from, call.kind)),
            Destination::Import(_) | Destination::Address(_) => None,
        })
        .collect();
    // A call through a stub refers to the stub too, but reaches the function
    // behind it.
    let checked = (0..binary.functions.len())
        .filter(|&index| !is_stub(&binary.functions[index].name))
        .step_by(FUNCTIONS_PER_CHECK);
    checked
        .flat_map(|callee| {
            let function = &binary.functions[callee];
            let first = binary.functions.partition_point(|other| other.address < function.address);
            let end = function.address + function.code.len() as u64;
            let references: BTreeSet<(u64, XrefKind)> = xrefs_to(binary, function.address)
                .expect("the function is loaded")
                .into_iter()
                .filter(|xref| match xref.kind {
                    XrefKind::Call => true,
                    // A loop jumps to the start of its own function.
                    XrefKind::Jump | XrefKind::Branch => {
                        !(function.address..end).contains(&xref.from)
                    }
                    XrefKind::Address | XrefKind::Pointer => false,
                })
                .map(|xref| (xref.from, xref.kind))
                .collect();
            let listed: BTreeSet<(u64, XrefKind)> = calls
                .iter()
                .filter(|(to, ..)| *to == first)
                .map(|&(_, from, kind)| (from, kind))
                .collect();
            let differ: Vec<String> = references
                .symmetric_difference(&listed)
                .map(|place| {
                    let found_by = if listed.contains(place) { "references" } else { "xrefs" };
                    format!("{}: only {found_by} gives {place:x?}", function.label())
                })
                .collect();
            differ
        })
        .collect()
}

#[test]
fn the_calls_of_each_build_are_the_references_to_their_callees() {
    let failures: Vec<String> = builds()
        .into_iter()
        .flat_map(|build| {
            let found = differences(&read(&build.join("lib.so")));
            found.into_iter().map(move |line| format!("{}: {line}", build.display()))
        })
        .collect();
    assert!(failures.is_empty(), "{} differ:\n{}", failures.len(), failures.join("\n"));
}

/// The library exports the four functions that `luaB_next` calls, so PIC code
/// of most architectures calls them through a stub or a slot.
#[test]
fn each_build_names_the_callees_of_a_function() {
    for build in builds() {
        let binary = read(&build.join("lib.so"));
        let index = binary.functions.iter().position(|function| function.name == "luaB_next");
        let calls = call_sites_of(&binary, index.expect("the library has `luaB_next`"))
            .expect("the library is linked");
        let names: Vec<&str> = calls
            .iter()
            .map(|call| match &call.to {
                Destination::Function(index) => binary.functions[*index].name.as_str(),
                to @ (Destination::Import(_) | Destination::Address(_)) => {
                    panic!("{}: {to:?} is in the library", build.display())
                }
            })
            // PIC code of x86 calls this to read the program counter.
            .filter(|name| !name.starts_with("__x86.get_pc_thunk"))
            .collect();
        let expected = ["luaL_checktype", "lua_settop", "lua_next", "lua_pushnil"];
        assert_eq!(names, expected, "{}", build.display());
    }
}

/// The place that the word at `slot` points at, as the file holds it.
fn held_at(binary: &Binary, slot: u64) -> Option<u64> {
    binary.links.word_at(slot, binary.isa.address_width(), binary.isa.byte_order())
}

/// Each place where the addresses that the functions of `binary` form, and
/// the references to those addresses, differ.
fn address_differences(binary: &Binary) -> Vec<String> {
    let mut formed: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut calls: BTreeSet<(u64, u64)> = BTreeSet::new();
    for index in 0..binary.functions.len() {
        for reference in references_of(binary, index).expect("the library is linked") {
            let to = match reference.to {
                Destination::Function(to) => binary.functions[to].address,
                Destination::Address(to) => to,
                Destination::Import(_) => continue,
            };
            if reference.kind == XrefKind::Address {
                formed.entry(to).or_default().insert(reference.from);
            } else {
                calls.insert((to, reference.from));
            }
        }
    }
    let all: BTreeMap<u64, u64> = formed
        .iter()
        .flat_map(|(&to, places)| places.iter().map(move |&from| (from, to)))
        .collect();
    formed
        .iter()
        .step_by(ADDRESSES_PER_CHECK)
        .flat_map(|(&to, listed)| {
            let xrefs = match xrefs_to(binary, to) {
                Ok(xrefs) => xrefs,
                Err(error) => return vec![error.to_string()],
            };
            let found: BTreeSet<u64> = xrefs
                .into_iter()
                .filter(|xref| xref.kind == XrefKind::Address && xref.function.is_some())
                .map(|xref| xref.from)
                .collect();
            let extra =
                listed.difference(&found).map(move |from| format!("{to:#x}: extra {from:#x}"));
            // PIC code of MIPS loads the callee just before its call, and
            // `references_of` gives only the call.
            let loads_callee =
                |from: u64| calls.range((to, from)..(to, from + LONGEST_TO_CALL)).next().is_some();
            // `references_of` gives the variable that an instruction loads,
            // and not what the variable points at.
            let missed = found
                .difference(listed)
                .filter(|&from| all.get(from).and_then(|&slot| held_at(binary, slot)) != Some(to))
                .filter(|&&from| !loads_callee(from))
                .map(move |from| format!("{to:#x}: missed {from:#x}"));
            extra.chain(missed).collect::<Vec<String>>()
        })
        .collect()
}

#[test]
fn the_addresses_that_each_build_forms_are_references_to_them() {
    let failures: Vec<String> = builds()
        .into_iter()
        .flat_map(|build| {
            let found = address_differences(&read(&build.join("lib.so")));
            found.into_iter().map(move |line| format!("{}: {line}", build.display()))
        })
        .collect();
    assert!(failures.is_empty(), "{} differ:\n{}", failures.len(), failures.join("\n"));
}

/// `luaB_print` reads `stdout` of libc, passes two texts, and uses no other
/// data.
#[test]
fn each_build_names_the_data_of_a_function() {
    for build in builds() {
        let binary = read(&build.join("lib.so"));
        let index = binary.functions.iter().position(|function| function.name == "luaB_print");
        let references = references_of(&binary, index.expect("the library has `luaB_print`"))
            .expect("the library is linked");
        let name = build.display();
        let reads_stdout = references.iter().any(|reference| {
            reference.kind == XrefKind::Address
                && reference.to == Destination::Import("stdout".to_string())
        });
        assert!(reads_stdout, "{name}: {references:x?}");
        // LLVM for PowerPC makes the start of a section, and adds to it later.
        if build.ends_with("powerpc-O2") || build.ends_with("powerpc64le-O2") {
            continue;
        }
        let text_at = |address| {
            let (text, offset) = binary.links.text_holding(address)?;
            Some(&text[offset as usize..])
        };
        let texts: Vec<Option<&str>> = references
            .iter()
            .filter_map(|reference| match reference.to {
                Destination::Address(address) => Some(address),
                Destination::Function(_) | Destination::Import(_) => None,
            })
            // GCC for PowerPC loads the address of a text from a word.
            .map(|address| text_at(address).or_else(|| text_at(held_at(&binary, address)?)))
            .collect();
        // GCC for MIPS16e loads the page of the second text before a branch,
        // and no reader follows that.
        let read = if build.ends_with("mips16-gcc-O2") { 1 } else { 2 };
        let expected = ["tostring", "'tostring' must return a string to 'print'"].map(Some);
        assert_eq!(texts, expected[..read], "{name}");
    }
}
