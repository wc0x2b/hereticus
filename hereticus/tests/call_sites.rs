//! Check the calls that `call_sites` lists against the references that
//! `xrefs` finds, on Lua built for each architecture.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use hereticus::call_sites::{Destination, call_sites_of};
use hereticus::obj::Binary;
use hereticus::xrefs::{XrefKind, xrefs_to};

/// As in `hereticus-cli`: the allocator of musl serves one thread at a time.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// `xrefs_to` reads the whole library for each function, so the test asks
/// for the references of one function in this many.
const FUNCTIONS_PER_CHECK: usize = 24;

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
                    let found_by = if listed.contains(place) { "call_sites" } else { "xrefs" };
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
