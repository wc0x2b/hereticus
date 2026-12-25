//! Check the references that `xrefs` finds against what the source holds.
//!
//! Lua is built for each architecture from one source, so each build calls a
//! function from the same places, whatever the instructions that do it.

use std::path::{Path, PathBuf};

use hereticus::obj::Binary;
use hereticus::xrefs::{XrefKind, xrefs_to};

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

/// How many references of each of `kinds` go to the function `name`.
fn count(binary: &Binary, name: &str, kinds: &[XrefKind]) -> usize {
    let function = binary.functions.iter().find(|function| function.name == name);
    let address = function.unwrap_or_else(|| panic!("no {name}")).address;
    let xrefs = xrefs_to(binary, address).expect("the function is loaded");
    xrefs.iter().filter(|xref| kinds.contains(&xref.kind)).count()
}

/// `luaL_checklstring` is exported, so PIC code calls it through a stub or
/// through a slot. The last call of one caller can be a jump. The MIPS16e
/// build has one more call than this finds: `luaL_optlstring` branches over
/// code that reuses the register with its copy of the global pointer, and
/// the slot of the call after that is not known. GCC for MIPS64 loads the
/// slot of that call in the delay slot of a branch that goes to it.
#[test]
fn each_build_calls_an_exported_function_from_the_same_places() {
    for build in builds() {
        let calls = count(
            &read(&build.join("lib.so")),
            "luaL_checklstring",
            &[XrefKind::Call, XrefKind::Jump],
        );
        let name = build.to_string_lossy();
        let loads_in_a_delay_slot =
            ["mips16", "mips64-gcc", "mips64el-gcc", "mipsn32-gcc", "mipsn32el-gcc"]
                .iter()
                .any(|&arch| name.contains(arch));
        let expected = if loads_in_a_delay_slot { 36 } else { 37 };
        assert_eq!(calls, expected, "{}", build.display());
    }
}

/// `luaopen_base` passes `luaB_next` to a function, and the table
/// `base_funcs` holds it. The code of ELFv1 passes a descriptor, which holds
/// the address in its place.
#[test]
fn each_build_forms_and_stores_the_address_of_a_function() {
    for build in builds() {
        let binary = read(&build.join("lib.so"));
        let name = build.display();
        let formed = count(&binary, "luaB_next", &[XrefKind::Address]);
        let expected = if build.ends_with("powerpc64-gcc-O2") { 0 } else { 1 };
        assert_eq!(formed, expected, "{name}");
        assert!(count(&binary, "luaB_next", &[XrefKind::Pointer]) >= 1, "{name}");
    }
}
