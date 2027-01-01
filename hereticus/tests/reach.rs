//! Check the callers that `reach` finds in one pass against the references
//! that `xrefs` finds for each function alone, on Lua built for each
//! architecture.

use std::path::{Path, PathBuf};

use hereticus::obj::Binary;
use hereticus::reach::{Depth, Next, Step, callers_of};
use hereticus::xrefs::{Xref, XrefKind, xrefs_to};

/// As in `hereticus-cli`: the allocator of musl serves one thread at a time.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// `xrefs_to` reads the whole library for each function, so the test asks
/// for the references of one caller in this many.
const CALLERS_PER_CHECK: usize = 40;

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

/// The references that follow the step at `index`, one level deeper.
fn references_after(steps: &[Step<Xref>], index: usize) -> Vec<Xref> {
    let depth = steps[index].depth;
    steps[index + 1..]
        .iter()
        .take_while(|step| step.depth > depth)
        .filter(|step| step.depth == depth + 1)
        .map(|step| step.edge)
        .collect()
}

#[test]
fn the_callers_of_each_level_are_the_references_to_it() {
    for build in builds() {
        let binary = read(&build.join("lib.so"));
        let wanted = binary.functions.iter().find(|function| function.name == "luaL_error");
        let address = wanted.expect("the library has `luaL_error`").address;
        let steps = callers_of(&binary, address, Depth::All).expect("the function is loaded");
        let first: Vec<Xref> =
            steps.iter().filter(|step| step.depth == 1).map(|step| step.edge).collect();
        assert_eq!(Ok(first), xrefs_to(&binary, address), "{}", build.display());

        let listed: Vec<usize> =
            (0..steps.len()).filter(|&index| steps[index].next == Next::Listed).collect();
        assert!(listed.len() > CALLERS_PER_CHECK, "{}: {listed:?}", build.display());
        for &index in listed.iter().step_by(CALLERS_PER_CHECK) {
            let Xref { kind, function, .. } = steps[index].edge;
            assert!(!matches!(kind, XrefKind::Address | XrefKind::Pointer), "{kind:?}");
            let caller = &binary.functions[function.expect("a function makes the call")];
            assert_eq!(
                Ok(references_after(&steps, index)),
                xrefs_to(&binary, caller.address),
                "{}: {}",
                build.display(),
                caller.label()
            );
        }
    }
}
