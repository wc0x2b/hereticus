//! The IL of every function of the backports built at -O2, as a tree of
//! `hereticus::hil`. Each tree must print as the IL line it stands for, and
//! the count of lines that still hold a part as text is locked for each
//! library: a step that builds more of the IL as a tree lowers it (see
//! "Build the high IL as a tree" in `TODO.md`).

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::fmt::Write;
use std::path::{Path, PathBuf};

use hereticus::obj::Binary;
use hereticus::recovery::arch::decode_all;
use hereticus::view::{Context, call_facts, il_statements_in, il_trees_in};
use rayon::prelude::*;

/// Each library of the backports built at -O2, by GCC or by Clang, with
/// the name of its build, as `lua-before/aarch64-gcc-O2`.
fn libraries() -> Vec<(String, PathBuf)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/build/backports");
    let mut found = Vec::new();
    for project in ["lua", "smallvec", "tinyxml2", "zlib"] {
        for variant in ["before", "after"] {
            let side = format!("{project}-{variant}");
            let dir = root.join(&side);
            let builds = std::fs::read_dir(&dir).unwrap_or_else(|err| {
                panic!("{}: {err}, run `just backports` first", dir.display())
            });
            for build in builds.flatten() {
                let name = build.file_name().to_string_lossy().to_string();
                let path = build.path().join("lib.so");
                if name.ends_with("-O2") && path.exists() {
                    found.push((format!("{side}/{name}"), path));
                }
            }
        }
    }
    found.sort();
    found
}

/// How many IL lines a library shows, how many of them hold a part only as
/// text, and the lines whose tree does not print as the line.
struct Library {
    name: String,
    lines: usize,
    with_text: usize,
    mismatches: Vec<String>,
}

fn library(name: String, path: &Path) -> Library {
    let data = std::fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let binary = Binary::parse(&data).expect("a fixture library parses");
    let calls = binary.calls.get_or_init(|| call_facts(&binary));
    let context = Context {
        links: &binary.links,
        space: &binary.addresses,
        functions: &binary.functions,
        paired: None,
        abi: binary.abi,
        calls: Some(calls),
    };
    let per_function: Vec<(usize, usize, Vec<String>)> = binary
        .functions
        .par_iter()
        .map(|function| {
            let isa = binary.isa_of(function).arch();
            let (insns, _) = decode_all(isa, &function.code, function.address);
            let texts = il_statements_in(isa, &function.code, &insns, Some(context));
            let trees = il_trees_in(isa, &function.code, &insns, Some(context));
            let mut mismatches = Vec::new();
            if texts.len() != trees.len() {
                mismatches.push(format!(
                    "{}: {} lines, {} trees",
                    function.name,
                    texts.len(),
                    trees.len()
                ));
            }
            for (text, (address, tree)) in texts.iter().zip(&trees) {
                if text.address != *address || text.text != tree.to_string() {
                    mismatches
                        .push(format!("{}: `{}` is the tree `{tree}`", function.name, text.text));
                }
            }
            let with_text = trees.iter().filter(|(_, tree)| tree.raw_parts() > 0).count();
            (trees.len(), with_text, mismatches)
        })
        .collect();
    let mut library = Library { name, lines: 0, with_text: 0, mismatches: Vec::new() };
    for (lines, with_text, mismatches) in per_function {
        library.lines += lines;
        library.with_text += with_text;
        library.mismatches.extend(mismatches);
    }
    library
}

#[test]
fn each_il_line_is_a_tree_that_prints_as_the_line() {
    let libraries: Vec<Library> =
        libraries().into_par_iter().map(|(name, path)| library(name, &path)).collect();
    let mut table = String::from("library                              lines  with text\n");
    let mut mismatches = Vec::new();
    for Library { name, lines, with_text, mismatches: found } in libraries {
        writeln!(table, "{name:36} {lines:6} {with_text:10}").expect("a string takes text");
        mismatches.extend(found.into_iter().map(|found| format!("{name}: {found}")));
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    insta::assert_snapshot!("il_tree", table);
}
