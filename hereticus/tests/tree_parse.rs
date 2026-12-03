//! The check of `meaning` runs the trees that the IL and the high IL
//! build, where it parsed their text before. Until the parser goes, this
//! test reads each line of every function of the backports built at -O2 as
//! the parser reads its text, and locks for each library how many lines
//! give another tree, of the lines whose tree holds no part as text: the
//! check reads the others through the parser. Each such line is a tree
//! that the views build in another form than the parser does. A width
//! that the text does not show, as [`Expr::AtWidth`] holds, does not count.
//!
//! [`Expr::AtWidth`]: hereticus::hil::tree::Expr::AtWidth

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::fmt::Write;
use std::path::{Path, PathBuf};

use hereticus::hil::parse;
use hereticus::matching::decode_shown;
use hereticus::obj::Binary;
use hereticus::view::{Context, call_facts, hil_trees_in, il_trees_in};
use rayon::prelude::*;

/// Each library of the backports built at -O2, with the name of its
/// build, as `lua-before/aarch64-gcc-O2`.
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

/// How many lines of the IL and of the high IL of the library at `path`
/// give another tree when the parser reads their text.
fn other_trees(path: &Path) -> [usize; 2] {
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
    binary
        .functions
        .par_iter()
        .map(|function| {
            let isa = binary.isa_of(function).arch();
            let insns = decode_shown(isa, function, Some(&binary));
            let code = &function.code;
            let views = [
                il_trees_in(isa, code, &insns, Some(context)),
                hil_trees_in(isa, code, &insns, Some(context)),
            ];
            // A tree that holds a part as text reads through the parser,
            // so only the others count.
            views.map(|lines| {
                lines
                    .iter()
                    .filter(|(_, tree)| tree.raw_parts() == 0)
                    .filter(|(_, tree)| {
                        parse::line(&tree.to_string()) != tree.clone().without_widths()
                    })
                    .count()
            })
        })
        .reduce(|| [0, 0], |[il, hil], [more_il, more_hil]| [il + more_il, hil + more_hil])
}

#[test]
fn each_line_reads_back_as_its_tree() {
    let counts: Vec<(String, [usize; 2])> =
        libraries().into_par_iter().map(|(name, path)| (name, other_trees(&path))).collect();
    let mut table =
        String::from("library                              il other trees  hil other trees\n");
    for (name, [il, hil]) in counts {
        writeln!(table, "{name:36} {il:14}  {hil:15}").expect("a string takes text");
    }
    insta::assert_snapshot!("tree_parse", table);
}
