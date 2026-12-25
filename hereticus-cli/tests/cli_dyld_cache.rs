//! Lock what the command line tool prints for the images of a dyld shared
//! cache, on a small cache that the test writes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[allow(dead_code)]
#[path = "../../crates/hereticus-image/src/dyld_cache/sample.rs"]
mod sample;
use sample::Layout;

/// Write the files of a cache to a directory of their own.
///
/// Each test names its own directory, because tests run at the same time.
fn write_cache(test: &str, layout: Layout) -> PathBuf {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test).join(format!("{layout:?}"));
    std::fs::create_dir_all(&directory).expect("the directory is made");
    let main = directory.join("cache");
    for (suffix, bytes) in layout.files() {
        std::fs::write(directory.join(format!("cache{suffix}")), bytes).expect("the file writes");
    }
    main
}

/// Run the tool on `files`, in the directory of the first one, so that no
/// path of this computer is in what it prints.
fn hereticus(options: &[&str], files: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hereticus"))
        .args(options)
        .args(files)
        .output()
        .expect("the tool runs")
}

fn printed(output: &Output) -> &str {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    core::str::from_utf8(&output.stdout).expect("the output is UTF-8")
}

/// What a failed run says, with the directory of `cache` left out.
fn failure(output: &Output, cache: &Path) -> String {
    assert_eq!(output.status.code(), Some(2), "a failure has its own exit code");
    let directory = cache.parent().expect("the cache is in a directory").display().to_string();
    String::from_utf8_lossy(&output.stderr).replace(&directory, "DIR")
}

#[test]
fn the_images_of_a_cache_are_listed_in_each_format() {
    let cache = write_cache("listed", Layout::Ios16);
    let listed = |format: &str| {
        let output = hereticus(&["--list-images", "--format", format], &[&cache]);
        printed(&output).to_owned()
    };
    insta::assert_snapshot!("images_text", listed("text"));
    insta::assert_snapshot!("images_markdown", listed("markdown"));
    assert_eq!(
        listed("compact"),
        "0x180001000\t/usr/lib/libcaller.dylib\n0x184001000\t/usr/lib/libcallee.dylib\n"
    );
    let json: serde_json::Value = serde_json::from_str(&listed("json")).expect("the JSON reads");
    assert_eq!(json["images"][1]["path"], "/usr/lib/libcallee.dylib");
    assert_eq!(json["images"][1]["address"], sample::CALLEE_HEADER);
}

#[test]
fn a_library_compares_across_caches_of_other_layouts() {
    let before = write_cache("compared", Layout::Ios15);
    let after = write_cache("compared", Layout::Ios16);
    let output = hereticus(&["--image", "libcaller.dylib"], &[&before, &after]);
    insta::assert_snapshot!(printed(&output));
}

#[test]
fn the_code_of_a_library_names_what_it_calls() {
    let cache = write_cache("shown", Layout::Ios15);
    let options = ["--image", "libcaller.dylib", "--at", "_entry", "--view", "hil"];
    insta::assert_snapshot!(printed(&hereticus(&options, &[&cache])));
}

/// The names of the local functions are the one thing it holds.
#[test]
fn a_missing_file_of_symbols_is_told_and_the_rest_reads() {
    let cache = write_cache("nameless", Layout::Ios15);
    std::fs::remove_file(cache.with_file_name("cache.symbols")).expect("the file was written");
    let output = hereticus(&["--image", "libcaller.dylib", "--functions"], &[&cache]);
    assert!(printed(&output).contains("_entry"));
    let note = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(note.contains("cache.symbols is missing, so local functions have no name"), "{note}");
}

#[test]
fn a_run_that_cannot_read_a_cache_says_why() {
    let cache = write_cache("failed", Layout::Ios16);
    let told = |options: &[&str], file: &Path| failure(&hereticus(options, &[file]), &cache);

    insta::assert_snapshot!("no_image_given", told(&["--functions"], &cache));
    let options = ["--functions", "--image", "libnone.dylib"];
    insta::assert_snapshot!("no_such_image", told(&options, &cache));

    let library = cache.with_file_name("library");
    std::fs::write(&library, b"\x7fELF").expect("the file writes");
    insta::assert_snapshot!("no_cache", told(&["--list-images"], &library));

    std::fs::remove_file(cache.with_file_name("cache.01")).expect("the file was written");
    insta::assert_snapshot!("no_companion", told(&["--list-images"], &cache));
}

/// The name of each file beside the main one comes from the main one, which
/// must not make the tool read another directory.
#[test]
fn a_cache_cannot_name_a_file_of_another_directory() {
    let cache = write_cache("outside", Layout::Ios16);
    let mut main = std::fs::read(&cache).expect("the file was written");
    let name = main.windows(3).position(|bytes| bytes == b".01").expect("the first suffix");
    main[name..name + 5].copy_from_slice(b"/../x");
    std::fs::write(&cache, main).expect("the file writes");
    let told = failure(&hereticus(&["--list-images"], &[&cache]), &cache);
    assert!(told.contains("names no file beside it: `/../x`"), "{told}");
}
