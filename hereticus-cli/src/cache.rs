//! The files of a dyld shared cache, and the images in it, as
//! `--list-images` lists them.

use core::ops::Deref;
use std::fs::File;
use std::path::{Path, PathBuf};

use hereticus::dyld_cache::{CachedImage, SharedCache};
use hereticus::obj::Binary;
use memmap2::Mmap;
use tabled::settings::style::HorizontalLine;
use tabled::settings::{Alignment, Style};
use tabled::{Table, Tabled};

use super::Format;
use crate::formats::json_string;

/// The bytes of a file: read, or mapped where only parts of a large one are
/// needed.
pub(crate) enum FileBytes {
    Read(Vec<u8>),
    Mapped(Mmap),
}

impl Deref for FileBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Read(bytes) => bytes,
            Self::Mapped(bytes) => bytes,
        }
    }
}

/// Map the file at `path`. A cache takes gigabytes, and one image needs a
/// small part of them.
pub(crate) fn map_file(path: &Path) -> Result<FileBytes, String> {
    let cannot = |error| format!("cannot read {}: {error}", path.display());
    let file = File::open(path).map_err(cannot)?;
    // SAFETY: a program that cuts the file off while it is mapped would end
    // this one with a signal. A cache is a file that no program writes.
    let mapped = unsafe { Mmap::map(&file) }.map_err(cannot)?;
    Ok(FileBytes::Mapped(mapped))
}

/// Map each other file of the cache whose main file is `main`, at `path`.
fn companions(main: &[u8], path: &Path) -> Result<Vec<FileBytes>, String> {
    let cannot = |error| format!("cannot read {}: {error}", path.display());
    let suffixes = SharedCache::companions(main).map_err(cannot)?;
    suffixes
        .iter()
        .map(|suffix| {
            // The suffix comes from the file, so it must not lead to another
            // directory.
            if suffix.contains(['/', '\\']) {
                return Err(format!("{} names no file beside it: `{suffix}`", path.display()));
            }
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            let companion = PathBuf::from(name);
            if SharedCache::is_optional(suffix) && !companion.exists() {
                eprintln!(
                    "hereticus: {} is missing, so local functions have no name",
                    companion.display()
                );
                return SharedCache::no_symbols(main).map(FileBytes::Read).map_err(cannot);
            }
            map_file(&companion)
        })
        .collect()
}

/// Do `work` on the cache whose main file is `main`, at `path`.
fn with_cache<T, Work: FnOnce(&SharedCache<'_>) -> Result<T, String>>(
    main: &[u8],
    path: &Path,
    work: Work,
) -> Result<T, String> {
    if !SharedCache::is_cache(main) {
        return Err(format!("{} is no dyld shared cache", path.display()));
    }
    let companions = companions(main, path)?;
    let companions: Vec<&[u8]> = companions.iter().map(|bytes| &**bytes).collect();
    let cache = SharedCache::parse(main, &companions)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    work(&cache)
}

/// Read the image `name` of the cache whose main file is `main`, at `path`.
pub(crate) fn read_image(main: &[u8], path: &Path, name: &str) -> Result<Binary, String> {
    with_cache(main, path, |cache| {
        cache.image(name).map_err(|error| format!("cannot read {}: {error}", path.display()))
    })
}

#[derive(Tabled)]
struct Row<'a> {
    #[tabled(rename = "ADDRESS")]
    address: String,
    #[tabled(rename = "IMAGE")]
    path: &'a str,
}

impl<'a> From<&CachedImage<'a>> for Row<'a> {
    fn from(image: &CachedImage<'a>) -> Self {
        Self { address: format!("{:#x}", image.address), path: image.path }
    }
}

/// Print the images of the cache at `path`.
pub(crate) fn print_images(path: &Path, format: Format) -> Result<(), String> {
    let main = map_file(path)?;
    with_cache(&main, path, |cache| {
        let rows = cache.images().iter().map(Row::from);
        match format {
            Format::Text => {
                let mut table = Table::new(rows);
                table
                    .with(
                        Style::rounded()
                            .horizontals([(1, HorizontalLine::inherit(Style::modern_rounded()))]),
                    )
                    .with(Alignment::left());
                println!("{table}");
            }
            Format::Compact => {
                for row in rows {
                    println!("{}\t{}", row.address, row.path);
                }
            }
            Format::Markdown => {
                let mut table = Table::new(rows);
                table.with(Style::markdown());
                println!("{table}");
            }
            // `run` refuses it before it lists anything.
            Format::Html => unreachable!("--format html needs two binaries"),
            Format::Json => {
                let images: Vec<String> = cache
                    .images()
                    .iter()
                    .map(|image| {
                        let path = json_string(image.path);
                        format!("{{\"address\":{},\"path\":{path}}}", image.address)
                    })
                    .collect();
                println!("{{\"images\":[{}]}}", images.join(","));
            }
        }
        Ok(())
    })
}
