//! The table of the symbols that modules can use, as `EXPORT_SYMBOL` makes
//! it.
//!
//! The kernel keeps one `struct kernel_symbol` for each exported symbol in
//! `__ksymtab`, and for each that only GPL modules can use in
//! `__ksymtab_gpl`, which follows it. The names are in
//! `__ksymtab_strings`. An entry is one of these, by architecture and
//! version:
//!
//! - Two pointers: the symbol and its name.
//! - Two distances of 32 bits, each from its own place in the entry, on the
//!   architectures that set `CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`, as
//!   AArch64 and x86-64.
//! - Either of these with a third field for the namespace of the symbol,
//!   from Linux 5.4 on.
//!
//! The table holds variables as well as functions, and does not tell them
//! apart. On ARM, bit 0 of the position of a Thumb-2 function is set, as it
//! is in each pointer to one.
//!
//! No header says where the table is, or at which address the image loads.
//! A table of distances shows itself: a run of entries that each lead to the
//! start of a name. A table of pointers does so at one base only, so the
//! base is the one at which the names of a run of pointers all start a
//! string.

use core::ops::Range;

use crate::{ByteOrder, FindError, Layout, Position, Symbol, Table, Width};

/// The fewest entries of a table whose names are in order, as the kernel
/// sorts them from Linux 2.6.39 on.
const FEWEST_SORTED: usize = 32;
/// The fewest entries of a table whose names are in no order. A driver can
/// hold a short table of functions and names of its own.
const FEWEST_UNSORTED: usize = 500;
/// The longest name, as `KSYM_NAME_LEN` of the kernel allows.
const LONGEST_NAME: usize = 511;
/// How far the names of two entries in a row can be from each other.
const WIDEST_STRINGS: u64 = 4 << 20;
/// How far a symbol can be from its name.
const WIDEST_KERNEL: u64 = 1 << 30;
/// A smaller word is a number.
const LOWEST_POINTER: u64 = 0x1000;
/// The most bytes that align `__ksymtab_gpl` after `__ksymtab`.
const WIDEST_GAP: usize = 64;
/// How many names of a run of pointers are read to find the base.
const NAMES_SAMPLED: usize = 64;
/// How many runs of pointers are read to find the base, the longest first.
const RUNS_TRIED: usize = 16;

/// Find and read the exported symbols of `image`, a kernel that is not
/// compressed.
///
/// The positions are [`Position::Address`] where the entries hold pointers,
/// and [`Position::InImage`] where they hold distances. Distances are right
/// only in a flat image, or in a file that keeps its sections as far apart as
/// memory does.
pub fn find(image: &[u8], layout: Layout) -> Result<Table, FindError> {
    let names = Names::of(image);
    let image = Image { bytes: image, order: layout.order };
    let shapes = [Fields::Two, Fields::Three]
        .into_iter()
        .flat_map(|fields| [Cell::Distance, Cell::Pointer(layout.width)].map(|cell| (cell, fields)))
        .map(|(cell, fields)| Shape { cell, fields });
    shapes
        .flat_map(|shape| match shape.cell {
            Cell::Distance => entries_of(image, &names, shape, Anchor::Entry),
            Cell::Pointer(_) => bases(image, &names, shape)
                .into_iter()
                .flat_map(|base| entries_of(image, &names, shape, Anchor::Base(base)))
                .collect(),
        })
        .max_by_key(Entries::count)
        .map(|entries| entries.table(image))
        .ok_or(match names.most_in_a_row {
            (count, offset) if count >= FEWEST_UNSORTED => {
                FindError::Incomplete { part: "__ksymtab_strings", offset }
            }
            _ => FindError::Absent,
        })
}

/// What each field of an entry holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cell {
    Pointer(Width),
    /// The distance from the field to what it points at, in 32 bits.
    Distance,
}

impl Cell {
    fn bytes(self) -> usize {
        match self {
            Self::Pointer(width) => width.bytes(),
            Self::Distance => 4,
        }
    }
}

/// The fields of an entry: the symbol, its name, and the namespace from
/// Linux 5.4 on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fields {
    Two,
    Three,
}

/// How an entry is laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shape {
    cell: Cell,
    fields: Fields,
}

impl Shape {
    fn stride(self) -> usize {
        self.cell.bytes()
            * match self.fields {
                Fields::Two => 2,
                Fields::Three => 3,
            }
    }

    /// The offset of the name field of the entry at `entry`.
    fn name_field(self, entry: usize) -> usize {
        entry + self.cell.bytes()
    }
}

/// What the fields of an entry are relative to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Anchor {
    /// Each field is a distance from itself.
    Entry,
    /// Each field is an address, in an image that loads here.
    Base(u64),
}

/// The bytes of an image, with the order of its words.
#[derive(Clone, Copy)]
struct Image<'a> {
    bytes: &'a [u8],
    order: ByteOrder,
}

impl<'a> Image<'a> {
    fn word(self, at: usize) -> Option<u32> {
        let bytes = self.bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(match self.order {
            ByteOrder::Little => u32::from_le_bytes(bytes),
            ByteOrder::Big => u32::from_be_bytes(bytes),
        })
    }

    fn pointer(self, at: usize, width: Width) -> Option<u64> {
        match width {
            Width::Bits32 => self.word(at).map(u64::from),
            Width::Bits64 => {
                let bytes = self.bytes.get(at..at.checked_add(8)?)?.try_into().ok()?;
                Some(match self.order {
                    ByteOrder::Little => u64::from_le_bytes(bytes),
                    ByteOrder::Big => u64::from_be_bytes(bytes),
                })
            }
        }
    }

    /// The offset in the image that the distance at `at` leads to, which can
    /// be past the end, as that of a variable of `.bss`.
    fn at_distance(self, at: usize) -> Option<u64> {
        let distance = i64::from(self.word(at)?.cast_signed());
        u64::try_from(at as i64 + distance).ok()
    }

    /// The offset of the name of the entry at `entry`.
    fn name_offset(self, shape: Shape, anchor: Anchor, entry: usize) -> Option<usize> {
        let field = shape.name_field(entry);
        let offset = match (shape.cell, anchor) {
            (Cell::Pointer(width), Anchor::Base(base)) => {
                self.pointer(field, width)?.checked_sub(base)?
            }
            _ => self.at_distance(field)?,
        };
        usize::try_from(offset).ok().filter(|&offset| offset < self.bytes.len())
    }

    /// Where the symbol of the entry at `entry` is.
    fn position(self, shape: Shape, entry: usize) -> Option<Position> {
        match shape.cell {
            // A weak symbol that nothing defines is at zero.
            Cell::Pointer(width) => {
                self.pointer(entry, width).filter(|&address| address != 0).map(Position::Address)
            }
            Cell::Distance => self.at_distance(entry).map(Position::InImage),
        }
    }

    /// The name that starts at `offset`, where the bytes there read as one.
    fn name_at(self, offset: usize) -> Option<&'a str> {
        let rest = self.bytes.get(offset..)?;
        let end = rest.iter().take(LONGEST_NAME + 1).position(|&byte| byte == 0)?;
        is_name(&rest[..end]).then(|| core::str::from_utf8(&rest[..end]).ok()).flatten()
    }
}

/// Report whether `text` reads as the name of a symbol of C.
fn is_name(text: &[u8]) -> bool {
    text.len() > 1
        && text.len() <= LONGEST_NAME
        && !text[0].is_ascii_digit()
        && text.iter().all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
}

/// Where each text that reads as a name starts, after a NUL.
struct Names {
    /// Each start, in order.
    starts: Vec<usize>,
    /// One bit for each byte of the image, set at each start.
    bits: Vec<u64>,
    /// The most names with one NUL between each two, and the offset of the
    /// first of them.
    most_in_a_row: (usize, usize),
}

impl Names {
    fn of(image: &[u8]) -> Self {
        let mut names = Self {
            starts: Vec::new(),
            bits: vec![0; image.len().div_ceil(64)],
            most_in_a_row: (0, 0),
        };
        let mut start = 0;
        let mut row = (0, 0);
        for text in image.split(|&byte| byte == 0) {
            if is_name(text) {
                names.starts.push(start);
                names.bits[start / 64] |= 1 << (start % 64);
                if row.0 == 0 {
                    row.1 = start;
                }
                row.0 += 1;
            } else {
                row.0 = 0;
            }
            if row.0 > names.most_in_a_row.0 {
                names.most_in_a_row = row;
            }
            start += text.len() + 1;
        }
        names
    }

    fn starts_at(&self, offset: usize) -> bool {
        self.bits.get(offset / 64).is_some_and(|bits| bits >> (offset % 64) & 1 == 1)
    }
}

/// The bases at which a run of entries of pointers, each read as `shape`,
/// leads to names.
fn bases(image: Image<'_>, names: &Names, shape: Shape) -> Vec<u64> {
    let mut runs = pointer_runs(image, shape);
    runs.sort_by_key(|run| core::cmp::Reverse(run.len()));
    let mut bases: Vec<u64> =
        runs.iter().take(RUNS_TRIED).filter_map(|run| base_of(names, run)).collect();
    bases.sort_unstable();
    bases.dedup();
    bases
}

/// The name pointers of each run of entries that read as pointers into one
/// kernel, with the names close to each other.
fn pointer_runs(image: Image<'_>, shape: Shape) -> Vec<Vec<u64>> {
    let Cell::Pointer(width) = shape.cell else { return Vec::new() };
    let mut runs = Vec::new();
    for phase in (0..shape.stride()).step_by(width.bytes()) {
        let mut run: Vec<u64> = Vec::new();
        let mut near = 0;
        let mut end = |run: &mut Vec<u64>, near: &mut usize| {
            if run.len() >= FEWEST_SORTED && *near * 2 > run.len() && are_distinct(run) {
                runs.push(core::mem::take(run));
            }
            run.clear();
            *near = 0;
        };
        for entry in (phase..image.bytes.len()).step_by(shape.stride()) {
            let Some(name) = image.pointer(shape.name_field(entry), width) else { break };
            // Small numbers and one value again and again are no pointers.
            if run.last().is_some_and(|&last| last == name || last.abs_diff(name) > WIDEST_STRINGS)
            {
                end(&mut run, &mut near);
            }
            if name < LOWEST_POINTER {
                end(&mut run, &mut near);
                continue;
            }
            run.push(name);
            let symbol = image.pointer(entry, width).unwrap_or_default();
            near += usize::from(symbol.abs_diff(name) < WIDEST_KERNEL);
        }
        end(&mut run, &mut near);
    }
    runs
}

/// Report whether few of the values of `run` are in it twice.
fn are_distinct(run: &[u64]) -> bool {
    let mut sorted = run.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.len() * 10 >= run.len() * 9
}

/// The base at which the pointers of `run` lead to the starts of names.
fn base_of(names: &Names, run: &[u64]) -> Option<u64> {
    /// The pivots tried: the linker can end one name inside another, so a
    /// pointer can lead past the start of a text.
    const PIVOTS: usize = 4;
    let step = run.len().div_ceil(NAMES_SAMPLED);
    let sample: Vec<u64> = run.iter().copied().step_by(step).collect();
    let most_misses = sample.len() / 5;
    let misses_at = |base: u64| {
        sample
            .iter()
            .filter(|&&pointer| {
                !pointer
                    .checked_sub(base)
                    .and_then(|offset| usize::try_from(offset).ok())
                    .is_some_and(|offset| names.starts_at(offset))
            })
            .take(most_misses + 1)
            .count()
    };
    sample.iter().take(PIVOTS).find_map(|&pivot| {
        names
            .starts
            .iter()
            .filter_map(|&start| pivot.checked_sub(start as u64))
            .map(|base| (misses_at(base), base))
            .filter(|&(misses, _)| misses <= most_misses)
            .min()
            .map(|(_, base)| base)
    })
}

/// The entries of one or two tables, in order, with where each name is.
struct Entries {
    shape: Shape,
    anchor: Anchor,
    /// The offset of each entry and of its name.
    places: Vec<(usize, usize)>,
}

impl Entries {
    fn count(&self) -> usize {
        self.places.len()
    }

    fn table(&self, image: Image<'_>) -> Table {
        let name_of = |&(_, name): &(usize, usize)| image.name_at(name).unwrap_or_default();
        let symbols = self
            .places
            .iter()
            .filter_map(|place| {
                Some(Symbol {
                    position: image.position(self.shape, place.0)?,
                    letter: None,
                    name: name_of(place).to_string(),
                })
            })
            .collect();
        let mut parts = Vec::new();
        parts.extend(self.places.first().map(|&(entry, _)| ("__ksymtab", entry)));
        // The names are in order inside each table, so the one place where
        // they start again is the start of the second.
        let mut restarts =
            self.places.windows(2).filter(|pair| name_of(&pair[0]) > name_of(&pair[1]));
        if let (Some(pair), None) = (restarts.next(), restarts.next()) {
            parts.push(("__ksymtab_gpl", pair[1].0));
        }
        let strings = self.places.iter().map(|&(_, name)| name).min();
        parts.extend(strings.map(|strings| ("__ksymtab_strings", strings)));
        let base = match self.anchor {
            Anchor::Entry => None,
            Anchor::Base(base) => Some(base),
        };
        Table { symbols, parts, base }
    }
}

/// Each run of entries in `image` that lead to names, with a run that
/// follows another at the next alignment joined to it.
fn entries_of(image: Image<'_>, names: &Names, shape: Shape, anchor: Anchor) -> Vec<Entries> {
    let mut runs: Vec<Range<usize>> = (0..shape.stride())
        .step_by(4)
        .flat_map(|phase| runs_at(image, names, shape, anchor, phase))
        .filter(|run| is_table(image, names, shape, anchor, run))
        .collect();
    runs.sort_by_key(|run| run.start);
    let mut joined: Vec<(usize, Entries)> = Vec::new();
    for run in runs {
        let places = places_in(image, shape, anchor, &run);
        match joined.last_mut() {
            Some((end, entries)) if run.start >= *end && run.start - *end <= WIDEST_GAP => {
                *end = run.end;
                entries.places.extend(places);
            }
            _ => joined.push((run.end, Entries { shape, anchor, places: places.collect() })),
        }
    }
    joined.into_iter().map(|(_, entries)| entries).collect()
}

fn places_in(
    image: Image<'_>,
    shape: Shape,
    anchor: Anchor,
    run: &Range<usize>,
) -> impl Iterator<Item = (usize, usize)> {
    run.clone()
        .step_by(shape.stride())
        .filter_map(move |entry| Some((entry, image.name_offset(shape, anchor, entry)?)))
}

/// Each run of entries, `phase` bytes into the image and a whole number of
/// entries on, that starts and ends with one that leads to the start of a
/// name. Between them, a name can end inside a longer one.
fn runs_at(
    image: Image<'_>,
    names: &Names,
    shape: Shape,
    anchor: Anchor,
    phase: usize,
) -> Vec<Range<usize>> {
    let mut runs = Vec::new();
    let mut run: Option<Range<usize>> = None;
    for entry in (phase..image.bytes.len()).step_by(shape.stride()) {
        let name = image.name_offset(shape, anchor, entry);
        if name.is_some_and(|name| names.starts_at(name)) {
            let start = run.take().map_or(entry, |run| run.start);
            run = Some(start..entry + shape.stride());
        } else if run.is_some() && name.and_then(|name| image.name_at(name)).is_none() {
            runs.extend(run.take());
        }
    }
    runs.extend(run);
    runs.retain(|run| run.len() / shape.stride() >= FEWEST_SORTED);
    runs
}

/// Report whether the entries of `run` read as a table of the kernel: most
/// names start a text, and they are in order, or there are many.
fn is_table(
    image: Image<'_>,
    names: &Names,
    shape: Shape,
    anchor: Anchor,
    run: &Range<usize>,
) -> bool {
    let places: Vec<(usize, usize)> = places_in(image, shape, anchor, run).collect();
    let starts = places.iter().filter(|&&(_, name)| names.starts_at(name)).count();
    let in_order = places
        .windows(2)
        .filter(|pair| image.name_at(pair[0].1) < image.name_at(pair[1].1))
        .count();
    let is_sorted = in_order * 20 >= (places.len() - 1) * 19;
    starts * 5 >= places.len() * 4 && (is_sorted || places.len() >= FEWEST_UNSORTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KERNEL: u64 = 0x8020_8000;
    const LITTLE_32: Layout = Layout { width: Width::Bits32, order: ByteOrder::Little };

    /// A word that follows from `seed`, for a test that needs many.
    fn mixed(seed: u64) -> u64 {
        let word = seed.wrapping_add(0x9e37_79b9_7f4a_7c15).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word ^ (word >> 31)
    }

    /// `count` names of many lengths, in order.
    fn sorted_names(count: usize, prefix: &str) -> Vec<String> {
        let mut names: Vec<String> = (0..count)
            .map(|index| {
                let word = mixed(index as u64);
                let length = 1 + (word % 13) as usize;
                format!("{prefix}{:0length$x}_{index}", word >> 56)
            })
            .collect();
        names.sort();
        names
    }

    /// A kernel with an export table, and what a reader must find in it.
    struct Kernel {
        shape: Shape,
        order: ByteOrder,
        base: u64,
        /// The bytes of code before the table, which the symbols are in.
        code: usize,
        plain: Vec<String>,
        gpl: Vec<String>,
    }

    impl Kernel {
        fn new(cell: Cell, fields: Fields) -> Self {
            Self {
                shape: Shape { cell, fields },
                order: ByteOrder::Little,
                base: KERNEL,
                code: 0x2000,
                plain: sorted_names(60, "a"),
                gpl: sorted_names(40, "a"),
            }
        }

        fn layout(&self) -> Layout {
            let width = match self.shape.cell {
                Cell::Pointer(width) => width,
                Cell::Distance => Width::Bits64,
            };
            Layout { width, order: self.order }
        }

        fn names(&self) -> impl Iterator<Item = &String> {
            self.plain.iter().chain(&self.gpl)
        }

        /// The offset in the image of the symbol of the entry `index`.
        fn symbol(&self, index: usize) -> usize {
            (mixed(index as u64 ^ 0x55) as usize % self.code) & !3
        }

        fn image(&self) -> Vec<u8> {
            let mut image: Vec<u8> = (0..self.code).map(|at| mixed(at as u64) as u8).collect();
            let count = self.names().count();
            let strings = image.len() + count * self.shape.stride();
            // The linker keeps the names in the order of the files that
            // export them, and the entries in the order of the names.
            let mut by_file: Vec<(usize, &String)> = self.names().enumerate().collect();
            by_file.sort_by_key(|&(index, _)| mixed(index as u64 ^ 0xaa));
            let mut text = vec![0];
            let mut places = vec![0; count];
            for (index, name) in by_file {
                places[index] = strings + text.len();
                text.extend(name.bytes().chain([0]));
            }
            for (index, &name) in places.iter().enumerate() {
                self.put(&mut image, self.symbol(index));
                self.put(&mut image, name);
                if self.shape.fields == Fields::Three {
                    self.put(&mut image, strings);
                }
            }
            image.extend(text);
            image
        }

        /// Append a field that leads to `target`.
        fn put(&self, image: &mut Vec<u8>, target: usize) {
            let (value, bytes) = match self.shape.cell {
                Cell::Pointer(width) => (self.base + target as u64, width.bytes()),
                Cell::Distance => ((target as u64).wrapping_sub(image.len() as u64), 4),
            };
            match self.order {
                ByteOrder::Little => image.extend(&value.to_le_bytes()[..bytes]),
                ByteOrder::Big => image.extend(&value.to_be_bytes()[8 - bytes..]),
            }
        }

        fn expected(&self) -> Vec<Symbol> {
            self.names()
                .enumerate()
                .map(|(index, name)| {
                    let offset = self.symbol(index) as u64;
                    let position = match self.shape.cell {
                        Cell::Pointer(_) => Position::Address(self.base + offset),
                        Cell::Distance => Position::InImage(offset),
                    };
                    Symbol { position, letter: None, name: name.clone() }
                })
                .collect()
        }

        fn expected_base(&self) -> Option<u64> {
            matches!(self.shape.cell, Cell::Pointer(_)).then_some(self.base)
        }
    }

    const CELLS: [Cell; 3] =
        [Cell::Pointer(Width::Bits32), Cell::Pointer(Width::Bits64), Cell::Distance];

    /// Each layout, in each byte order, with any base and number of names,
    /// reads back as it was written.
    #[test]
    fn each_layout_reads_back() {
        bolero::check!().with_type::<(u8, bool, bool, u16, u8, u8, u8)>().for_each(
            |&(cell, three, big, base, code, plain, gpl)| {
                let cell = CELLS[usize::from(cell) % CELLS.len()];
                let kernel = Kernel {
                    order: if big { ByteOrder::Big } else { ByteOrder::Little },
                    base: u64::from(base) << 12,
                    code: 0x1000 + usize::from(code) * 8,
                    plain: sorted_names(FEWEST_SORTED + usize::from(plain), "a"),
                    gpl: sorted_names(usize::from(gpl) % 8, "a"),
                    ..Kernel::new(cell, if three { Fields::Three } else { Fields::Two })
                };
                let table = find(&kernel.image(), kernel.layout()).expect("a table");
                assert_eq!(table.symbols, kernel.expected());
                assert_eq!(table.base, kernel.expected_base());
            },
        );
    }

    #[test]
    fn any_bytes_give_no_panic() {
        bolero::check!().with_type::<(Vec<u8>, bool, bool)>().for_each(|(image, wide, big)| {
            let width = if *wide { Width::Bits64 } else { Width::Bits32 };
            let order = if *big { ByteOrder::Big } else { ByteOrder::Little };
            let _ = find(image, Layout { width, order });
        });
    }

    /// A table whose image was cut or written over gives fewer symbols or
    /// none, and no panic.
    #[test]
    fn a_damaged_kernel_gives_no_panic() {
        let kernels = CELLS.map(|cell| {
            let kernel = Kernel::new(cell, Fields::Three);
            (kernel.image(), kernel.layout())
        });
        bolero::check!().with_type::<(u8, u16, u16, [u8; 8])>().for_each(
            |&(which, at, cut, bytes)| {
                let (image, layout) = &kernels[usize::from(which) % kernels.len()];
                let mut image = image.clone();
                let at = usize::from(at) % (image.len() - bytes.len());
                image[at..at + bytes.len()].copy_from_slice(&bytes);
                image.truncate(image.len().saturating_sub(usize::from(cut) % 0x800));
                let _ = find(&image, *layout);
            },
        );
    }

    #[test]
    fn the_parts_name_both_tables_and_the_names() {
        let kernel = Kernel::new(Cell::Pointer(Width::Bits32), Fields::Three);
        let table = find(&kernel.image(), LITTLE_32).expect("a table");
        let gpl = kernel.code + kernel.plain.len() * 12;
        let strings = gpl + kernel.gpl.len() * 12 + 1;
        assert_eq!(
            table.parts,
            [("__ksymtab", kernel.code), ("__ksymtab_gpl", gpl), ("__ksymtab_strings", strings)]
        );
    }

    /// The GPL table can start at an alignment of its own.
    #[test]
    fn a_gpl_table_after_a_gap_joins_the_first() {
        let kernel = Kernel { gpl: Vec::new(), ..Kernel::new(Cell::Distance, Fields::Three) };
        let mut image = kernel.image();
        image.resize(image.len().next_multiple_of(4), 0);
        let strings = image.len();
        let names = sorted_names(40, "g");
        image.extend(names.iter().flat_map(|name| name.bytes().chain([0])));
        image.resize(image.len().next_multiple_of(4), 0);
        // Two tables of the same names, 8 bytes apart.
        for _ in 0..2 {
            let mut name = strings;
            for text in &names {
                kernel.put(&mut image, 0);
                kernel.put(&mut image, name);
                kernel.put(&mut image, strings);
                name += text.len() + 1;
            }
            image.extend([0; 8]);
        }
        let table = find(&image, kernel.layout()).expect("a table");
        assert_eq!(table.symbols.len(), 80);
        assert_eq!(table.parts[1].1 - table.parts[0].1, 40 * 12 + 8);
    }

    /// The linker can keep `page` only as the end of `free_page`.
    #[test]
    fn a_name_can_end_inside_another() {
        let kernel = Kernel {
            plain: sorted_names(60, "ab"),
            gpl: Vec::new(),
            ..Kernel::new(Cell::Pointer(Width::Bits32), Fields::Two)
        };
        let mut image = kernel.image();
        let field = kernel.code + 30 * 8 + 4;
        let name = u32::from_le_bytes(image[field..field + 4].try_into().expect("4 bytes"));
        image[field..field + 4].copy_from_slice(&(name + 1).to_le_bytes());
        let table = find(&image, LITTLE_32).expect("a table");
        assert_eq!(table.symbols.len(), kernel.plain.len());
        assert_eq!(table.symbols[30].name, kernel.plain[30][1..]);
    }

    #[test]
    fn a_weak_symbol_that_nothing_defines_is_left_out() {
        let kernel = Kernel::new(Cell::Pointer(Width::Bits32), Fields::Two);
        let mut image = kernel.image();
        image[kernel.code + 80..kernel.code + 84].fill(0);
        let table = find(&image, LITTLE_32).expect("a table");
        assert_eq!(table.symbols.len(), kernel.names().count() - 1);
    }

    /// A driver can hold a short table of functions and names.
    #[test]
    fn a_short_table_in_no_order_is_no_export_table() {
        let mut kernel = Kernel::new(Cell::Pointer(Width::Bits32), Fields::Two);
        kernel.gpl.clear();
        kernel.plain.sort_by_key(|name| mixed(name.len() as u64 ^ u64::from(name.as_bytes()[1])));
        assert_eq!(find(&kernel.image(), LITTLE_32), Err(FindError::Absent));
    }

    /// The kernels before 2.6.39 keep the entries in the order of the files.
    #[test]
    fn a_long_table_in_no_order_reads() {
        let mut kernel = Kernel::new(Cell::Pointer(Width::Bits32), Fields::Two);
        kernel.plain = sorted_names(FEWEST_UNSORTED, "a");
        kernel.plain.sort_by_key(|name| mixed(name.len() as u64 ^ u64::from(name.as_bytes()[1])));
        kernel.gpl.clear();
        let table = find(&kernel.image(), LITTLE_32).expect("a table");
        assert_eq!(table.symbols, kernel.expected());
    }

    #[test]
    fn names_with_no_table_are_incomplete() {
        let text: Vec<u8> = sorted_names(FEWEST_UNSORTED, "a")
            .iter()
            .flat_map(|name| name.bytes().chain([0]))
            .collect();
        assert_eq!(
            find(&text, LITTLE_32),
            Err(FindError::Incomplete { part: "__ksymtab_strings", offset: 0 })
        );
        assert_eq!(find(&[], LITTLE_32), Err(FindError::Absent));
    }
}
