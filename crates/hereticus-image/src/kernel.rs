//! The names a Linux kernel holds of its own functions, placed in a binary.

use core::ops::Range;
use std::collections::BTreeMap;

use hereticus_kernel::{ByteOrder, Layout, Position, Symbol, Table, Width, exports, kallsyms};
use hereticus_recovery::scan::{self, Linked};

use crate::obj::Isa;
use crate::syscalls::{SyscallTable, handler_names};

/// The text that opens the banner of each Linux kernel.
const BANNER: &[u8] = b"Linux version ";

/// The address that the raw image of a Linux kernel loads at, where one of
/// its symbol tables shows it.
///
/// The words of a large kernel can point at strings at the wrong base as
/// often as at the right one, so `suggest_base` finds none for some. The
/// table of exports pairs each address with a name, which only one base
/// allows.
pub fn kernel_base(image: &[u8], isa: Isa) -> Option<u64> {
    if !holds(image, BANNER) {
        return None;
    }
    let layout = layout_of(isa);
    let by_exports = || exports::find(image, layout).ok()?.base;
    by_exports().or_else(|| text_of(&kallsyms::find(image, layout).ok()?))
}

/// The address of `_text`, which opens the raw image of a kernel, where
/// `table` holds it.
fn text_of(table: &Table) -> Option<u64> {
    let text = table.symbols.iter().find(|symbol| symbol.name == "_text")?;
    match text.position {
        Position::Address(address) => Some(address),
        Position::AfterText(_) | Position::InImage(_) => None,
    }
}

/// Bytes of the image that load at an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mapping {
    pub offset: u64,
    pub address: u64,
    pub size: u64,
}

/// Where the parts of an image load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Placement {
    /// The address of `_text`, where the code of the kernel starts.
    pub text: u64,
    pub mappings: Vec<Mapping>,
    /// The addresses that can hold code.
    pub code: Vec<Range<u64>>,
}

impl Placement {
    /// A raw image, which loads whole at `base` and can hold code anywhere.
    pub fn of_raw_image(base: u64, size: u64) -> Self {
        Self {
            text: base,
            mappings: vec![Mapping { offset: 0, address: base, size }],
            code: core::iter::once(base..base.saturating_add(size)).collect(),
        }
    }

    /// A linked file, by its sections, or `None` where it has no code.
    pub fn of_object(file: &object::File<'_>) -> Option<Self> {
        use object::{Object as _, ObjectSection as _, SectionKind};

        let sections = || file.sections().filter(|section| section.address() != 0);
        let mappings = sections()
            .filter_map(|section| {
                let (offset, size) = section.file_range()?;
                Some(Mapping { offset, address: section.address(), size })
            })
            .collect();
        let code: Vec<Range<u64>> = sections()
            .filter(|section| section.kind() == SectionKind::Text)
            .map(|section| section.address()..section.address().saturating_add(section.size()))
            .collect();
        let text = file
            .section_by_name(".head.text")
            .or_else(|| file.section_by_name(".text"))
            .map(|section| section.address())
            .or_else(|| code.iter().map(|range| range.start).min())?;
        Some(Self { text, mappings, code })
    }

    /// The address of a symbol of the table whose first part is at offset
    /// `table_at`.
    fn address_of(&self, position: Position, table_at: u64) -> Option<u64> {
        match position {
            Position::Address(address) => Some(address),
            Position::AfterText(distance) => self.text.checked_add(distance),
            // The distances of a table are true in memory, so they count
            // from where the table loads, not from where the symbol lies in
            // the file.
            Position::InImage(offset) => {
                let holder = self.mappings.iter().find(|mapping| {
                    table_at.checked_sub(mapping.offset).is_some_and(|at| at < mapping.size)
                })?;
                Some(holder.address.wrapping_sub(holder.offset).wrapping_add(offset))
            }
        }
    }

    /// Where in the image the byte that loads at `address` is.
    fn offset_of(&self, address: u64) -> Option<usize> {
        self.mappings.iter().find_map(|mapping| {
            let within = address.checked_sub(mapping.address).filter(|&at| at < mapping.size)?;
            usize::try_from(mapping.offset.checked_add(within)?).ok()
        })
    }

    fn holds_code(&self, address: u64) -> bool {
        self.code.iter().any(|range| range.contains(&address))
    }
}

/// The names of the code of a kernel, by address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KernelNames {
    named: BTreeMap<u64, String>,
    /// The functions whose ends are known, as kallsyms names each one.
    exact: Vec<Range<u64>>,
    /// The exports and the syscall handlers, whose ends are not known.
    starts: Vec<u64>,
}

impl KernelNames {
    /// The names `image` holds, or none where it is not a Linux kernel.
    ///
    /// kallsyms names each function, so the exports and the syscall tables,
    /// which `tables` finds, are read only where the kernel has no kallsyms.
    pub fn find<F>(image: &[u8], isa: Isa, placement: &Placement, tables: F) -> Self
    where
        F: FnOnce() -> Vec<SyscallTable>,
    {
        if !holds(image, BANNER) {
            return Self::default();
        }
        let layout = layout_of(isa);
        match kallsyms::find(image, layout) {
            Ok(table) => Self::of_kallsyms(&table, isa, placement),
            Err(_) => {
                let exported = exports::find(image, layout)
                    .map(|table| names_in_code(&table, isa, placement))
                    .unwrap_or_default();
                let handlers = handler_names(&tables(), isa);
                Self::without_ends(exported, handlers, isa, placement, image)
            }
        }
    }

    fn of_kallsyms(table: &Table, isa: Isa, placement: &Placement) -> Self {
        let named = names_in_code(table, isa, placement);
        let starts: Vec<u64> = named.keys().copied().collect();
        // The next name ends a function, but not past the end of its section.
        let exact = starts
            .iter()
            .enumerate()
            .filter_map(|(index, &start)| {
                let section = placement.code.iter().find(|range| range.contains(&start))?;
                let next = starts.get(index + 1).copied().unwrap_or(section.end);
                Some(start..next.min(section.end))
            })
            .collect();
        Self { named, exact, starts: Vec::new() }
    }

    /// The names of the exports and of the syscall handlers. An export has its
    /// true name, so that goes first.
    ///
    /// The kernel exports its variables in the same table, with no mark, and
    /// in a raw image they lie in what can hold code. So a name starts a
    /// function only where its bytes read as a function.
    fn without_ends(
        exported: BTreeMap<u64, String>,
        handlers: BTreeMap<u64, String>,
        isa: Isa,
        placement: &Placement,
        image: &[u8],
    ) -> Self {
        let mut named = exported;
        for (address, name) in handlers {
            if placement.holds_code(address) {
                named.entry(address).or_insert(name);
            }
        }
        let starts = named
            .keys()
            .copied()
            .filter(|&address| {
                placement
                    .offset_of(address)
                    .and_then(|offset| image.get(offset..))
                    .is_some_and(|code| scan::holds_a_function(isa.arch(), code, address))
            })
            .collect();
        Self { named, exact: Vec::new(), starts }
    }

    pub fn is_empty(&self) -> bool {
        self.named.is_empty()
    }

    /// The name of the function at `address`.
    pub fn name_at(&self, address: u64) -> Option<&str> {
        self.named.get(&address).map(String::as_str)
    }

    /// Add what the names say of where functions start to `linked`.
    pub fn add_to(&self, linked: &mut Linked) {
        linked.exported.extend(self.exact.iter().cloned());
        // Each start is a run of its own: a run of many reads as the table
        // of a `switch`.
        linked.pointers.extend(self.starts.iter().map(|&start| vec![start]));
    }
}

/// The name of each address of `table` that is in the code.
fn names_in_code(table: &Table, isa: Isa, placement: &Placement) -> BTreeMap<u64, String> {
    let mut named: BTreeMap<u64, &Symbol> = BTreeMap::new();
    let table_at = table.parts.first().map_or(0, |&(_, offset)| offset as u64);
    for symbol in table.symbols.iter().filter(|symbol| can_name_code(symbol)) {
        let Some(address) = placement
            .address_of(symbol.position, table_at)
            .map(|address| scan::symbol_address(isa.arch(), address))
            .filter(|&address| placement.holds_code(address))
        else {
            continue;
        };
        named.entry(address).and_modify(|held| *held = preferred(held, symbol)).or_insert(symbol);
    }
    named.into_iter().map(|(address, symbol)| (address, symbol.name.clone())).collect()
}

/// Whether `symbol` can name a function. A table with no letters says
/// nothing against it.
fn can_name_code(symbol: &Symbol) -> bool {
    let is_code = symbol.letter.is_none_or(|letter| matches!(letter, 't' | 'T' | 'w' | 'W'));
    // `$a` and `$x` mark where code starts among data, in ARM objects.
    is_code && !symbol.name.is_empty() && !symbol.name.starts_with('$')
}

/// Which of two symbols at one address names it: a global one before a
/// local one, then the first by name, so that the result does not hang on
/// the order of the table.
fn preferred<'s>(one: &'s Symbol, other: &'s Symbol) -> &'s Symbol {
    let key = |symbol: &'s Symbol| {
        let is_local = symbol.letter.is_some_and(|letter| letter.is_ascii_lowercase());
        (is_local, symbol.name.as_str())
    };
    core::cmp::min_by_key(one, other, |symbol| key(symbol))
}

fn holds(image: &[u8], text: &[u8]) -> bool {
    let mut rest = image;
    while let Some(at) = rest.iter().position(|&byte| byte == text[0]) {
        if rest[at..].starts_with(text) {
            return true;
        }
        rest = &rest[at + 1..];
    }
    false
}

fn layout_of(isa: Isa) -> Layout {
    let width = match isa.address_width() {
        crate::links::Width::Bits32 => Width::Bits32,
        crate::links::Width::Bits64 => Width::Bits64,
    };
    let order = match isa.byte_order() {
        crate::links::ByteOrder::Little => ByteOrder::Little,
        crate::links::ByteOrder::Big => ByteOrder::Big,
    };
    Layout { width, order }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0xc000_8000;

    fn symbol(position: Position, letter: Option<char>, name: &str) -> Symbol {
        Symbol { position, letter, name: name.to_string() }
    }

    fn at(address: u64, letter: char, name: &str) -> Symbol {
        symbol(Position::Address(address), Some(letter), name)
    }

    fn table(symbols: &[Symbol]) -> Table {
        Table { symbols: symbols.to_vec(), parts: vec![("table", 0x40)], base: None }
    }

    fn raw() -> Placement {
        Placement::of_raw_image(BASE, 0x100)
    }

    #[test]
    fn each_name_of_kallsyms_ends_where_the_next_starts() {
        let symbols =
            [at(BASE + 0x20, 't', "second"), at(BASE, 'T', "first"), at(BASE + 0x30, 'D', "data")];
        let names = KernelNames::of_kallsyms(&table(&symbols), Isa::Arm32, &raw());
        assert_eq!(names.exact, [BASE..BASE + 0x20, BASE + 0x20..BASE + 0x100]);
        assert_eq!(names.name_at(BASE), Some("first"));
        assert_eq!(names.name_at(BASE + 0x30), None, "data names no function");
    }

    #[test]
    fn a_name_stops_at_the_end_of_its_section() {
        let placement = Placement {
            text: 0x1000,
            mappings: Vec::new(),
            code: vec![0x1000..0x1100, 0x8000..0x8040],
        };
        let symbols = [at(0x1080, 'T', "last"), at(0x8000, 't', "init"), at(0x5000, 't', "gap")];
        let names = KernelNames::of_kallsyms(&table(&symbols), Isa::Aarch64, &placement);
        assert_eq!(names.exact, [0x1080..0x1100, 0x8000..0x8040]);
    }

    #[test]
    fn a_global_name_goes_before_a_local_one_in_any_order() {
        let mut symbols = [at(BASE, 't', "a_local"), at(BASE, 'T', "z"), at(BASE, 'T', "b")];
        for _ in 0..symbols.len() {
            symbols.rotate_left(1);
            let names = KernelNames::of_kallsyms(&table(&symbols), Isa::Arm32, &raw());
            assert_eq!(names.name_at(BASE), Some("b"));
        }
    }

    #[test]
    fn each_position_becomes_an_address() {
        let placement = Placement {
            text: 0x1000,
            mappings: vec![
                Mapping { offset: 0x40, address: 0x1000, size: 0x10 },
                Mapping { offset: 0x50, address: 0x9000, size: 0x10 },
            ],
            code: Vec::new(),
        };
        let address_of = |position| placement.address_of(position, 0x54);
        assert_eq!(address_of(Position::Address(7)), Some(7));
        assert_eq!(placement.offset_of(0x9004), Some(0x54));
        assert_eq!(placement.offset_of(0x1010), None, "past the end of its section");
        assert_eq!(address_of(Position::AfterText(8)), Some(0x1008));
        assert_eq!(address_of(Position::AfterText(u64::MAX)), None);
        assert_eq!(address_of(Position::InImage(0x54)), Some(0x9004));
        let before_the_table = 0x54_u64.wrapping_sub(0x8004);
        assert_eq!(address_of(Position::InImage(before_the_table)), Some(0x1000));
        assert_eq!(placement.address_of(Position::InImage(0), 0x60), None, "not mapped");
    }

    #[test]
    fn the_address_of_text_is_the_base() {
        let text = |position| text_of(&table(&[symbol(position, Some('T'), "_text")]));
        assert_eq!(text(Position::Address(BASE)), Some(BASE));
        assert_eq!(text(Position::AfterText(0)), None);
        assert_eq!(text_of(&table(&[at(BASE, 'T', "_stext")])), None);
    }

    #[test]
    fn exports_and_syscalls_start_functions_and_give_no_ends() {
        let exports = [
            symbol(Position::InImage(0x10), None, "kfree"),
            symbol(Position::InImage(0x40), None, "init_task"),
        ];
        let mut image = [0; 0x100];
        for at in [0x10, 0x20] {
            image[at..at + 4].copy_from_slice(&0xe12f_ff1e_u32.to_le_bytes()); // bx lr
        }
        let exported = names_in_code(&table(&exports), Isa::Arm32, &raw());
        let handlers = BTreeMap::from([
            (BASE + 0x10, "sys_other".to_string()),
            (BASE + 0x20, "sys_read".to_string()),
            (BASE + 0x1000, "sys_outside".to_string()),
        ]);
        let names = KernelNames::without_ends(exported, handlers, Isa::Arm32, &raw(), &image);
        let mut linked = Linked::default();
        names.add_to(&mut linked);
        assert_eq!(linked.pointers, [[BASE + 0x10], [BASE + 0x20]]);
        assert!(linked.exported.is_empty());
        assert_eq!(names.name_at(BASE + 0x10), Some("kfree"), "an export goes first");
        assert_eq!(names.name_at(BASE + 0x20), Some("sys_read"));
        assert_eq!(names.name_at(BASE + 0x1000), None, "not in the code");
        assert_eq!(names.name_at(BASE + 0x40), Some("init_task"), "a call can still show code");
    }

    #[test]
    fn only_a_kernel_is_searched() {
        assert!(holds(b"xLLinux version 6.6", BANNER));
        assert!(!holds(b"Linux versio", BANNER));
        assert!(!holds(b"", BANNER));
        let found =
            KernelNames::find(b"no kernel", Isa::Arm32, &raw(), || unreachable!("no kernel"));
        assert_eq!(found, KernelNames::default());
    }
}
