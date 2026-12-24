use super::*;
use crate::{ByteOrder, Position, Width};

const BASE_32: u64 = 0xc000_8000;
const BASE_64: u64 = 0xffff_ffff_8100_0000;

/// Where the build puts the positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    /// Before the count, to Linux 6.3.
    First,
    /// After the token index, from Linux 6.4 on.
    Last,
}

/// How the build writes the positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Addresses,
    FromBase,
    /// The first symbols are variables of a CPU, at low addresses.
    AbsolutePercpu,
    /// From a base that is zero until the kernel relocates itself.
    FromZeroBase,
    FromEntry,
}

/// A kernel to build an image of.
#[derive(Clone, Copy, Debug)]
struct Build {
    layout: Layout,
    order: Order,
    kind: Kind,
    markers: Width,
    /// Whether three bytes for each symbol come after the markers, or after
    /// the positions where those are last.
    has_seqs: bool,
    /// Bytes before the table, so that it can be at any alignment.
    lead: usize,
    /// What each array is aligned to.
    alignment: usize,
    /// How far above the base the first symbol is. The build takes the base
    /// from the lowest symbol, then leaves some symbols out.
    gap: u64,
    /// The base, where it is not the usual one.
    base: Option<u64>,
}

const X86_64: Build = Build {
    layout: Layout { width: Width::Bits64, order: ByteOrder::Little },
    order: Order::First,
    kind: Kind::AbsolutePercpu,
    markers: Width::Bits32,
    has_seqs: false,
    lead: 64,
    alignment: 8,
    gap: 0,
    base: None,
};

/// A symbol to write: its text with the type, and its address.
type Source = (String, u64);

/// The bytes of an image, with each array aligned alike.
struct Writer {
    bytes: Vec<u8>,
    layout: Layout,
    lead: usize,
    alignment: usize,
}

impl Writer {
    fn align(&mut self) {
        let len = (self.bytes.len() - self.lead).next_multiple_of(self.alignment);
        self.bytes.resize(self.lead + len, 0);
    }

    fn put(&mut self, len: usize, value: u64) {
        match self.layout.order {
            ByteOrder::Little => self.bytes.extend(&value.to_le_bytes()[..len]),
            ByteOrder::Big => self.bytes.extend(&value.to_be_bytes()[8 - len..]),
        }
    }

    fn pointer(&mut self, value: u64) {
        self.put(self.layout.width.bytes(), value);
    }
}

/// The 256 texts: each character that `sources` use stands for itself, and
/// the others stand for common pieces, or for nothing where those run out.
fn token_texts(sources: &[Source]) -> Vec<String> {
    let mut pieces = ["sys_", "init", "get_", "_lock", "Tdo_", "the"].into_iter();
    let used: std::collections::BTreeSet<u8> =
        sources.iter().flat_map(|(text, _)| text.bytes()).collect();
    (0..=u8::MAX)
        .map(|byte| match used.contains(&byte) {
            true => char::from(byte).to_string(),
            false => pieces.next().unwrap_or_default().to_string(),
        })
        .collect()
}

/// `text` as tokens, the longest first.
fn tokens_of(text: &str, texts: &[String]) -> Vec<u8> {
    let mut rest = text;
    let mut tokens = Vec::new();
    while !rest.is_empty() {
        let (token, piece) = texts
            .iter()
            .enumerate()
            .filter(|(_, piece)| !piece.is_empty() && rest.starts_with(piece.as_str()))
            .max_by_key(|(_, piece)| piece.len())
            .expect("each character is a token");
        tokens.push(token as u8);
        rest = &rest[piece.len()..];
    }
    tokens
}

impl Build {
    fn base(self) -> u64 {
        self.base.unwrap_or(match self.layout.width {
            Width::Bits32 => BASE_32,
            Width::Bits64 => BASE_64,
        })
    }

    /// `count` symbols that rise, from numbers that `seed` gives.
    fn sources(self, count: usize, seed: u64) -> Vec<Source> {
        let mut state = seed | 1;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let percpu = if self.kind == Kind::AbsolutePercpu { count / 50 } else { 0 };
        let mut address = 0;
        (0..count)
            .map(|index| {
                if index == percpu {
                    address = self.base() + self.gap;
                }
                let letter = char::from(b"TtDdRrBbW"[next() as usize % 9]);
                let stem = ["do_", "sys_", "get_x", "init.", "a$b_"][next() as usize % 5];
                let source = (format!("{letter}{stem}{:x}", next() % 100_000), address);
                // Several names can be at one address.
                address += next() % 4 * 16;
                source
            })
            .collect()
    }

    fn write_positions(self, out: &mut Writer, sources: &[Source]) {
        out.align();
        let base = self.base();
        for (_, address) in sources {
            match self.kind {
                Kind::Addresses => out.pointer(*address),
                Kind::AbsolutePercpu if *address < base => out.put(4, *address),
                Kind::AbsolutePercpu => out.put(4, !(address - base) & 0xffff_ffff),
                Kind::FromBase | Kind::FromZeroBase => out.put(4, address - base),
                Kind::FromEntry => {
                    // `_text` is at the start of the image.
                    let here = out.bytes.len() as u64;
                    out.put(4, (address - base).wrapping_sub(here) & 0xffff_ffff);
                }
            }
        }
        out.align();
        match self.kind {
            Kind::FromBase | Kind::AbsolutePercpu => out.pointer(base),
            Kind::FromZeroBase => out.pointer(0),
            Kind::Addresses | Kind::FromEntry => {}
        }
        out.align();
    }

    fn write_seqs(self, out: &mut Writer, count: usize) {
        if self.has_seqs {
            for index in 0..count {
                let shuffled = (index * 7919 % count) as u32;
                out.bytes.extend(&shuffled.to_be_bytes()[1..]);
            }
            out.align();
        }
    }

    fn image(self, sources: &[Source]) -> Vec<u8> {
        let texts = token_texts(sources);
        // Bytes that end no array and look like none.
        let filler = |len: usize| (0..len).map(|index| 0x91 ^ (index % 7) as u8);
        let mut out = Writer {
            bytes: filler(self.lead).collect(),
            layout: self.layout,
            lead: self.lead,
            alignment: self.alignment,
        };
        if self.order == Order::First {
            self.write_positions(&mut out, sources);
        }
        out.pointer(sources.len() as u64);
        out.align();
        let names = out.bytes.len();
        let mut markers = Vec::new();
        for (index, (text, _)) in sources.iter().enumerate() {
            if index % 256 == 0 {
                markers.push(out.bytes.len() - names);
            }
            let tokens = tokens_of(text, &texts);
            match tokens.len() {
                len @ ..0x80 => out.bytes.push(len as u8),
                len => out.bytes.extend([len as u8 | 0x80, (len >> 7) as u8]),
            }
            out.bytes.extend(tokens);
        }
        out.align();
        for marker in markers {
            out.put(self.markers.bytes(), marker as u64);
        }
        out.align();
        if self.order == Order::First {
            self.write_seqs(&mut out, sources.len());
        }
        let mut starts = Vec::new();
        let table = out.bytes.len();
        for text in &texts {
            starts.push(out.bytes.len() - table);
            out.bytes.extend(text.bytes().chain([0]));
        }
        out.align();
        for start in starts {
            out.put(2, start as u64);
        }
        if self.order == Order::Last {
            self.write_positions(&mut out, sources);
            self.write_seqs(&mut out, sources.len());
        }
        out.bytes.extend(filler(100));
        out.bytes
    }

    fn position(self, address: u64) -> Position {
        match self.kind {
            Kind::FromZeroBase => Position::AfterText(address - self.base()),
            Kind::FromEntry => Position::InImage(address - self.base()),
            Kind::Addresses | Kind::FromBase | Kind::AbsolutePercpu => Position::Address(address),
        }
    }

    fn assert_reads(self, sources: &[Source]) {
        let table = find(&self.image(sources), self.layout)
            .unwrap_or_else(|error| panic!("{self:?} of {}: {error}", sources.len()));
        let expected: Vec<Symbol> = sources
            .iter()
            .map(|(text, address)| Symbol {
                position: self.position(*address),
                letter: text.chars().next(),
                name: text[1..].to_string(),
            })
            .collect();
        assert_eq!(table.symbols, expected, "{self:?}");
    }
}

/// Every layout that a version of Linux has had, and mixes that none has.
#[test]
fn any_layout_reads_back() {
    bolero::check!().with_type::<(u64, u16, u8, u8, u8)>().for_each(
        |&(seed, count, kind, shape, lead)| {
            let bit = |at: u8| shape >> at & 1 == 1;
            let width = if bit(0) { Width::Bits64 } else { Width::Bits32 };
            let order = if bit(1) { ByteOrder::Big } else { ByteOrder::Little };
            let order_of_arrays = if bit(2) { Order::Last } else { Order::First };
            let build = Build {
                layout: Layout { width, order },
                order: order_of_arrays,
                kind: [
                    Kind::Addresses,
                    Kind::FromBase,
                    Kind::AbsolutePercpu,
                    Kind::FromZeroBase,
                    Kind::FromEntry,
                ][usize::from(kind) % 5],
                markers: if bit(3) { width } else { Width::Bits32 },
                has_seqs: bit(4),
                lead: lead.into(),
                alignment: match (order_of_arrays, bit(5)) {
                    // An assembler that reads `.align 8` as 256 bytes.
                    (Order::First, true) if width == Width::Bits64 => 256,
                    (Order::First, true) => 16,
                    _ => width.bytes(),
                },
                gap: if bit(6) { 0x400 } else { 0 },
                base: None,
            };
            build.assert_reads(&build.sources(800 + usize::from(count) % 1200, seed));
        },
    );
}

/// A name of more than 127 tokens gives its length in two bytes.
#[test]
fn a_long_name_reads_whole() {
    let mut sources = X86_64.sources(1000, 7);
    for (index, len) in [(300, 126), (301, 127), (302, 128), (303, 500)] {
        sources[index].0 = format!("T{}", "q".repeat(len));
    }
    X86_64.assert_reads(&sources);
}

/// The table does not need each digit: a name of a kernel can lack one.
#[test]
fn a_digit_that_no_name_uses_stops_nothing() {
    let mut sources = X86_64.sources(1000, 9);
    for (text, _) in &mut sources {
        *text = text.replace(['4', '7'], "z");
    }
    X86_64.assert_reads(&sources);
}

/// A kernel with no memory management runs at a low address, where an
/// address can pass for an offset.
#[test]
fn low_addresses_are_not_offsets() {
    for order in [Order::First, Order::Last] {
        let layout = Layout { width: Width::Bits32, order: ByteOrder::Big };
        let build = Build {
            layout,
            order,
            kind: Kind::Addresses,
            alignment: 4,
            base: Some(0x0200_0000),
            ..X86_64
        };
        let sources = build.sources(1000, 11);
        let mut image = build.image(&sources);
        // The word before the table is the padding of the section before it.
        image[build.lead - 4..build.lead].fill(0);
        let table = find(&image, layout).expect("a table");
        assert_eq!(table.symbols[1].position, Position::Address(sources[1].1), "{order:?}");
        assert_eq!(table.symbols.last().unwrap().position, Position::Address(sources[999].1));
    }
}

#[test]
fn the_parts_say_where_each_array_is() {
    let build = Build { kind: Kind::FromEntry, order: Order::Last, ..X86_64 };
    let table = find(&build.image(&build.sources(1000, 3)), build.layout).expect("a table");
    let names: Vec<_> = table.parts.iter().map(|part| part.0).collect();
    assert_eq!(
        names,
        [
            names::COUNT,
            names::NAMES,
            names::MARKERS,
            tokens::TABLE,
            tokens::INDEX,
            "kallsyms_offsets"
        ]
    );
    assert_eq!(table.parts[0].1, build.lead);
}

/// A table with one array spoiled gives an error that says which array was
/// found, and no wrong name.
#[test]
fn a_spoiled_array_is_an_error() {
    let build = Build { kind: Kind::FromBase, ..X86_64 };
    let image = build.image(&build.sources(1000, 5));
    let table = find(&image, build.layout).expect("a table");
    let at = |wanted| table.parts.iter().find(|part| part.0 == wanted).expect("a part").1;
    let spoiled = |part, by: usize| {
        let mut image = image.clone();
        image[at(part) + by] ^= 0x55;
        find(&image, build.layout)
    };
    let incomplete = |part| Err(FindError::Incomplete { part, offset: at(part) });
    assert_eq!(spoiled(names::COUNT, 0), incomplete(tokens::TABLE));
    assert_eq!(spoiled(names::MARKERS, 8), incomplete(tokens::TABLE));
    assert_eq!(spoiled(tokens::INDEX, 200), Err(FindError::Absent));
    assert_eq!(spoiled("kallsyms_offsets", 2003), incomplete(names::NAMES));
}

/// Each printable character after the other, as OpenWrt kernels hold it in
/// a table that is not kallsyms.
#[test]
fn a_list_of_characters_is_no_table() {
    let image: Vec<u8> = (b' '..=b'~').flat_map(|byte| [byte, 0]).cycle().take(4096).collect();
    assert_eq!(find(&image, X86_64.layout), Err(FindError::Absent));
}

const LAYOUTS: [Layout; 4] = [
    Layout { width: Width::Bits32, order: ByteOrder::Little },
    Layout { width: Width::Bits32, order: ByteOrder::Big },
    Layout { width: Width::Bits64, order: ByteOrder::Little },
    Layout { width: Width::Bits64, order: ByteOrder::Big },
];

#[test]
fn any_bytes_give_no_panic() {
    bolero::check!().for_each(|bytes: &[u8]| {
        for layout in LAYOUTS {
            let _ = find(bytes, layout);
        }
    });
}

/// A real table with any bytes changed, or cut anywhere, still gives no
/// panic: each check past the token table reads bytes that lie.
#[test]
fn any_change_to_a_table_gives_no_panic() {
    let build = Build { kind: Kind::FromBase, order: Order::Last, ..X86_64 };
    let image = build.image(&build.sources(900, 13));
    bolero::check!().with_type::<(Vec<(u16, u8)>, u16)>().for_each(|(changes, cut)| {
        let mut image = image.clone();
        for &(at, value) in changes {
            let at = usize::from(at) % image.len();
            image[at] = value;
        }
        image.truncate(image.len() - usize::from(*cut) % image.len());
        for layout in LAYOUTS {
            let _ = find(&image, layout);
        }
    });
}

/// Data that passes the first checks everywhere must not make the search
/// slow: a token table again and again, after markers that lead nowhere.
#[test]
fn an_image_made_to_look_like_many_tables_ends_soon() {
    let sources = X86_64.sources(800, 1);
    let texts = token_texts(&sources);
    let mut out = Writer { bytes: Vec::new(), layout: X86_64.layout, lead: 0, alignment: 8 };
    for _ in 0..500 {
        for marker in 0..300 {
            out.put(4, marker * 1024);
        }
        let table = out.bytes.len();
        let mut starts = Vec::new();
        for text in &texts {
            starts.push(out.bytes.len() - table);
            out.bytes.extend(text.bytes().chain([0]));
        }
        out.align();
        for start in starts {
            out.put(2, start as u64);
        }
    }
    let begun = std::time::Instant::now();
    assert!(find(&out.bytes, X86_64.layout).is_err());
    // An optimized build takes a few milliseconds. The limit leaves room for
    // a slow machine, and work that grows with the square passes it.
    assert!(begun.elapsed().as_secs() < 20, "{:?}", begun.elapsed());
}
