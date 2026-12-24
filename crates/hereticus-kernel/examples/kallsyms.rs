//! Print the kallsyms of a kernel image that is not compressed.
//!
//! `cargo run --release -p hereticus-kernel --example kallsyms -- IMAGE 64 little`

use std::time::Instant;

use hereticus_kernel::{ByteOrder, Layout, Position, Width, kallsyms};

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [path, width, order] = &arguments[..] else {
        eprintln!("usage: kallsyms IMAGE 32|64 little|big");
        std::process::exit(2);
    };
    let layout = Layout {
        width: if width == "64" { Width::Bits64 } else { Width::Bits32 },
        order: if order == "big" { ByteOrder::Big } else { ByteOrder::Little },
    };
    let image = std::fs::read(path).expect("the image reads");
    let start = Instant::now();
    let found = kallsyms::find(&image, layout);
    let took = start.elapsed();
    match found {
        Ok(table) => {
            eprintln!("{} symbols in {took:?}", table.symbols.len());
            for (part, offset) in &table.parts {
                eprintln!("  {offset:#x} {part}");
            }
            for symbol in &table.symbols {
                let (kind, value) = match symbol.position {
                    Position::Address(address) => ("address", address),
                    Position::AfterText(offset) => ("text+", offset),
                    Position::InImage(offset) => ("image+", offset),
                };
                println!("{value:x} {} {} {kind}", symbol.letter.unwrap_or('?'), symbol.name);
            }
        }
        Err(error) => eprintln!("{error}, in {took:?}"),
    }
}
