//! What one function refers to, as `--xrefs-from` lists it.

use hereticus::obj::Binary;
use hereticus::references::{Destination, Reference, references_of};
use hereticus::xrefs::{code_address, function_at};
use tabled::settings::style::HorizontalLine;
use tabled::settings::{Alignment, Style};
use tabled::{Table, Tabled};

use super::Format;
use crate::callees::{function_of, name_of};
use crate::formats::json_string;
use crate::xrefs::name_of_kind;

#[derive(Tabled)]
struct Row {
    #[tabled(rename = "FROM")]
    from: String,
    #[tabled(rename = "KIND")]
    kind: &'static str,
    #[tabled(rename = "TO")]
    to: String,
    #[tabled(rename = "WHAT")]
    what: String,
}

impl Row {
    /// The row of `reference`, with at most `longest` characters of a text.
    fn of(binary: &Binary, reference: &Reference, longest: usize) -> Self {
        let to = address_of(binary, &reference.to).map(|address| format!("{address:#x}"));
        Self {
            from: format!("{:#x}", reference.from),
            kind: name_of_kind(reference.kind),
            to: to.unwrap_or_else(|| "-".to_string()),
            what: shown(binary, &reference.to, longest)
                .or_else(|| {
                    Some(format!(
                        "-> {}",
                        shown(binary, &pointee(binary, &reference.to)?, longest)?
                    ))
                })
                .unwrap_or_else(|| "-".to_string()),
        }
    }
}

/// Print what the function `wanted` of `binary` refers to, where `wanted` is
/// an address in the function or its name in the report.
pub(crate) fn print_references(
    binary: &Binary,
    wanted: &str,
    format: Format,
) -> Result<(), String> {
    /// More of a text than a table shows.
    const LONGEST: usize = 40;

    let index = function_of(binary, wanted)?;
    let references = references_of(binary, index).map_err(|error| error.to_string())?;
    let rows = |longest| references.iter().map(move |at| Row::of(binary, at, longest));
    match format {
        Format::Text => {
            println!("{}", summary(binary, index, references.len()));
            if references.is_empty() {
                return Ok(());
            }
            let mut table = Table::new(rows(LONGEST));
            table
                .with(
                    Style::rounded()
                        .horizontals([(1, HorizontalLine::inherit(Style::modern_rounded()))]),
                )
                .with(Alignment::left());
            println!("{table}");
        }
        Format::Compact => {
            for row in rows(usize::MAX) {
                println!("{}\t{}\t{}\t{}", row.from, row.kind, row.to, row.what);
            }
        }
        Format::Markdown => {
            let mut table = Table::new(rows(LONGEST));
            table.with(Style::markdown());
            println!("{table}");
        }
        // `run` refuses it before it reads the binary.
        Format::Html => unreachable!("--format html needs two binaries"),
        Format::Json => println!("{}", json_references(binary, index, &references)),
    }
    Ok(())
}

/// `to` as its name, or as its text in quotes.
fn shown(binary: &Binary, to: &Destination, longest: usize) -> Option<String> {
    let quoted = |text: String| {
        let more = if text.chars().nth(longest).is_some() { "..." } else { "" };
        let start: String = text.chars().take(longest).collect();
        let start = start.escape_debug().to_string().replace("\\'", "'");
        format!("\"{start}{more}\"")
    };
    text_at(binary, to).map(quoted).or_else(|| name_at(binary, to))
}

/// What the word of data at `to` points at, as the file holds it.
fn pointee(binary: &Binary, to: &Destination) -> Option<Destination> {
    let Destination::Address(slot) = *to else { return None };
    let (width, order) = (binary.isa.address_width(), binary.isa.byte_order());
    let address = code_address(binary, binary.links.word_at(slot, width, order)?);
    let at_start = |index: &usize| binary.functions[*index].address == address;
    let function = function_at(&binary.functions, address).filter(at_start);
    Some(function.map_or(Destination::Address(address), Destination::Function))
}

/// The address of `to`, where the binary gives it one: the data of an
/// unlinked object has none yet.
fn address_of(binary: &Binary, to: &Destination) -> Option<u64> {
    match to {
        Destination::Function(index) => Some(binary.functions[*index].address),
        Destination::Import(_) => None,
        Destination::Address(address) => binary.links.unlinked().is_none().then_some(*address),
    }
}

/// The name of `to`, which an unlinked object gives to data too.
fn name_at(binary: &Binary, to: &Destination) -> Option<String> {
    let of_data = || match *to {
        Destination::Address(address) => {
            let (name, offset) = binary.links.unlinked()?.name_holding(address)?;
            Some(if offset == 0 { name.to_string() } else { format!("{name}+{offset:#x}") })
        }
        Destination::Function(_) | Destination::Import(_) => None,
    };
    name_of(binary, to).or_else(of_data)
}

/// The text at `to`, from there to its end.
fn text_at(binary: &Binary, to: &Destination) -> Option<String> {
    let Destination::Address(address) = *to else { return None };
    let links = &binary.links;
    let (text, offset) = match links.unlinked().and_then(|unlinked| unlinked.text_holding(address))
    {
        Some((text, offset)) => (text.to_string(), offset),
        None => links
            .text_holding(address)
            .filter(|(text, offset)| links.is_sure_text(address - offset, text))
            .map(|(text, offset)| (text.to_string(), offset))?,
    };
    text.get(usize::try_from(offset).ok()?..).map(str::to_string)
}

/// The line above the table, as `2 references from main (0x1040)`.
fn summary(binary: &Binary, index: usize, count: usize) -> String {
    let function = &binary.functions[index];
    let holder = format!("{} ({:#x})", function.label(), function.address);
    match count {
        0 => format!("No references from {holder}"),
        1 => format!("1 reference from {holder}"),
        _ => format!("{count} references from {holder}"),
    }
}

/// The references as one JSON object, with each address as a number.
fn json_references(binary: &Binary, index: usize, references: &[Reference]) -> String {
    let string =
        |text: Option<String>| text.map_or_else(|| "null".to_string(), |text| json_string(&text));
    let listed: Vec<String> = references
        .iter()
        .map(|reference| {
            let to = address_of(binary, &reference.to);
            let text = text_at(binary, &reference.to);
            let name = if text.is_none() { name_at(binary, &reference.to) } else { None };
            format!(
                "{{\"from\":{},\"kind\":\"{}\",\"to\":{},\"name\":{},\"text\":{}}}",
                reference.from,
                name_of_kind(reference.kind),
                to.map_or_else(|| "null".to_string(), |to| to.to_string()),
                string(name),
                string(text),
            )
        })
        .collect();
    let function = &binary.functions[index];
    format!(
        "{{\"address\":{},\"name\":{},\"references\":[{}]}}",
        function.address,
        json_string(&function.label()),
        listed.join(",")
    )
}
