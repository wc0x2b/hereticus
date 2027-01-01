//! The references to one address of a binary, as `--xrefs` lists them.

use hereticus::obj::Binary;
use hereticus::xrefs::{Xref, XrefKind, code_address, xrefs_to};
use tabled::settings::style::HorizontalLine;
use tabled::settings::{Alignment, Style};
use tabled::{Table, Tabled};

use super::{Format, find_function, parse_address};
use crate::formats::json_string;

#[derive(Tabled)]
struct Row {
    #[tabled(rename = "FROM")]
    from: String,
    #[tabled(rename = "KIND")]
    kind: &'static str,
    #[tabled(rename = "FUNCTION")]
    function: String,
}

impl Row {
    fn of(binary: &Binary, xref: &Xref) -> Self {
        Self {
            from: format!("{:#x}", xref.from),
            kind: name_of_kind(xref.kind),
            function: holder_of(binary, xref).unwrap_or_else(|| "-".to_string()),
        }
    }
}

/// Print each reference of `binary` to the place that `wanted` names: an
/// address, or a function as the report names it.
pub(crate) fn print_xrefs(binary: &Binary, wanted: &str, format: Format) -> Result<(), String> {
    let to = place_of(binary, wanted)?;
    let xrefs = xrefs_to(binary, to).map_err(|error| error.to_string())?;
    let rows = || xrefs.iter().map(|xref| Row::of(binary, xref));
    match format {
        Format::Text => {
            println!("{}", summary(binary, to, xrefs.len()));
            if xrefs.is_empty() {
                return Ok(());
            }
            let mut table = Table::new(rows());
            table
                .with(
                    Style::rounded()
                        .horizontals([(1, HorizontalLine::inherit(Style::modern_rounded()))]),
                )
                .with(Alignment::left());
            println!("{table}");
        }
        Format::Compact => {
            for row in rows() {
                println!("{}\t{}\t{}", row.from, row.kind, row.function);
            }
        }
        Format::Markdown => {
            let mut table = Table::new(rows());
            table.with(Style::markdown());
            println!("{table}");
        }
        // `run` refuses it before it reads the binary.
        Format::Html => unreachable!("--format html needs two binaries"),
        Format::Json => println!("{}", json_xrefs(binary, to, &xrefs)),
    }
    Ok(())
}

/// The address that `wanted` names.
pub(crate) fn place_of(binary: &Binary, wanted: &str) -> Result<u64, String> {
    if let Ok(address) = parse_address(wanted) {
        return Ok(code_address(binary, address));
    }
    let index = find_function(binary, wanted)
        .ok_or_else(|| format!("no function `{wanted}` in the binary"))?;
    Ok(binary.functions[index].address)
}

/// The label of the function that starts at `address`.
pub(crate) fn label_at(binary: &Binary, address: u64) -> Option<String> {
    binary.functions.iter().find(|function| function.address == address).map(|at| at.label())
}

/// The label of the function that holds `xref`.
fn holder_of(binary: &Binary, xref: &Xref) -> Option<String> {
    xref.function.map(|index| binary.functions[index].label())
}

/// The line above the table, as `2 references to main (0x1040)`.
fn summary(binary: &Binary, to: u64, count: usize) -> String {
    let place = match label_at(binary, to) {
        Some(label) => format!("{label} ({to:#x})"),
        None => format!("{to:#x}"),
    };
    match count {
        0 => format!("No references to {place}"),
        1 => format!("1 reference to {place}"),
        _ => format!("{count} references to {place}"),
    }
}

/// The references as one JSON object, with each address as a number.
fn json_xrefs(binary: &Binary, to: u64, xrefs: &[Xref]) -> String {
    let label = |label: Option<String>| {
        label.map_or_else(|| "null".to_string(), |label| json_string(&label))
    };
    let listed: Vec<String> = xrefs
        .iter()
        .map(|xref| {
            format!(
                "{{\"from\":{},\"kind\":\"{}\",\"function\":{}}}",
                xref.from,
                name_of_kind(xref.kind),
                label(holder_of(binary, xref)),
            )
        })
        .collect();
    format!(
        "{{\"to\":{to},\"name\":{},\"xrefs\":[{}]}}",
        label(label_at(binary, to)),
        listed.join(",")
    )
}

pub(crate) fn name_of_kind(kind: XrefKind) -> &'static str {
    match kind {
        XrefKind::Call => "call",
        XrefKind::Jump => "jump",
        XrefKind::Branch => "branch",
        XrefKind::Address => "address",
        XrefKind::Pointer => "pointer",
    }
}
