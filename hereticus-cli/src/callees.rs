//! The calls that one function makes, as `--callees` lists them.

use hereticus::obj::Binary;
use hereticus::references::{Destination, Reference, call_sites_of};
use hereticus::xrefs::{code_address, function_at};
use tabled::settings::style::HorizontalLine;
use tabled::settings::{Alignment, Style};
use tabled::{Table, Tabled};

use super::{Format, find_function, parse_address};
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
    #[tabled(rename = "FUNCTION")]
    function: String,
}

impl Row {
    fn of(binary: &Binary, call: &Reference) -> Self {
        let or_dash = |text: Option<String>| text.unwrap_or_else(|| "-".to_string());
        Self {
            from: format!("{:#x}", call.from),
            kind: name_of_kind(call.kind),
            to: or_dash(address_of(binary, &call.to).map(|address| format!("{address:#x}"))),
            function: or_dash(name_of(binary, &call.to)),
        }
    }
}

/// Print each call that the function `wanted` of `binary` makes, where
/// `wanted` is an address in the function or its name in the report.
pub(crate) fn print_callees(binary: &Binary, wanted: &str, format: Format) -> Result<(), String> {
    let index = function_of(binary, wanted)?;
    let calls = call_sites_of(binary, index).map_err(|error| error.to_string())?;
    let rows = || calls.iter().map(|call| Row::of(binary, call));
    match format {
        Format::Text => {
            println!("{}", summary(binary, index, calls.len()));
            if calls.is_empty() {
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
                println!("{}\t{}\t{}\t{}", row.from, row.kind, row.to, row.function);
            }
        }
        Format::Markdown => {
            let mut table = Table::new(rows());
            table.with(Style::markdown());
            println!("{table}");
        }
        // `run` refuses it before it reads the binary.
        Format::Html => unreachable!("--format html needs two binaries"),
        Format::Json => println!("{}", json_callees(binary, index, &calls)),
    }
    Ok(())
}

/// The index of the function that `wanted` names, or that holds the address
/// `wanted`.
pub(crate) fn function_of(binary: &Binary, wanted: &str) -> Result<usize, String> {
    let Ok(address) = parse_address(wanted) else {
        return find_function(binary, wanted)
            .ok_or_else(|| format!("no function `{wanted}` in the binary"));
    };
    let address = code_address(binary, address);
    function_at(&binary.functions, address).ok_or_else(|| format!("no function holds {address:#x}"))
}

pub(crate) fn address_of(binary: &Binary, to: &Destination) -> Option<u64> {
    match to {
        Destination::Function(index) => Some(binary.functions[*index].address),
        Destination::Import(_) => None,
        Destination::Address(address) => Some(*address),
    }
}

pub(crate) fn name_of(binary: &Binary, to: &Destination) -> Option<String> {
    match to {
        Destination::Function(index) => Some(binary.functions[*index].label()),
        Destination::Import(name) => Some(name.clone()),
        Destination::Address(_) => None,
    }
}

/// The line above the table, as `2 calls from main (0x1040)`.
fn summary(binary: &Binary, index: usize, count: usize) -> String {
    let function = &binary.functions[index];
    let caller = format!("{} ({:#x})", function.label(), function.address);
    match count {
        0 => format!("No calls with a known callee from {caller}"),
        1 => format!("1 call from {caller}"),
        _ => format!("{count} calls from {caller}"),
    }
}

/// The calls as one JSON object, with each address as a number.
fn json_callees(binary: &Binary, index: usize, calls: &[Reference]) -> String {
    let null = || "null".to_string();
    let listed: Vec<String> = calls
        .iter()
        .map(|call| {
            format!(
                "{{\"from\":{},\"kind\":\"{}\",\"to\":{},\"function\":{}}}",
                call.from,
                name_of_kind(call.kind),
                address_of(binary, &call.to).map_or_else(null, |address| address.to_string()),
                name_of(binary, &call.to).map_or_else(null, |name| json_string(&name)),
            )
        })
        .collect();
    let function = &binary.functions[index];
    format!(
        "{{\"address\":{},\"name\":{},\"callees\":[{}]}}",
        function.address,
        json_string(&function.label()),
        listed.join(",")
    )
}
