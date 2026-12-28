//! The syscall tables of a Linux kernel, as `--syscalls` lists them.

use hereticus::obj::Binary;
use hereticus::scan::symbol_address;
use hereticus::syscalls::{SyscallTable, syscall_tables};
use tabled::settings::style::HorizontalLine;
use tabled::settings::{Alignment, Style};
use tabled::{Table, Tabled};

use super::Format;
use crate::formats::json_string;

#[derive(Tabled)]
struct Row {
    #[tabled(rename = "NUMBER")]
    number: usize,
    #[tabled(rename = "SYSCALL")]
    syscall: &'static str,
    #[tabled(rename = "HANDLER")]
    handler: String,
    #[tabled(rename = "FUNCTION")]
    function: String,
}

impl Row {
    /// The rows of `table`, one for each syscall that the kernel implements.
    fn of<'a>(binary: &'a Binary, table: &'a SyscallTable) -> impl Iterator<Item = Self> + 'a {
        table.implemented().map(|(number, syscall, handler)| {
            let handler = code_address(binary, handler);
            Self {
                number,
                syscall: syscall.map_or("-", |known| known.name),
                handler: format!("{handler:#x}"),
                function: label_at(binary, handler).unwrap_or_else(|| "-".to_string()),
            }
        })
    }
}

/// Print each syscall table of `binary`.
pub(crate) fn print_syscalls(binary: &Binary, format: Format) -> Result<(), String> {
    let tables = syscall_tables(&binary.links, binary.isa);
    if tables.is_empty() {
        return Err("no syscall table is in the binary: give a Linux kernel that is not \
                    compressed, and for a raw one check --arch and --base. RISC-V and 64-bit MIPS \
                    kernels are not covered"
            .to_string());
    }
    if format == Format::Json {
        let listed: Vec<String> = tables.iter().map(|table| json_table(binary, table)).collect();
        println!("{{\"tables\":[{}]}}", listed.join(","));
        return Ok(());
    }
    for table in &tables {
        let rows = Row::of(binary, table);
        match format {
            Format::Text => {
                println!("{}", summary(binary, table));
                let mut listing = Table::new(rows);
                listing
                    .with(
                        Style::rounded()
                            .horizontals([(1, HorizontalLine::inherit(Style::modern_rounded()))]),
                    )
                    .with(Alignment::left());
                println!("{listing}");
            }
            Format::Compact => {
                for row in rows {
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        table.abi.name(),
                        row.number,
                        row.syscall,
                        row.handler,
                        row.function
                    );
                }
            }
            Format::Markdown => {
                println!("{}\n", summary(binary, table));
                let mut listing = Table::new(rows);
                listing.with(Style::markdown());
                println!("{listing}\n");
            }
            // `run` refuses HTML before it reads the binary.
            Format::Html | Format::Json => unreachable!("neither prints rows"),
        }
    }
    Ok(())
}

/// The address of the first instruction of `handler`, whose bit 0 is set
/// where it is a Thumb-2 function.
fn code_address(binary: &Binary, handler: u64) -> u64 {
    symbol_address(binary.isa.arch(), handler)
}

/// The label of the function that starts at `address`.
fn label_at(binary: &Binary, address: u64) -> Option<String> {
    binary.functions.iter().find(|function| function.address == address).map(|at| at.label())
}

/// The line above a table.
fn summary(binary: &Binary, table: &SyscallTable) -> String {
    format!(
        "{} syscall table at {:#x}: {} slots, {} implemented, the rest go to {:#x}",
        table.abi.name(),
        table.address,
        table.handlers.len(),
        table.implemented().count(),
        code_address(binary, table.not_implemented),
    )
}

/// One table as a JSON object, with each address as a number.
fn json_table(binary: &Binary, table: &SyscallTable) -> String {
    let or_null = |text: Option<String>| text.map_or("null".to_string(), |text| json_string(&text));
    let listed: Vec<String> = table
        .implemented()
        .map(|(number, syscall, handler)| {
            let handler = code_address(binary, handler);
            format!(
                "{{\"number\":{number},\"name\":{},\"handler\":{handler},\"function\":{}}}",
                or_null(syscall.map(|known| known.name.to_string())),
                or_null(label_at(binary, handler)),
            )
        })
        .collect();
    format!(
        "{{\"abi\":\"{}\",\"address\":{},\"stride\":{},\"slots\":{},\"not_implemented\":{},\"syscalls\":[{}]}}",
        table.abi.name(),
        table.address,
        table.stride,
        table.handlers.len(),
        code_address(binary, table.not_implemented),
        listed.join(",")
    )
}
