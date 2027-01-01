//! Whether untrusted input can reach a function, and the route to it, as
//! `--reaches` reports it.
//!
//! The input first reaches the syscall handlers and the `ioctl` handlers, so
//! those are where a route starts. A route follows the calls that the code
//! shows, and the function pointers of a struct whose base reached code forms.
//! A function that a struct holds but that no route reaches is "possible",
//! because the init code that wires the struct can reach it.

use std::collections::BTreeSet;

use hereticus::ioctls::ioctl_handlers;
use hereticus::obj::Binary;
use hereticus::reach::{Hop, Reach, Waypoint};
use hereticus::syscalls::syscall_tables;
use hereticus::xrefs::{code_address, function_at};
use tabled::settings::Style;
use tabled::{Table, Tabled};

use super::Format;
use crate::callees::function_of;
use crate::formats::json_string;

/// How the report names each hop of a route.
fn hop_name(hop: Hop) -> &'static str {
    match hop {
        Hop::Call => "call",
        Hop::Table => "struct",
    }
}

/// One function on the route, for the compact and the markdown tables.
#[derive(Tabled)]
struct Row {
    #[tabled(rename = "STEP")]
    step: usize,
    #[tabled(rename = "HOP")]
    hop: &'static str,
    #[tabled(rename = "ADDRESS")]
    address: String,
    #[tabled(rename = "FUNCTION")]
    function: String,
}

impl Row {
    fn of(binary: &Binary, step: usize, point: &Waypoint) -> Self {
        let function = &binary.functions[point.function];
        Self {
            step,
            hop: point.hop.map_or("-", hop_name),
            address: format!("{:#x}", function.address),
            function: function.label(),
        }
    }
}

/// Print whether the function `wanted` of `binary` is reached from the entry
/// points, and the route to it. `wanted` is a name in the report or an address
/// in the function. `from` names the entry points, or is empty to use the ones
/// that [`entry_points`] finds.
pub(crate) fn print_reaches(
    binary: &Binary,
    wanted: &str,
    from: &[String],
    format: Format,
) -> Result<(), String> {
    let target = function_of(binary, wanted)?;
    let starts = entry_points(binary, from)?;
    let reach = Reach::from_functions(binary, &starts).map_err(|error| error.to_string())?;
    let address = binary.functions[target].address;
    let route = reach.route_to(binary, address);

    match format {
        Format::Text => print_text(binary, target, &route, reach.in_struct(target)),
        Format::Compact => print_compact(binary, &route),
        Format::Markdown => print_markdown(binary, &route),
        // `run` refuses it before it reads the binary.
        Format::Html => unreachable!("--format html needs two binaries"),
        Format::Json => {
            println!("{}", json_reaches(binary, target, &route, reach.in_struct(target)));
        }
    }
    Ok(())
}

/// The functions where untrusted input enters, by their index, each once.
///
/// `from` names them, where a user gives them. Otherwise, a kernel uses its
/// syscall and `ioctl` handlers, and any other binary uses the functions that
/// it exports, which other code can call.
fn entry_points(binary: &Binary, from: &[String]) -> Result<Vec<usize>, String> {
    if !from.is_empty() {
        let mut starts: Vec<usize> =
            from.iter().map(|wanted| function_of(binary, wanted)).collect::<Result<_, _>>()?;
        starts.sort_unstable();
        starts.dedup();
        return Ok(starts);
    }
    let mut addresses: BTreeSet<u64> = BTreeSet::new();
    for table in syscall_tables(&binary.links, binary.isa) {
        addresses.extend(table.handlers.iter().map(|&handler| code_address(binary, handler)));
    }
    addresses.extend(ioctl_handlers(binary).iter().map(|handler| handler.address));
    let is_kernel = !addresses.is_empty();
    addresses.extend(binary.exported.iter().copied());
    let starts: Vec<usize> = addresses
        .into_iter()
        .filter_map(|address| {
            let index = function_at(&binary.functions, address)?;
            (binary.functions[index].address == address).then_some(index)
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if starts.is_empty() {
        let hint = if is_kernel {
            "the kernel has handlers, but none is a whole function"
        } else {
            "the binary exports nothing and has no syscall or ioctl handler"
        };
        return Err(format!("no entry point for untrusted input: {hint}. Name one with --from"));
    }
    Ok(starts)
}

fn print_text(binary: &Binary, target: usize, route: &Option<Vec<Waypoint>>, in_struct: bool) {
    let name = named(binary, target);
    match route {
        Some(route) => {
            let by = if route.iter().any(|point| point.hop == Some(Hop::Table)) {
                "a struct"
            } else {
                "calls"
            };
            let entry = named(binary, route[0].function);
            println!("{name} is reached by {by}, {} step(s) from {entry}:", route.len() - 1);
            for point in route {
                let arrow = point.hop.map_or_else(String::new, |hop| format!("-> [{}] ", hop_name(hop)));
                println!("  {arrow}{}", named(binary, point.function));
            }
        }
        None if in_struct => {
            println!("{name} is possible: a struct holds it, but no route of calls reaches it.");
        }
        None => println!("{name} is not reached from any syscall or ioctl handler."),
    }
}

fn print_compact(binary: &Binary, route: &Option<Vec<Waypoint>>) {
    for (step, point) in route.iter().flatten().enumerate() {
        let row = Row::of(binary, step, point);
        println!("{}\t{}\t{}\t{}", row.step, row.hop, row.address, row.function);
    }
}

fn print_markdown(binary: &Binary, route: &Option<Vec<Waypoint>>) {
    let rows = route.iter().flatten().enumerate().map(|(step, point)| Row::of(binary, step, point));
    let mut table = Table::new(rows);
    table.with(Style::markdown());
    println!("{table}");
}

fn json_reaches(
    binary: &Binary,
    target: usize,
    route: &Option<Vec<Waypoint>>,
    in_struct: bool,
) -> String {
    let tier = match route {
        Some(route) if route.iter().any(|point| point.hop == Some(Hop::Table)) => "struct",
        Some(_) => "calls",
        None if in_struct => "possible",
        None => "none",
    };
    let steps: Vec<String> = route
        .iter()
        .flatten()
        .map(|point| {
            let function = &binary.functions[point.function];
            format!(
                "{{\"address\":{},\"name\":{},\"hop\":{}}}",
                function.address,
                json_string(&function.label()),
                point.hop.map_or_else(|| "null".to_string(), |hop| json_string(hop_name(hop))),
            )
        })
        .collect();
    let function = &binary.functions[target];
    format!(
        "{{\"address\":{},\"name\":{},\"tier\":\"{tier}\",\"route\":[{}]}}",
        function.address,
        json_string(&function.label()),
        steps.join(",")
    )
}

/// The function as `ext4_file_read_iter (0xffff800080abc000)`.
fn named(binary: &Binary, index: usize) -> String {
    let function = &binary.functions[index];
    format!("{} ({:#x})", function.label(), function.address)
}
