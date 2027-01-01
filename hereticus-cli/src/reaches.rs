//! Whether untrusted input can reach a function or a data address, and the
//! route to it, as `--reaches` reports it.
//!
//! A route starts at the entry points that [`entry_points`] finds, follows the
//! calls that the code shows, and the function pointers of a struct whose base
//! reached code forms. A function that a struct holds but that no route reaches
//! is "possible", because the init code that wires the struct can reach it. A
//! data address is reached through the code that forms, reads or writes it.

use std::collections::BTreeSet;

use hereticus::obj::Binary;
use hereticus::reach::{Hop, Reach, Waypoint};
use hereticus::syscalls::syscall_tables;
use hereticus::xrefs::{code_address, function_at};
use tabled::settings::Style;
use tabled::{Table, Tabled};

use super::{Format, find_function, parse_address};
use crate::callees::function_of;
use crate::formats::json_string;
use crate::functions::label_at;
use hereticus::ioctls::ioctl_handlers;

/// What a user asks the reach of.
enum Target {
    /// A function, by its index.
    Function(usize),
    /// A data address that sits in no function.
    Data(u64),
}

impl Target {
    /// The one line that `compact` and `markdown` show where no route exists,
    /// with the tier in place of the hop.
    fn row_without_route(&self, binary: &Binary, tier: Tier) -> Row {
        let (address, name) = match self {
            Self::Function(index) => {
                let function = &binary.functions[*index];
                (function.address, Some(function.label()))
            }
            Self::Data(address) => (*address, label_at(binary, *address)),
        };
        let step = Step { hop: tier_word(tier), address, name };
        Row { step: "-".to_string(), ..Row::of(0, &step) }
    }
}

/// One step of the route as the report shows it: a function, or the data
/// address at the end.
struct Step {
    /// `call`, `struct`, `data`, or `-` at the start of the route.
    hop: &'static str,
    address: u64,
    name: Option<String>,
}

impl Step {
    fn of(binary: &Binary, point: &Waypoint) -> Self {
        let function = &binary.functions[point.function];
        Self {
            hop: point.hop.map_or("-", hop_name),
            address: function.address,
            name: Some(function.label()),
        }
    }
}

/// A step as `luaopen_base (0x2238c)`, or `0x4d8a0` where it has no name.
fn step_label(step: &Step) -> String {
    match &step.name {
        Some(name) => format!("{name} ({:#x})", step.address),
        None => format!("{:#x}", step.address),
    }
}

fn hop_name(hop: Hop) -> &'static str {
    match hop {
        Hop::Call => "call",
        Hop::Table => "struct",
    }
}

/// Print whether the function or the data address `wanted` of `binary` is
/// reached from the entry points, and the route to it. `from` names the entry
/// points, or is empty to use the ones that [`entry_points`] finds.
pub(crate) fn print_reaches(
    binary: &Binary,
    wanted: &str,
    from: &[String],
    format: Format,
) -> Result<(), String> {
    let target = target_of(binary, wanted)?;
    let starts = entry_points(binary, from)?;
    let reach = Reach::from_functions(binary, &starts).map_err(|error| error.to_string())?;

    let (steps, tier, summary) = match target {
        Target::Function(index) => {
            let route = reach.route_to(binary, binary.functions[index].address);
            let tier = function_tier(&route, reach.in_struct(index));
            let summary = function_summary(binary, index, &route, tier);
            (steps_of(binary, &route, None), tier, summary)
        }
        Target::Data(address) => {
            let route = reach.route_to_data(binary, address);
            let tier = data_tier(&route, reach.touches(address));
            let summary = data_summary(binary, address, &route, tier);
            (steps_of(binary, &route, Some(address)), tier, summary)
        }
    };

    match format {
        Format::Text => {
            println!("{summary}");
            for (depth, step) in steps.iter().enumerate() {
                let arrow = if depth == 0 {
                    String::new()
                } else {
                    format!("-> [{}] ", step.hop)
                };
                println!("  {arrow}{}", step_label(step));
            }
        }
        Format::Compact => {
            for Row { step, hop, address, function } in rows_of(binary, &target, tier, &steps) {
                println!("{step}\t{hop}\t{address}\t{function}");
            }
        }
        Format::Markdown => {
            let mut table = Table::new(rows_of(binary, &target, tier, &steps));
            table.with(Style::markdown());
            println!("{table}");
        }
        // `run` refuses it before it reads the binary.
        Format::Html => unreachable!("--format html needs two binaries"),
        Format::Json => println!("{}", json_reaches(binary, &target, tier, &steps)),
    }
    Ok(())
}

/// The function or the data address that `wanted` names. A name or an address
/// in a function gives the function; an address in no function gives the data
/// there.
fn target_of(binary: &Binary, wanted: &str) -> Result<Target, String> {
    let Ok(address) = parse_address(wanted) else {
        return find_function(binary, wanted)
            .map(Target::Function)
            .ok_or_else(|| format!("no function `{wanted}` in the binary"));
    };
    let address = code_address(binary, address);
    Ok(match function_at(&binary.functions, address) {
        Some(index) => Target::Function(index),
        None => Target::Data(address),
    })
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

/// Which tier a route reaches. `Calls` or `Struct` where a route exists,
/// `Possible` for a function that a struct holds, else `None`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tier {
    Calls,
    Struct,
    Possible,
    Unreached,
    Untouched,
}

fn function_tier(route: &Option<Vec<Waypoint>>, in_struct: bool) -> Tier {
    route_tier(route).unwrap_or(if in_struct { Tier::Possible } else { Tier::Unreached })
}

fn data_tier(route: &Option<Vec<Waypoint>>, touched: bool) -> Tier {
    route_tier(route).unwrap_or(if touched { Tier::Unreached } else { Tier::Untouched })
}

fn route_tier(route: &Option<Vec<Waypoint>>) -> Option<Tier> {
    route.as_ref().map(|route| {
        if route.iter().any(|point| point.hop == Some(Hop::Table)) {
            Tier::Struct
        } else {
            Tier::Calls
        }
    })
}

/// The word for a tier in JSON.
fn tier_word(tier: Tier) -> &'static str {
    match tier {
        Tier::Calls => "calls",
        Tier::Struct => "struct",
        Tier::Possible => "possible",
        Tier::Unreached => "unreached",
        Tier::Untouched => "untouched",
    }
}

/// The steps of a route as the report shows them, with a final `data` step
/// where `sink` is the data address asked for.
fn steps_of(binary: &Binary, route: &Option<Vec<Waypoint>>, sink: Option<u64>) -> Vec<Step> {
    let Some(route) = route else { return Vec::new() };
    let mut steps: Vec<Step> = route.iter().map(|point| Step::of(binary, point)).collect();
    if let Some(address) = sink {
        steps.push(Step { hop: "data", address, name: label_at(binary, address) });
    }
    steps
}

/// The lines of `compact` and `markdown`: the steps of the route, or one line
/// with the tier where there is no route.
fn rows_of(binary: &Binary, target: &Target, tier: Tier, steps: &[Step]) -> Vec<Row> {
    if steps.is_empty() {
        return vec![target.row_without_route(binary, tier)];
    }
    steps.iter().enumerate().map(|(depth, step)| Row::of(depth, step)).collect()
}

fn function_summary(
    binary: &Binary,
    index: usize,
    route: &Option<Vec<Waypoint>>,
    tier: Tier,
) -> String {
    let name = named(binary, index);
    match (tier, route) {
        (Tier::Calls, Some(route)) => reached_line(&name, "calls", binary, route),
        (Tier::Struct, Some(route)) => reached_line(&name, "a struct", binary, route),
        (Tier::Possible, _) => {
            format!("{name} is possible: a struct holds it, but no route of calls reaches it.")
        }
        _ => format!("{name} is not reached from any entry point."),
    }
}

fn data_summary(
    binary: &Binary,
    address: u64,
    route: &Option<Vec<Waypoint>>,
    tier: Tier,
) -> String {
    let name = data_named(binary, address);
    let touched = "is formed, read or written";
    match (tier, route) {
        (Tier::Calls, Some(route)) => {
            format!("{name} {touched} by code reached by {}", reached_tail("calls", binary, route))
        }
        (Tier::Struct, Some(route)) => {
            format!(
                "{name} {touched} by code reached by {}",
                reached_tail("a struct", binary, route)
            )
        }
        (Tier::Unreached, _) => {
            format!("{name} {touched}, but no route reaches the code that does.")
        }
        _ => format!("nothing in the binary forms, reads or writes {name}."),
    }
}

fn reached_line(name: &str, by: &str, binary: &Binary, route: &[Waypoint]) -> String {
    format!("{name} is reached by {}", reached_tail(by, binary, route))
}

/// The tail `a struct, 2 step(s) from main (0x1040):` of a summary line.
fn reached_tail(by: &str, binary: &Binary, route: &[Waypoint]) -> String {
    let entry = named(binary, route[0].function);
    format!("{by}, {} step(s) from {entry}:", route.len() - 1)
}

fn json_reaches(binary: &Binary, target: &Target, tier: Tier, steps: &[Step]) -> String {
    let (address, name, kind) = match target {
        Target::Function(index) => {
            let function = &binary.functions[*index];
            (function.address, Some(function.label()), "function")
        }
        Target::Data(address) => (*address, label_at(binary, *address), "data"),
    };
    let route: Vec<String> = steps
        .iter()
        .map(|step| {
            let hop = if step.hop == "-" { "null".to_string() } else { json_string(step.hop) };
            let name = step.name.as_ref().map_or_else(|| "null".to_string(), |n| json_string(n));
            format!("{{\"address\":{},\"name\":{name},\"hop\":{hop}}}", step.address)
        })
        .collect();
    let name = name.map_or_else(|| "null".to_string(), |name| json_string(&name));
    format!(
        "{{\"address\":{address},\"name\":{name},\"kind\":\"{kind}\",\"tier\":\"{}\",\"route\":[{}]}}",
        tier_word(tier),
        route.join(",")
    )
}

/// A function as `ext4_file_read_iter (0xffff800080abc000)`.
fn named(binary: &Binary, index: usize) -> String {
    let function = &binary.functions[index];
    format!("{} ({:#x})", function.label(), function.address)
}

/// A data address as `config (0x...)` with its name, or `0x...` without one.
fn data_named(binary: &Binary, address: u64) -> String {
    match label_at(binary, address) {
        Some(name) => format!("{name} ({address:#x})"),
        None => format!("{address:#x}"),
    }
}

/// One line of `compact` or of the markdown table.
#[derive(Tabled)]
struct Row {
    #[tabled(rename = "STEP")]
    step: String,
    #[tabled(rename = "HOP")]
    hop: &'static str,
    #[tabled(rename = "ADDRESS")]
    address: String,
    #[tabled(rename = "FUNCTION")]
    function: String,
}

impl Row {
    fn of(depth: usize, step: &Step) -> Self {
        Self {
            step: depth.to_string(),
            hop: step.hop,
            address: format!("{:#x}", step.address),
            function: step.name.clone().unwrap_or_else(|| "-".to_string()),
        }
    }
}
