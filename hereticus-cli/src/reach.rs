//! The callers or the calls of a function through more than one level, as
//! `--depth` lists them.

use hereticus::obj::Binary;
use hereticus::reach::{Depth, Next, Step, callees_of, callers_of};
use hereticus::references::Reference;
use hereticus::xrefs::{Xref, XrefKind};
use tabled::settings::Style;
use tabled::{Table, Tabled};

use super::Format;
use crate::callees::{address_of, function_of, name_of};
use crate::formats::json_string;
use crate::xrefs::{label_at, name_of_kind, place_of};

/// The function or the other place at one end of a step.
#[derive(Clone)]
struct Place {
    address: Option<u64>,
    name: Option<String>,
}

impl Place {
    fn at(binary: &Binary, address: u64) -> Self {
        Self { address: Some(address), name: label_at(binary, address) }
    }

    /// The place as `main (0x1040)`, `strcmp` or `0x1040`.
    fn text(&self) -> String {
        match (&self.name, self.address) {
            (Some(name), Some(address)) => format!("{name} ({address:#x})"),
            (Some(name), None) => name.clone(),
            (None, Some(address)) => format!("{address:#x}"),
            (None, None) => String::new(),
        }
    }

    fn name_or_dash(&self) -> String {
        self.name.clone().unwrap_or_else(|| "-".to_string())
    }
}

/// One step of either direction, with what it prints.
struct Line {
    depth: usize,
    from: u64,
    kind: XrefKind,
    /// The function that holds `from`.
    holder: Place,
    to: Place,
    next: Next,
}

/// Which end of a step is further from the place that was asked for.
#[derive(Clone, Copy)]
enum Direction {
    Callers,
    Callees,
}

impl Direction {
    fn far_end(self, line: &Line) -> &Place {
        match self {
            Self::Callers => &line.holder,
            Self::Callees => &line.to,
        }
    }

    /// The JSON keys of the place that was asked for and of the list, as they
    /// are for one level.
    fn keys(self) -> [&'static str; 2] {
        match self {
            Self::Callers => ["to", "xrefs"],
            Self::Callees => ["address", "callees"],
        }
    }
}

/// The steps from one place.
struct Walk {
    direction: Direction,
    root: Place,
    lines: Vec<Line>,
}

/// Print the references of `binary` to the place that `wanted` names, and
/// those to each function that holds one, as far as `depth`.
pub(crate) fn print_callers(
    binary: &Binary,
    wanted: &str,
    depth: Depth,
    format: Format,
) -> Result<(), String> {
    let address = place_of(binary, wanted)?;
    let steps = callers_of(binary, address, depth).map_err(|error| error.to_string())?;
    let holder = |xref: &Xref| {
        let function = xref.function.map(|index| &binary.functions[index]);
        Place {
            address: function.map(|function| function.address),
            name: function.map(|function| function.label()),
        }
    };
    let root = Place::at(binary, address);
    let lines = with_near_ends(&root, &steps, holder)
        .map(|(step, to, holder)| Line {
            depth: step.depth,
            from: step.edge.from,
            kind: step.edge.kind,
            holder,
            to,
            next: step.next,
        })
        .collect();
    Walk { direction: Direction::Callers, root, lines }.print(format);
    Ok(())
}

/// Print the calls that the function `wanted` of `binary` makes, and those of
/// each function that they reach, as far as `depth`.
pub(crate) fn print_callees(
    binary: &Binary,
    wanted: &str,
    depth: Depth,
    format: Format,
) -> Result<(), String> {
    let index = function_of(binary, wanted)?;
    let steps = callees_of(binary, index, depth).map_err(|error| error.to_string())?;
    let callee = |call: &Reference| Place {
        address: address_of(binary, &call.to),
        name: name_of(binary, &call.to),
    };
    let function = &binary.functions[index];
    let root = Place { address: Some(function.address), name: Some(function.label()) };
    let lines = with_near_ends(&root, &steps, callee)
        .map(|(step, holder, to)| Line {
            depth: step.depth,
            from: step.edge.from,
            kind: step.edge.kind,
            holder,
            to,
            next: step.next,
        })
        .collect();
    Walk { direction: Direction::Callees, root, lines }.print(format);
    Ok(())
}

/// Each of `steps` with the place that it starts from, and the place that it
/// leads to, as `far_end` gives it.
fn with_near_ends<'a, Edge, FarEnd>(
    root: &Place,
    steps: &'a [Step<Edge>],
    far_end: FarEnd,
) -> impl Iterator<Item = (&'a Step<Edge>, Place, Place)>
where
    FarEnd: Fn(&Edge) -> Place,
{
    let mut path = vec![root.clone()];
    steps.iter().map(move |step| {
        path.truncate(step.depth);
        let near = path[step.depth - 1].clone();
        let far = far_end(&step.edge);
        path.push(far.clone());
        (step, near, far)
    })
}

#[derive(Tabled)]
#[tabled(rename_all = "UPPERCASE")]
struct Row {
    depth: usize,
    from: String,
    kind: &'static str,
    holder: String,
    to: String,
    function: String,
    next: &'static str,
}

impl Row {
    fn of(line: &Line) -> Self {
        Self {
            depth: line.depth,
            from: format!("{:#x}", line.from),
            kind: name_of_kind(line.kind),
            holder: line.holder.name_or_dash(),
            to: line.to.address.map_or_else(|| "-".to_string(), |address| format!("{address:#x}")),
            function: line.to.name_or_dash(),
            next: name_of_next(line.next),
        }
    }
}

impl Walk {
    fn print(&self, format: Format) {
        let rows = || self.lines.iter().map(Row::of);
        match format {
            Format::Text => print!("{}", self.tree()),
            Format::Compact => {
                for row in rows() {
                    let Row { depth, from, kind, holder, to, function, next } = row;
                    println!("{depth}\t{from}\t{kind}\t{holder}\t{to}\t{function}\t{next}");
                }
            }
            Format::Markdown => {
                let mut table = Table::new(rows());
                table.with(Style::markdown());
                println!("{table}");
            }
            // `run` refuses it before it reads the binary.
            Format::Html => unreachable!("--format html needs two binaries"),
            Format::Json => println!("{}", self.json()),
        }
    }

    /// The steps as a tree, with the place that was asked for at the top.
    fn tree(&self) -> String {
        let is_last = last_of_each_level(&self.lines);
        let mut tree = format!("{}\n", self.root.text());
        // Whether the branch of each level above the line goes on below it.
        let mut goes_on: Vec<bool> = Vec::new();
        for (line, is_last) in self.lines.iter().zip(is_last) {
            goes_on.truncate(line.depth - 1);
            for &open in &goes_on {
                tree.push_str(if open { "│  " } else { "   " });
            }
            goes_on.push(!is_last);
            tree.push_str(if is_last { "└─ " } else { "├─ " });
            let place = self.direction.far_end(line).text();
            let text = format!("{:#x} {} {place}", line.from, name_of_kind(line.kind));
            tree.push_str(text.trim_end());
            tree.push_str(match line.next {
                Next::End | Next::Listed => "",
                Next::Elsewhere => " (shown elsewhere)",
                Next::Cut => " (more)",
            });
            tree.push('\n');
        }
        tree
    }

    /// The steps as one JSON object, with each address as a number.
    fn json(&self) -> String {
        let number = |address: Option<u64>| {
            address.map_or_else(|| "null".to_string(), |address| address.to_string())
        };
        let text = |name: &Option<String>| {
            name.as_ref().map_or_else(|| "null".to_string(), |name| json_string(name))
        };
        let listed: Vec<String> = self
            .lines
            .iter()
            .map(|line| {
                format!(
                    "{{\"depth\":{},\"from\":{},\"kind\":\"{}\",\"holder\":{},\"to\":{},\
                     \"function\":{},\"next\":\"{}\"}}",
                    line.depth,
                    line.from,
                    name_of_kind(line.kind),
                    text(&line.holder.name),
                    number(line.to.address),
                    text(&line.to.name),
                    name_of_next(line.next),
                )
            })
            .collect();
        let [place, list] = self.direction.keys();
        format!(
            "{{\"{place}\":{},\"name\":{},\"{list}\":[{}]}}",
            number(self.root.address),
            text(&self.root.name),
            listed.join(",")
        )
    }
}

fn name_of_next(next: Next) -> &'static str {
    match next {
        Next::End => "end",
        Next::Listed => "listed",
        Next::Elsewhere => "elsewhere",
        Next::Cut => "cut",
    }
}

/// Whether each of `lines` is the last one below the line that it follows.
fn last_of_each_level(lines: &[Line]) -> Vec<bool> {
    // Whether a later line is at each depth, with no line above it between.
    let mut has_later: Vec<bool> = Vec::new();
    let mut is_last: Vec<bool> = lines
        .iter()
        .rev()
        .map(|line| {
            has_later.resize(line.depth, false);
            !core::mem::replace(&mut has_later[line.depth - 1], true)
        })
        .collect();
    is_last.reverse();
    is_last
}
