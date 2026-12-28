//! The `ioctl` handlers of a Linux kernel, as `--ioctls` lists them.

use hereticus::ioctls::{Command, Direction, Handler, ioctl_handlers};
use hereticus::obj::Binary;
use tabled::settings::style::HorizontalLine;
use tabled::settings::{Alignment, Style};
use tabled::{Table, Tabled};

use super::Format;
use crate::formats::json_string;
use crate::functions::label_at;

/// One command of a handler.
#[derive(Tabled)]
struct Row {
    #[tabled(rename = "HANDLER")]
    handler: String,
    #[tabled(rename = "FUNCTION")]
    function: String,
    #[tabled(rename = "COMMAND")]
    command: String,
    #[tabled(rename = "DIRECTION")]
    direction: &'static str,
    #[tabled(rename = "TYPE")]
    kind: String,
    #[tabled(rename = "NUMBER")]
    number: u8,
    #[tabled(rename = "SIZE")]
    size: u32,
}

impl Row {
    fn of(binary: &Binary, handler: &Handler) -> Vec<Self> {
        let address = format!("{:#x}", handler.address);
        let function = label_at(binary, handler.address).unwrap_or_else(|| "-".to_string());
        handler
            .commands
            .iter()
            .map(|command| Self {
                handler: address.clone(),
                function: function.clone(),
                command: format!("{:#010x}", command.raw),
                direction: direction_name(*command),
                kind: kind_name(command.kind()),
                number: command.number(),
                size: command.size(),
            })
            .collect()
    }
}

/// Print each `ioctl` handler of `binary` and its commands.
pub(crate) fn print_ioctls(binary: &Binary, format: Format) -> Result<(), String> {
    let handlers = ioctl_handlers(binary);
    if handlers.is_empty() {
        return Err("no ioctl handler is in the binary: give a Linux kernel that is not \
                    compressed, and for a raw one check --arch and --base"
            .to_string());
    }
    let rows = || handlers.iter().flat_map(|handler| Row::of(binary, handler));
    match format {
        Format::Text => {
            println!("{}", summary(&handlers));
            let mut listing = Table::new(rows());
            listing
                .with(
                    Style::rounded()
                        .horizontals([(1, HorizontalLine::inherit(Style::modern_rounded()))]),
                )
                .with(Alignment::left());
            println!("{listing}");
        }
        Format::Compact => {
            for row in rows() {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    row.handler,
                    row.function,
                    row.command,
                    row.direction,
                    row.kind,
                    row.number,
                    row.size
                );
            }
        }
        Format::Markdown => {
            println!("{}\n", summary(&handlers));
            let mut listing = Table::new(rows());
            listing.with(Style::markdown());
            println!("{listing}");
        }
        Format::Json => {
            let listed: Vec<String> =
                handlers.iter().map(|handler| json_handler(binary, handler)).collect();
            println!("{{\"handlers\":[{}]}}", listed.join(","));
        }
        // `run` refuses HTML before it reads the binary.
        Format::Html => unreachable!("HTML shows a comparison"),
    }
    Ok(())
}

/// The line above the table.
fn summary(handlers: &[Handler]) -> String {
    let commands: usize = handlers.iter().map(|handler| handler.commands.len()).sum();
    format!("{} ioctl handlers, {commands} commands", handlers.len())
}

fn direction_name(command: Command) -> &'static str {
    command.direction().map_or("-", Direction::name)
}

/// The type as the letter that a driver writes, or in hex where it is none.
fn kind_name(kind: u8) -> String {
    if kind.is_ascii_alphanumeric() {
        format!("'{}'", char::from(kind))
    } else {
        format!("{kind:#04x}")
    }
}

/// One handler as a JSON object, with each address and command as a number.
fn json_handler(binary: &Binary, handler: &Handler) -> String {
    let function =
        label_at(binary, handler.address).map_or("null".to_string(), |label| json_string(&label));
    let commands: Vec<String> = handler
        .commands
        .iter()
        .map(|command| {
            format!(
                "{{\"command\":{},\"direction\":\"{}\",\"type\":{},\"number\":{},\"size\":{}}}",
                command.raw,
                direction_name(*command),
                command.kind(),
                command.number(),
                command.size()
            )
        })
        .collect();
    format!(
        "{{\"address\":{},\"function\":{function},\"commands\":[{}]}}",
        handler.address,
        commands.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_type_is_a_letter_or_hex() {
        let names = [b'T', b'0', 0x12, 0x89].map(kind_name);
        assert_eq!(names, ["'T'", "'0'", "0x12", "0x89"]);
    }
}
