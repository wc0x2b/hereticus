//! The code of one binary from an address on, as `--at` prints it.

use clap::ValueEnum;
use hereticus::arch::CodeSet;
use hereticus::matching::{Excerpt, ExcerptError, ExcerptLine, Extent, Start, View, excerpt};
use hereticus::obj::Binary;

use super::{Format, find_function, name_of, name_of_view, parse_address};
use crate::formats::json_string;
use crate::functions::name_of_isa;
use crate::tui::MOST_INDENT_LEVELS;

/// The instruction set to read code in, on a core that runs two.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum SetName {
    /// A32, or MIPS32.
    Full,
    /// Thumb-2, or MIPS16e.
    Compact,
}

impl From<SetName> for CodeSet {
    fn from(name: SetName) -> Self {
        match name {
            SetName::Full => Self::Full,
            SetName::Compact => Self::Compact,
        }
    }
}

/// What `--at` and the flags beside it ask for.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Request<'a> {
    /// An address, or the name of a function.
    pub place: &'a str,
    pub length: Option<u64>,
    pub set: Option<SetName>,
    pub view: View,
    pub format: Format,
}

/// Print the code of `binary` that `request` asks for.
pub(crate) fn print_excerpt(binary: &Binary, request: Request<'_>) -> Result<(), String> {
    if request.set.is_some() && binary.isa.other_set().is_none() {
        return Err(format!(
            "--set chooses between two instruction sets, and {} has one",
            name_of_isa(binary.isa)
        ));
    }
    let start = start_of(binary, request.place)?;
    let extent = request.length.map_or(Extent::ToEnd, Extent::Bytes);
    let found = excerpt(request.view, binary, start, extent, request.set.map(Into::into))
        .map_err(|error| explain(binary, &error))?;
    if let Some(length) = request.length
        && found.range.end - found.range.start < length
    {
        eprintln!(
            "hereticus: the whole instructions there end at {:#x}, before the {length} bytes of --length",
            found.range.end
        );
    }
    if found.lines.is_empty() {
        eprintln!(
            "hereticus: --view {} shows no line for this code, as it shows none for padding or \
             data. --view asm shows each instruction",
            name_of_view(request.view)
        );
    }
    match request.format {
        Format::Text => print_text(binary, &found),
        Format::Compact => {
            for line in &found.lines {
                println!("{:#x}\t{}", line.address, line.text);
            }
        }
        Format::Json => println!("{}", json_excerpt(binary, &found, request.view)),
        // `run` refuses them before it reads the binary.
        Format::Markdown | Format::Html => unreachable!("--at prints text, compact or json"),
    }
    Ok(())
}

/// The place that `text` names: an address, or a function.
fn start_of(binary: &Binary, text: &str) -> Result<Start, String> {
    parse_address(text)
        .ok()
        .map(Start::Address)
        .or_else(|| find_function(binary, text).map(Start::Function))
        .ok_or_else(|| format!("`{text}` is no address, and no function has that name"))
}

/// `error`, with the names that tell the functions it lists apart.
fn explain(binary: &Binary, error: &ExcerptError) -> String {
    match error {
        ExcerptError::Ambiguous { functions, .. } => {
            let names: Vec<String> =
                functions.iter().map(|&index| name_of(binary, index)).collect();
            format!("{error}. Give --at the name of one: {}", names.join(", "))
        }
        ExcerptError::NotLoaded(_) | ExcerptError::NoInstruction(_) => error.to_string(),
    }
}

/// Where `found` starts, as `array_max+0x10`, or `None` where no function
/// holds it.
fn place_in_function(binary: &Binary, found: &Excerpt) -> Option<String> {
    let index = found.function?;
    let name = name_of(binary, index);
    Some(match found.range.start - binary.functions[index].address {
        0 => name,
        offset => format!("{name}+{offset:#x}"),
    })
}

fn print_text(binary: &Binary, found: &Excerpt) {
    let place = place_in_function(binary, found).unwrap_or_else(|| "in no function".to_string());
    println!("{:#x} {place} ({})", found.range.start, name_of_isa(found.isa));
    let width = found.lines.iter().map(|line| hex(line).len()).max().unwrap_or_default();
    for line in &found.lines {
        let indent = "  ".repeat(line.depth.min(MOST_INDENT_LEVELS));
        println!("  {:>width$}  {indent}{}", hex(line), line.text);
    }
}

fn hex(line: &ExcerptLine) -> String {
    format!("{:#x}", line.address)
}

/// `found` as one JSON object, with each address as a number.
fn json_excerpt(binary: &Binary, found: &Excerpt, view: View) -> String {
    let lines: Vec<String> = found
        .lines
        .iter()
        .map(|line| {
            format!("{{\"address\":{},\"text\":{}}}", line.address, json_string(&line.text))
        })
        .collect();
    let function = found
        .function
        .map_or_else(|| "null".to_string(), |index| json_string(&name_of(binary, index)));
    format!(
        "{{\"isa\":\"{}\",\"view\":\"{}\",\"start\":{},\"end\":{},\"function\":{function},\"lines\":[{}]}}",
        name_of_isa(found.isa),
        name_of_view(view),
        found.range.start,
        found.range.end,
        lines.join(",")
    )
}

#[cfg(test)]
mod tests {
    use hereticus::obj::Isa;

    use super::*;

    fn binary() -> Binary {
        // add w0, w1, #0x10; ret
        let code = [0x20, 0x40, 0x00, 0x11, 0xc0, 0x03, 0x5f, 0xd6];
        Binary::parse_raw(&code, 0x1000, Isa::Aarch64).expect("the code reads")
    }

    #[test]
    fn a_place_is_an_address_or_a_function() {
        let mut binary = binary();
        assert_eq!(start_of(&binary, "0x1004"), Ok(Start::Address(0x1004)));
        assert_eq!(start_of(&binary, "4100"), Ok(Start::Address(0x1004)));
        assert_eq!(start_of(&binary, "sub_1000"), Ok(Start::Function(0)));
        binary.functions[0].name = "add".to_string();
        assert_eq!(start_of(&binary, "add"), Ok(Start::Function(0)));
        assert!(start_of(&binary, "sub").is_err());
        assert!(start_of(&binary, "").is_err());
    }

    #[test]
    fn json_gives_numbers_and_the_function() {
        let binary = binary();
        let start = Start::Address(0x1004);
        let found = excerpt(View::Il, &binary, start, Extent::ToEnd, None).expect("code");
        let json: serde_json::Value =
            serde_json::from_str(&json_excerpt(&binary, &found, View::Il)).expect("JSON");
        assert_eq!(json["start"], 0x1004);
        assert_eq!(json["end"], 0x1008);
        assert_eq!(json["function"], "sub_1000");
        assert_eq!(json["lines"][0]["text"], "return");
        assert_eq!(place_in_function(&binary, &found).as_deref(), Some("sub_1000+0x4"));
    }

    #[test]
    fn a_set_needs_a_core_with_two() {
        let request = Request {
            place: "0x1000",
            length: None,
            set: Some(SetName::Compact),
            view: View::Assembly,
            format: Format::Compact,
        };
        let error = print_excerpt(&binary(), request).expect_err("one set");
        assert!(error.contains("aarch64 has one"), "{error}");
    }
}
