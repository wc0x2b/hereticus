//! Keep the agent skill in `skills/hereticus/SKILL.md` in step with the
//! command line.
//!
//! An agent runs the commands of the skill as written, so a flag or a value
//! that the tool no longer takes makes the agent fail. These tests read the
//! skill and the output of `--help`, and need no fixtures.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Output};

/// The values that the long help lists for each option that takes one of a
/// set, keyed by the option, as `--view`.
type PossibleValues = BTreeMap<String, BTreeSet<String>>;

fn skill() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../skills/hereticus/SKILL.md");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn hereticus<I, S>(args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Command::new(env!("CARGO_BIN_EXE_hereticus")).args(args).output().expect("run hereticus")
}

fn long_help() -> String {
    let output = hereticus(["--help"]);
    assert!(output.status.success(), "--help failed");
    String::from_utf8(output.stdout).expect("--help is UTF-8")
}

/// The long option that a line of the help names, as `--view` in
/// `      --view <VIEW>` or `  -a, --all`.
fn option_of_help_line(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    // Options start at column 2 or 6; their text starts at column 10.
    if indent > 6 {
        return None;
    }
    let start = trimmed.find("--")?;
    let end = trimmed[start..].find(' ').map_or(trimmed.len(), |end| start + end);
    Some(&trimmed[start..end])
}

fn long_options(help: &str) -> BTreeSet<String> {
    help.lines().filter_map(option_of_help_line).map(str::to_owned).collect()
}

fn possible_values(help: &str) -> PossibleValues {
    let mut values = PossibleValues::new();
    let mut option = None;
    for line in help.lines() {
        if let Some(name) = option_of_help_line(line) {
            option = Some(name.to_owned());
        } else if let (Some(option), Some(value)) = (&option, possible_value_of_help_line(line)) {
            values.entry(option.clone()).or_default().insert(value.to_owned());
        }
    }
    values
}

/// The value that a line under `Possible values:` names, as `asm` in
/// `          - asm: As the decoder prints it`.
fn possible_value_of_help_line(line: &str) -> Option<&str> {
    let (value, _) = line.trim_start().strip_prefix("- ")?.split_once(':')?;
    let is_name = !value.is_empty()
        && value.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    is_name.then_some(value)
}

/// Each `--flag` that the code of the skill names, in a code span or a code
/// block. The code of another command, as `cargo install --locked`, is left
/// out.
fn flags_of(text: &str) -> BTreeSet<String> {
    code_of(text)
        .filter(|code| !code.trim_start().starts_with("cargo "))
        .flat_map(str::split_whitespace)
        .filter_map(|word| word.strip_prefix("--"))
        .filter_map(|flag| {
            let end =
                flag.find(|c: char| !(c.is_ascii_lowercase() || c == '-')).unwrap_or(flag.len());
            (end > 0).then(|| format!("--{}", &flag[..end]))
        })
        .collect()
}

/// The code spans of the text, and each line of its code blocks.
fn code_of(text: &str) -> impl Iterator<Item = &str> {
    let (blocks, prose): (Vec<_>, Vec<_>) =
        text.split("```").enumerate().partition(|(index, _)| index % 2 == 1);
    let block_lines = blocks.into_iter().flat_map(|(_, block)| block.lines());
    let spans = prose.into_iter().flat_map(|(_, prose)| prose.split('`').skip(1).step_by(2));
    block_lines.chain(spans)
}

/// The `hereticus` command lines in the code blocks of the skill, each
/// without its trailing `# comment`, split into arguments.
fn commands_of(text: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut in_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_block = !in_block;
            continue;
        }
        if !in_block {
            continue;
        }
        let Some(args) = trimmed.strip_prefix("hereticus ") else {
            continue;
        };
        let args = args.split(" #").next().unwrap_or(args);
        commands.push(args.split_whitespace().map(str::to_owned).collect());
    }
    commands
}

/// The values a command gives to the options that take one of a set, as
/// (`--only`, `added-branch`). `--only` takes a list split by commas.
fn chosen_values<'a>(command: &'a [String], values: &PossibleValues) -> Vec<(&'a str, &'a str)> {
    command
        .windows(2)
        .filter(|pair| values.contains_key(pair[0].as_str()))
        .flat_map(|pair| pair[1].split(',').map(move |value| (pair[0].as_str(), value)))
        .collect()
}

#[test]
fn the_skill_names_only_flags_that_exist() {
    let options = long_options(&long_help());
    let unknown: Vec<String> =
        flags_of(&skill()).into_iter().filter(|flag| !options.contains(flag)).collect();
    assert!(
        unknown.is_empty(),
        "the skill names flags that `hereticus --help` does not: {unknown:?}"
    );
}

#[test]
fn the_skill_gives_only_values_that_exist() {
    let values = possible_values(&long_help());
    let skill = skill();
    let commands = commands_of(&skill);
    assert!(!commands.is_empty(), "found no `hereticus` commands in the skill");
    for command in &commands {
        for (option, value) in chosen_values(command, &values) {
            assert!(
                value == "auto" && option == "--base" || values[option].contains(value),
                "the skill gives `{option} {value}`, which `hereticus --help` does not list"
            );
        }
    }
}

#[test]
fn the_skill_lists_every_feature_of_only() {
    let help = possible_values(&long_help());
    let skill = skill();
    let (_, list) =
        skill.split_once("The features are").expect("the skill lists the features of `--only`");
    let (list, _) = list.split_once('.').expect("the list of features ends with a period");
    let listed: BTreeSet<String> = list.split('`').skip(1).step_by(2).map(str::to_owned).collect();
    assert_eq!(listed, help["--only"], "the features of `--only` in the skill");
}

#[test]
fn the_commands_of_the_skill_parse() {
    // A placeholder, as `<name-or-sub_hex>`, takes a name that could be
    // real. The files do not exist, so each command stops after the parse,
    // with an error of its own and not one of the parser.
    for command in commands_of(&skill()) {
        let args: Vec<String> = command
            .iter()
            .map(|arg| if arg.starts_with('<') { "sub_0".to_owned() } else { arg.clone() })
            .collect();
        let output = hereticus(&args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("Usage:"),
            "`hereticus {}` does not parse:\n{stderr}",
            command.join(" ")
        );
    }
}

#[test]
fn flags_of_reads_only_the_code_of_hereticus() {
    let flags = flags_of("---\nuse `cargo install --locked` or `--view hil`, and `--only a,b`");
    assert_eq!(flags, BTreeSet::from(["--view".to_owned(), "--only".to_owned()]));
}

#[test]
fn commands_of_reads_only_code_blocks() {
    let text = "hereticus --all a b\n```\nhereticus --diff f a b  # one\n```\n";
    assert_eq!(commands_of(text), vec![vec!["--diff", "f", "a", "b"]]);
}

#[test]
fn possible_values_reads_the_options_of_the_help() {
    let help = "  -a, --all\n          Every function\n\n      --view <VIEW>\n          How\n\n          \
                Possible values:\n          - asm: The decoder\n          - il:  The IL\n";
    let values = possible_values(help);
    assert_eq!(values["--view"], BTreeSet::from(["asm".to_owned(), "il".to_owned()]));
    assert!(!values.contains_key("--all"));
    assert_eq!(long_options(help), BTreeSet::from(["--all".to_owned(), "--view".to_owned()]));
}
