//! The two views of a function that the check of the high IL runs, as the
//! tests and the examples of the check read them.

use std::path::PathBuf;

use hereticus::matching::decode_shown;
use hereticus::obj::{Binary, Function};
use hereticus::view::meaning::{Event, Program, Returns, Seen};
use hereticus::view::{Context, call_facts};

/// The IL and the high IL of one function.
pub struct Views {
    pub il: Program,
    pub hil: Program,
    /// Whether a caller in the binary can read the result.
    pub returns: Returns,
}

/// What the views of a function of `binary` read of the rest of it.
pub fn context(binary: &Binary) -> Context<'_> {
    Context {
        links: &binary.links,
        space: &binary.addresses,
        functions: &binary.functions,
        paired: None,
        abi: binary.abi,
        calls: Some(binary.calls.get_or_init(|| call_facts(binary))),
    }
}

/// The views of `function`, where the check knows the registers of its
/// architecture.
pub fn views(binary: &Binary, function: &Function) -> Option<Views> {
    let context = context(binary);
    let isa = binary.isa_of(function).arch();
    // The checker reads the instructions that the views show, with each
    // word of a literal pool or a table as data.
    let insns = decode_shown(isa, function, Some(binary));
    let unread =
        context.calls.is_some_and(|calls| calls.unread_results.contains(&function.address));
    Some(Views {
        il: Program::il(isa, &function.code, &insns, Some(context))?,
        hil: Program::hil(isa, &function.code, &insns, Some(context))?,
        returns: if unread { Returns::Nothing } else { Returns::Value },
    })
}

/// The name of `function`, or its address where the binary names none.
#[allow(dead_code, reason = "the examples print names, and the tests count")]
pub fn name_of(function: &Function) -> String {
    match function.name.is_empty() {
        true => format!("sub_{:x}", function.address),
        false => function.name.clone(),
    }
}

/// A line of a view and what it did, in one line of text.
#[allow(dead_code, reason = "the examples print events, and the tests count")]
pub fn seen_text(seen: &Seen) -> String {
    let event = match &seen.event {
        None => "no event".to_string(),
        Some(Event::Call { callee, arguments, .. }) => {
            let arguments: Vec<String> =
                arguments.iter().map(|word| format!("{:#x}", word.bits)).collect();
            format!("call {callee:#x}({})", arguments.join(", "))
        }
        Some(Event::Store { address, width, value }) => {
            format!("store.{} {address:#x} = {value:#x}", width.bits())
        }
        Some(event) => format!("{event:x?}"),
    };
    format!("`{}`  {event}", seen.line)
}

/// The binaries of the published fixes, by the path of each under `~/.cache`,
/// as `fixtures/cve_binaries.py` pins them.
#[allow(dead_code, reason = "not each test that shares this module reads them")]
pub fn published_binaries() -> Vec<(String, PathBuf)> {
    const PINS: &str = include_str!("../../../fixtures/cve_binaries.py");
    let cache = std::env::home_dir().expect("a home directory").join(".cache");
    PINS.lines()
        .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix("\":"))
        .filter(|path| path.starts_with("hereticus-"))
        .map(|path| (path.to_string(), cache.join(path)))
        .collect()
}
