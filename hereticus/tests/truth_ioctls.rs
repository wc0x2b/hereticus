//! Find the `ioctl` handlers of shipped kernels with no symbols, and check
//! them against the symbols of their builds.
//!
//! The kernels are in ~/.cache/hereticus-kernels, as `fixtures/kernels.py`
//! leaves them. `just quick-test` skips this file. A kernel that is not there
//! is left out with a message.

use std::collections::BTreeMap;
use std::path::PathBuf;

use hereticus::ioctls::{Direction, Handler, ioctl_handlers};
use hereticus::obj::{Binary, Isa};
use rayon::prelude::*;

/// See `ALLOCATOR` in `hereticus-cli/src/main.rs`.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// A kernel, and the functions found in it that take no `ioctl` command.
const KERNELS: [(&str, Isa, &[&str]); 13] = [
    ("openwrt-aarch64-6.6.73", Isa::Aarch64, &[]),
    ("openwrt-arm32-5.4.238", Isa::Arm32, &[]),
    ("openwrt-arm32-5.15.167", Isa::Arm32, &[]),
    ("openwrt-arm32-be-6.6.73", Isa::Arm32Be32, &[]),
    ("openwrt-mips32-5.15.167", Isa::Mips32, &[]),
    ("openwrt-mips32-be-5.10.146", Isa::Mips32Be, &[]),
    ("openwrt-mips32-be-5.15.167", Isa::Mips32Be, &[]),
    ("openwrt-powerpc-6.6.73", Isa::PowerPc, &[]),
    ("arm32-4.4.26", Isa::Arm32, &[]),
    ("mips32-be-3.16.56", Isa::Mips32Be, &[]),
    ("powerpc-4.12.6", Isa::PowerPc, &[]),
    ("x86-3.2.78", Isa::X86, &["do_quotactl"]),
    ("x86-64-2.6.26", Isa::X86_64, &[]),
];

/// Functions that take a command and do not have `ioctl` in their names. Those
/// of `compat_ioctl.c` are called through its table of commands.
const OTHER_HANDLERS: [&str; 11] = [
    "dev_ifsioc",
    "do_atmif_sioc",
    "do_siocgstamp",
    "do_siocgstampns",
    "do_video_get_event",
    "do_video_set_spu_palette",
    "do_video_stillpicture",
    "lp_timeout_trans",
    "sg_grt_trans",
    "vt_do_kdskled",
    "w_long",
];

/// What was found over all the kernels, as the book quotes it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Totals {
    kernels: usize,
    handlers: usize,
    commands: usize,
    wrong: usize,
}

/// The names of each address in a `System.map`.
fn names_of(map: &str) -> BTreeMap<u64, Vec<String>> {
    let mut names: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for line in map.lines() {
        let mut fields = line.split_whitespace();
        let Some(Ok(address)) = fields.next().map(|hex| u64::from_str_radix(hex, 16)) else {
            continue;
        };
        if let Some(name) = fields.nth(1) {
            names.entry(address).or_default().push(name.to_string());
        }
    }
    names
}

fn load(kernel: &str, isa: Isa) -> Option<(Binary, BTreeMap<u64, Vec<String>>)> {
    let home = std::env::var_os("HOME")?;
    let folder = PathBuf::from(home).join(".cache/hereticus-kernels").join(kernel);
    let image = std::fs::read(folder.join("image.bin")).ok()?;
    let base = std::fs::read_to_string(folder.join("base")).ok()?;
    let base = u64::from_str_radix(base.trim().trim_start_matches("0x"), 16).expect("an address");
    let map = std::fs::read(folder.join("System.map")).ok()?;
    let binary = Binary::parse_raw(&image, base, isa).expect("the kernel reads");
    Some((binary, names_of(&String::from_utf8_lossy(&map))))
}

#[test]
fn each_ioctl_handler_found_is_one() {
    let found: Vec<Vec<Handler>> = KERNELS
        .par_iter()
        .filter_map(|&(kernel, isa, wrong)| {
            let Some((binary, names)) = load(kernel, isa) else {
                println!("{kernel} skipped: run `python3 fixtures/kernels.py` first");
                return None;
            };
            let handlers = ioctl_handlers(&binary);
            check(kernel, wrong, &handlers, &names);
            Some(handlers)
        })
        .collect();
    if found.len() < KERNELS.len() {
        return;
    }
    let handlers = || found.iter().flatten();
    let totals = Totals {
        kernels: found.len(),
        handlers: handlers().count(),
        commands: handlers().map(|handler| handler.commands.len()).sum(),
        wrong: KERNELS.iter().map(|(_, _, wrong)| wrong.len()).sum(),
    };
    assert_eq!(totals, Totals { kernels: 13, handlers: 574, commands: 6283, wrong: 1 });
}

/// Check the handlers of `kernel`, where only the functions `wrong` are none.
fn check(kernel: &str, wrong: &[&str], handlers: &[Handler], names: &BTreeMap<u64, Vec<String>>) {
    let names_at = |handler: &Handler| names.get(&handler.address).map_or(&[][..], Vec::as_slice);
    let is_handler =
        |name: &String| name.contains("ioctl") || OTHER_HANDLERS.contains(&name.as_str());
    let others: Vec<String> = handlers
        .iter()
        .map(names_at)
        .filter(|names| !names.iter().any(is_handler))
        .map(|names| names.join("/"))
        .collect();
    assert_eq!(others, wrong, "{kernel}");
    check_random(
        kernel,
        handlers.iter().find(|handler| names_at(handler).iter().any(|name| name == "random_ioctl")),
    );
}

/// Check the commands of `/dev/random`, whose driver each kernel has.
fn check_random(kernel: &str, handler: Option<&Handler>) {
    let handler = handler.unwrap_or_else(|| panic!("{kernel} has random_ioctl"));
    let mut found: Vec<_> = handler
        .commands
        .iter()
        .map(|command| (command.number(), command.direction(), command.size()))
        .collect();
    found.sort_by_key(|&(number, ..)| number);
    // RNDRESEEDCRNG is in the kernels from 4.17 on.
    found.retain(|&(number, ..)| number != 7);
    let expected = [
        (0, Some(Direction::Read), 4),
        (1, Some(Direction::Write), 4),
        (3, Some(Direction::Write), 8),
        (4, Some(Direction::None), 0),
        (6, Some(Direction::None), 0),
    ];
    assert_eq!(found, expected, "{kernel}");
    assert!(handler.commands.iter().all(|command| command.kind() == b'R'), "{kernel}");
}
