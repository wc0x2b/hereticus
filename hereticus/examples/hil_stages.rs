//! Scratch: time each stage of the high IL diff over the changed pairs of
//! two binaries, or two raw ARM kernels, whose functions are of middle size, on one core, to find
//! the cost that each function pays whatever its size.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::time::{Duration, Instant};

use hereticus::matching::{Changed, Options, View, decode_shown, diff_with, instruction_diff_in};
use hereticus::obj::{Binary, Isa};

fn main() {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    let read = |path: &str| {
        let data = std::fs::read(path).expect("the file");
        Binary::parse(&data)
            .or_else(|_| Binary::parse_raw(&data, 0xc020_8000, Isa::Arm32))
            .expect("the file reads")
    };
    let (before, after) = (read(&paths[0]), read(&paths[1]));
    let diff = diff_with(&before, &after, Options::default());
    let paired = diff.paired_labels(&before, &after);
    for binary in [&before, &after] {
        let _ = binary.calls.get_or_init(|| hereticus::view::call_facts(binary));
    }
    let pairs: Vec<_> = diff
        .matched
        .iter()
        .filter(|pair| pair.changed != Changed::No)
        .filter(|pair| (400..2000).contains(&before.functions[pair.before].code.len()))
        .take(200)
        .collect();
    // `LARGEST=1` times the changed pair of the most code alone.
    let pairs = match std::env::var_os("LARGEST") {
        Some(_) => diff
            .matched
            .iter()
            .filter(|pair| pair.changed != Changed::No)
            .max_by_key(|pair| after.functions[pair.after].code.len())
            .into_iter()
            .collect(),
        None => pairs,
    };
    let (mut decode, mut il, mut hil, mut whole) = [Duration::ZERO; 4].into();
    let mut lines = 0;
    for pair in &pairs {
        let function = &after.functions[pair.after];
        let arch = after.isa_of(function).arch();
        let context = hereticus::view::Context {
            links: &after.links,
            space: &after.addresses,
            functions: &after.functions,
            paired: Some(&paired),
            abi: after.abi,
            calls: after.calls.get(),
        };
        let at = Instant::now();
        let insns = decode_shown(arch, function, Some(&after));
        decode += at.elapsed();
        let at = Instant::now();
        let _ = hereticus::view::il_statements_in(arch, &function.code, &insns, Some(context));
        il += at.elapsed();
        let at = Instant::now();
        lines +=
            hereticus::view::hil_statements_in(arch, &function.code, &insns, Some(context)).len();
        hil += at.elapsed();
        let at = Instant::now();
        let _ =
            instruction_diff_in(View::Hil, Some(&paired), &before, pair.before, &after, pair.after);
        whole += at.elapsed();
    }
    println!("{} pairs, {lines} lines of high IL on the later side", pairs.len());
    println!("decode_shown, one side: {decode:?}");
    println!("il statements, one side: {il:?}");
    println!("hil statements, one side: {hil:?}");
    println!("the whole diff, both sides: {whole:?}");
}
