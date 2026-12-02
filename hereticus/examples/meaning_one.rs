//! Scratch: check one function of a library on its seeds, or on one seed,
//! and print each verdict: `meaning_one <lib.so> <function> [seed]`. With
//! `VIEWS` set, it prints the IL and the high IL first.
use hereticus::matching::decode_shown;
use hereticus::obj::Binary;
use hereticus::view::meaning::{Inputs, Program, Returns, Setup, check};
use hereticus::view::{Context, call_facts, hil_statements_in, il_statements_in};

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().unwrap();
    let wanted = args.next().unwrap();
    let seed: Option<u64> = args.next().map(|s| s.parse().unwrap());
    let binary = Binary::parse(&std::fs::read(&path).unwrap()).unwrap();
    let calls = binary.calls.get_or_init(|| call_facts(&binary));
    let context = Context {
        links: &binary.links,
        space: &binary.addresses,
        functions: &binary.functions,
        paired: None,
        abi: binary.abi,
        calls: Some(calls),
    };
    let function = binary.functions.iter().find(|f| f.name.to_string() == wanted).unwrap();
    let isa = binary.isa_of(function).arch();
    // The checker reads the instructions that the views show, with each
    // word of a literal pool or a table as data.
    let insns = decode_shown(isa, function, Some(&binary));
    if std::env::var_os("VIEWS").is_some() {
        for (name, lines) in [
            ("IL", il_statements_in(isa, &function.code, &insns, Some(context))),
            ("HIL", hil_statements_in(isa, &function.code, &insns, Some(context))),
        ] {
            println!("-- {name}");
            for line in lines {
                println!("{:#x}  {}", line.address, line.text);
            }
        }
    }
    let il = Program::il(isa, &function.code, &insns, Some(context)).unwrap();
    let hil = Program::hil(isa, &function.code, &insns, Some(context)).unwrap();
    let returns = match calls.unread_results.contains(&function.address) {
        true => Returns::Nothing,
        false => Returns::Value,
    };
    let setup = Setup { inputs: Inputs::SignExtended32, returns };
    for s in seed.map_or(0..32, |s| s..s + 1) {
        println!("{s}: {:?}", check(&il, &hil, setup, s));
    }
}
