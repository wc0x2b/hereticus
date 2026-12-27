//! Scratch: check one function of a library on its seeds, or on one seed,
//! and print each verdict: `meaning_one <lib.so> <function> [seed]`. With
//! `VIEWS` set, it prints the IL and the high IL first. `INPUTS=any` gives
//! any 64-bit inputs in place of sign-extended 32-bit ones.
use hereticus::matching::decode_shown;
use hereticus::obj::Binary;
use hereticus::view::meaning::{Inputs, Setup, Verdict, check};
use hereticus::view::{hil_statements_in, il_statements_in};

#[path = "../tests/common/meaning.rs"]
mod common;

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().unwrap();
    let wanted = args.next().unwrap();
    let seed: Option<u64> = args.next().map(|s| s.parse().unwrap());
    let binary = Binary::parse(&std::fs::read(&path).unwrap()).unwrap();
    let context = common::context(&binary);
    let function = binary.functions.iter().find(|f| common::name_of(f) == wanted).unwrap();
    let isa = binary.isa_of(function).arch();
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
    let common::Views { il, hil, returns } = common::views(&binary, function).unwrap();
    let inputs = match std::env::var("INPUTS").as_deref() {
        Ok("any") => Inputs::Any,
        _ => Inputs::SignExtended32,
    };
    let setup = Setup { inputs, returns };
    for s in seed.map_or(0..32, |s| s..s + 1) {
        match check(&il, &hil, setup, s) {
            Verdict::Differ { il, hil } => {
                println!("{s}: IL  {}", common::seen_text(&il));
                println!("{s}: HIL {}", common::seen_text(&hil));
            }
            verdict @ (Verdict::Agree | Verdict::Undecided { .. }) => println!("{s}: {verdict:?}"),
        }
    }
}
