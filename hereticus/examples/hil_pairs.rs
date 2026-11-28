//! Scratch: print the IL and the high IL of the functions of one binary.
use hereticus::obj::Binary;
use hereticus::recovery::arch::decode_all;
use hereticus::view::{Context, hil_statements_in, il_statements_in};

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().unwrap();
    let wanted: Vec<String> = args.collect();
    let binary = Binary::parse(&std::fs::read(path).unwrap()).unwrap();
    for function in &binary.functions {
        if !wanted.is_empty() && !wanted.contains(&function.name.to_string()) {
            continue;
        }
        let isa = binary.isa_of(function).arch();
        let (insns, _) = decode_all(isa, &function.code, function.address);
        let context = Context {
            links: &binary.links,
            space: &binary.addresses,
            functions: &binary.functions,
            paired: None,
            abi: binary.abi,
            calls: None,
        };
        println!("== {}", function.name);
        for s in il_statements_in(isa, &function.code, &insns, Some(context)) {
            println!("IL  {:#x}: {}", s.address, s.text);
        }
        for s in hil_statements_in(isa, &function.code, &insns, Some(context)) {
            println!("HIL {:#x}: {}", s.address, s.text);
        }
    }
}
