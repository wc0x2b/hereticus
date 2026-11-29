//! Scratch: time each stage of the high IL of the longest function of the
//! OpenWrt kernel that the TUI test opens.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::time::Instant;

use hereticus::matching::{View, instruction_diff_in};
use hereticus::obj::{Binary, Isa};
use hereticus::view::call_facts;

fn main() {
    let read = |release: &str| {
        let path = format!("fixtures/build/openwrt/arm-a385dbap-kernel-{release}.bin");
        Binary::parse_raw(&std::fs::read(path).unwrap(), 0xc000_8000, Isa::Arm32).unwrap()
    };
    let before = read("22.03.2");
    let index =
        (0..before.functions.len()).max_by_key(|&at| before.functions[at].code.len()).unwrap();
    println!("longest {} bytes", before.functions[index].code.len());
    let at = Instant::now();
    let _ = before.calls.get_or_init(|| call_facts(&before));
    println!("call facts {:?}", at.elapsed());
    let function = &before.functions[index];
    let isa = before.isa_of(function).arch();
    let (insns, _) = hereticus::recovery::arch::decode_all(isa, &function.code, function.address);
    let context = hereticus::view::Context {
        links: &before.links,
        space: &before.addresses,
        functions: &before.functions,
        paired: None,
        abi: before.abi,
        calls: before.calls.get(),
    };
    for _ in 0..3 {
        let at = Instant::now();
        let il = hereticus::view::il_statements_in(isa, &function.code, &insns, Some(context));
        println!("il statements {} {:?}", il.len(), at.elapsed());
    }
    for _ in 0..3 {
        let at = Instant::now();
        let hil = hereticus::view::hil_statements_in(isa, &function.code, &insns, Some(context));
        println!("hil statements {} {:?}", hil.len(), at.elapsed());
    }
    for view in [View::Il, View::Hil, View::Hil] {
        let at = Instant::now();
        let lines = instruction_diff_in(view, None, &before, index, &before, index);
        println!("{view:?} {} lines {:?}", lines.len(), at.elapsed());
    }
}
