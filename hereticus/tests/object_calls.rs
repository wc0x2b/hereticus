//! Compare unlinked objects that differ only in the function that one
//! instruction goes to, which only a relocation names.

use hereticus::matching::{Changed, DiffLine, EditKinds, View, diff, instruction_diff_in};
use hereticus::obj::Binary;
use hereticus::references::{Destination, Reference, call_sites_of};
use hereticus::xrefs::XrefKind;
use object::elf::{R_386_32, R_386_PC32, R_AARCH64_JUMP26, R_ARM_JUMP24, R_RISCV_CALL_PLT};
use object::elf::{R_X86_64_PC32, R_X86_64_PLT32};
use object::write::{Object, Relocation, StandardSection, Symbol, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationFlags, SymbolFlags, SymbolKind, SymbolScope,
};
use rstest::rstest;

/// The relocation of a test object: where it is, its type and its addend.
type Site = (u64, object::elf::RelocationType, i64);

fn symbol(name: &str, size: u64, section: SymbolSection) -> Symbol {
    Symbol {
        name: name.as_bytes().to_vec(),
        value: 0,
        size,
        kind: SymbolKind::Text,
        scope: SymbolScope::Linkage,
        weak: false,
        section,
        flags: SymbolFlags::None,
    }
}

/// An object with one function, `code`, whose relocation at `site` names
/// `callee`.
fn object_calling(
    callee: &str,
    architecture: Architecture,
    code: &[u8],
    site: Option<Site>,
) -> Binary {
    let mut object = Object::new(BinaryFormat::Elf, architecture, Endianness::Little);
    let text = object.section_id(StandardSection::Text);
    object.append_section_data(text, code, 4);
    object.add_symbol(symbol("caller", code.len() as u64, SymbolSection::Section(text)));
    let target = object.add_symbol(symbol(callee, 0, SymbolSection::Undefined));
    if let Some((offset, r_type, addend)) = site {
        let flags = RelocationFlags::Elf { r_type };
        let relocation = Relocation { offset, symbol: target, addend, flags };
        object.add_relocation(text, relocation).expect("the relocation fits");
    }
    Binary::parse(&object.write().expect("the object writes")).expect("the object reads")
}

/// How the one function changes as its relocation names `strlcpy` and no
/// longer `strcpy`.
fn change(architecture: Architecture, code: &[u8], site: Option<Site>) -> (Changed, EditKinds) {
    let before = object_calling("strcpy", architecture, code, site);
    let after = object_calling("strlcpy", architecture, code, site);
    let result = diff(&before, &after);
    assert_eq!(result.matched.len(), 1);
    (result.matched[0].changed, result.matched[0].kinds)
}

#[rstest]
#[case::x86_64_call(Architecture::X86_64, &[0x53, 0xe8, 0, 0, 0, 0, 0x5b, 0xc3], (2, R_X86_64_PLT32, -4))]
#[case::x86_64_jump(Architecture::X86_64, &[0x90, 0xe9, 0, 0, 0, 0, 0x90, 0xc3], (2, R_X86_64_PC32, -4))]
#[case::x86_64_branch(Architecture::X86_64, &[0x0f, 0x85, 0, 0, 0, 0, 0xc3], (2, R_X86_64_PLT32, -4))]
#[case::x86_call(Architecture::I386, &[0x53, 0xe8, 0, 0, 0, 0, 0x5b, 0xc3], (2, R_386_PC32, -4))]
#[case::x86_jump(Architecture::I386, &[0x90, 0xe9, 0, 0, 0, 0, 0x90, 0xc3], (2, R_386_PC32, -4))]
// b; ret
#[case::aarch64_jump(Architecture::Aarch64, &[0, 0, 0, 0x14, 0xc0, 0x03, 0x5f, 0xd6], (0, R_AARCH64_JUMP26, 0))]
// b; bx lr
#[case::arm_jump(Architecture::Arm, &[0xfe, 0xff, 0xff, 0xea, 0x1e, 0xff, 0x2f, 0xe1], (0, R_ARM_JUMP24, 0))]
// auipc t1, 0; jr t1; ret
#[case::riscv_jump(Architecture::Riscv64, &[0x17, 0x03, 0, 0, 0x67, 0, 0x03, 0, 0x67, 0x80, 0, 0], (0, R_RISCV_CALL_PLT, 0))]
fn a_new_callee_is_a_change(
    #[case] architecture: Architecture,
    #[case] code: &[u8],
    #[case] site: Site,
) {
    let changed = change(architecture, code, Some(site));
    assert_eq!(changed, (Changed::Yes, EditKinds { callees: 1, ..EditKinds::default() }));
}

#[rstest]
// call $+5; pop eax; ret
#[case::read_of_the_program_counter(Architecture::I386, &[0xe8, 0, 0, 0, 0, 0x58, 0xc3], None)]
// jmp [eax * 4 + table]
#[case::table_of_cases(Architecture::I386, &[0xff, 0x24, 0x85, 0, 0, 0, 0], Some((3, R_386_32, 0)))]
fn what_calls_nothing_has_no_callee_to_change(
    #[case] architecture: Architecture,
    #[case] code: &[u8],
    #[case] site: Option<Site>,
) {
    assert_eq!(change(architecture, code, site), (Changed::No, EditKinds::default()));
}

/// The branch leaves the function, so it does not go to the `ret` after it.
#[test]
fn a_branch_to_a_function_names_it() {
    let code = [0x80, 0x3f, 0, 0x0f, 0x85, 0, 0, 0, 0, 0xc3]; // cmp byte ptr [rdi], 0; jne; ret
    let calling =
        |callee| object_calling(callee, Architecture::X86_64, &code, Some((5, R_X86_64_PLT32, -4)));
    let (before, after) = (calling("strcpy"), calling("strlcpy"));
    let lines = |view| instruction_diff_in(view, None, &before, 0, &after, 0);
    let same = |line: &str| DiffLine::Same(line.to_string());
    assert_eq!(
        lines(View::Assembly),
        [same("cmp byte ptr [rdi], 0"), same("jne $+0x2"), same("ret")]
    );
    let high = lines(View::Hil);
    let removed = DiffLine::Removed("if (load.8 [arg1] != 0) goto strcpy".to_string());
    let added = DiffLine::Added("if (load.8 [arg1] != 0) goto strlcpy".to_string());
    assert!(high.contains(&removed) && high.contains(&added), "{high:?}");
}

#[test]
fn an_empty_call_is_a_call_site() {
    let code = [0x53, 0xe8, 0, 0, 0, 0, 0x5b, 0xc3]; // push rbx; call; pop rbx; ret
    let site = Some((2, R_X86_64_PLT32, -4));
    let binary = object_calling("strcpy", Architecture::X86_64, &code, site);
    let to = Destination::Import("strcpy".to_string());
    let call = Reference { from: 1, kind: XrefKind::Call, to };
    assert_eq!(call_sites_of(&binary, 0), Ok(vec![call]));
}
