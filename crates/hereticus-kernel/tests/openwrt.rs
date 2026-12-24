//! Read the exported symbols of real kernels: those of OpenWrt, which hold no
//! kallsyms, and of Alpine Linux.
//!
//! The counts and the addresses are those of the `__ksymtab_` symbols in the
//! `vmlinux` that OpenWrt publishes for each build, and of the kallsyms of
//! the Alpine kernels.

use std::path::Path;

use hereticus_kernel::{ByteOrder, Layout, Position, Width, exports};
use rstest::rstest;

#[rstest]
#[case("arm-a385dbap-kernel-22.03.2", 8365, 0xc000_8000, 0xc027_4868)]
#[case("arm-a385dbap-kernel-22.03.5", 8394, 0xc000_8000, 0xc027_5540)]
#[case("arm-alpine-kernel-3.20.2", 9815, 0x8020_8000, 0x805e_4778)]
#[case("arm-alpine-kernel-3.20.3", 9816, 0x8020_8000, 0x805e_48e0)]
#[case("arm-ex6100v2-kernel-21.02.7", 7730, 0xc020_8000, 0xc044_9d0c)]
#[case("arm-ex6100v2-kernel-22.03.2", 8013, 0xc020_8000, 0xc046_d508)]
#[case("arm-ex6100v2-kernel-22.03.5", 8039, 0xc020_8000, 0xc046_e1d0)]
#[case("arm-ex6100v2-kernel-23.05.5", 8418, 0xc020_8000, 0xc048_51d8)]
#[case("mipsbe-eap245v3-kernel-21.02.7", 6625, 0x8006_0000, 0x8019_a8e8)]
#[case("mipsbe-eap245v3-kernel-22.03.2", 6908, 0x8006_0000, 0x801b_f308)]
#[case("mipsbe-eap245v3-kernel-22.03.5", 6932, 0x8006_0000, 0x801c_0310)]
#[case("mipsbe-eap245v3-kernel-23.05.5", 7107, 0x8006_0000, 0x801d_894c)]
#[case("mipsbe-vr200-kernel-22.03.2", 7334, 0x8000_2000, 0x801a_68a8)]
#[case("mipsbe-vr200-kernel-22.03.5", 7358, 0x8000_2000, 0x801a_774c)]
#[case("mipsel-mt300nv2-kernel-22.03.2", 6696, 0x8000_0000, 0x8016_0008)]
#[case("mipsel-mt300nv2-kernel-22.03.5", 6718, 0x8000_0000, 0x8016_0efc)]
#[case("mipsel-r6220-kernel-21.02.7", 6983, 0x8000_1000, 0x8018_200c)]
#[case("mipsel-r6220-kernel-22.03.2", 7331, 0x8000_1000, 0x801a_d25c)]
#[case("mipsel-r6220-kernel-22.03.5", 7355, 0x8000_1000, 0x801a_e3c8)]
#[case("mipsel-r6220-kernel-23.05.5", 7585, 0x8000_1000, 0x801c_6574)]
fn a_kernel_gives_its_exports_and_its_base(
    #[case] name: &str,
    #[case] count: usize,
    #[case] base: u64,
    #[case] register_chrdev_region: u64,
) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/build/openwrt")
        .join(format!("{name}.bin"));
    let Ok(image) = std::fs::read(&path) else {
        eprintln!("skipped: run `just firmware` first");
        return;
    };
    let order = if name.starts_with("mipsbe") { ByteOrder::Big } else { ByteOrder::Little };
    let table = exports::find(&image, Layout { width: Width::Bits32, order }).expect("a table");
    assert_eq!(table.symbols.len(), count);
    assert_eq!(table.base, Some(base));
    let found = table.symbols.iter().find(|symbol| symbol.name == "register_chrdev_region");
    assert_eq!(
        found.map(|symbol| symbol.position),
        Some(Position::Address(register_chrdev_region))
    );
}
