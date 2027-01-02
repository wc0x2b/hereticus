//! Read the kernelcaches of iOS 27.0 and 27.0.1 for the iPhone15,2, which
//! `fixtures/cve_binaries.py` fetches to ~/.cache.

use std::path::PathBuf;

use hereticus::obj::Binary;

fn kernelcache(release: &str) -> Binary {
    let home = std::env::var_os("HOME").expect("a home folder");
    let path = PathBuf::from(home)
        .join(".cache/hereticus-apple/cve")
        .join(release)
        .join("kernelcache.release.iPhone15,2");
    let data = std::fs::read(&path)
        .unwrap_or_else(|err| panic!("{}: {err}; run `just truth`", path.display()));
    Binary::parse(&data).expect("the kernelcache parses")
}

/// A kernelcache of iOS 17 and later is a fileset, read kext by kext.
#[test]
fn a_kernelcache_reads_every_kext_and_its_update_changes_only_values() {
    let before = kernelcache("27.0/24A437__iPhone15,2");
    let after = kernelcache("27.0.1/24A446__iPhone15,2");
    // Read whole, the fileset gave 648 functions.
    assert_eq!((before.functions.len(), after.functions.len()), (175_109, 175_109));
    // A pointer of `__DATA_CONST` is a link of a chain until its fixup is
    // applied: `ipsw macho info --fixups` reads this one as a rebase to
    // 0xfffffff00a17b878.
    let regions = after.links.regions();
    let memory = hereticus::recovery::arch::Memory::new(&regions);
    let pointer = memory.bytes(0xffff_fff0_07bb_0018, 8).expect("the slot is loaded");
    assert_eq!(u64::from_le_bytes(pointer.try_into().expect("8 bytes")), 0xffff_fff0_0a17_b878);
    let diff = hereticus::matching::diff(&before, &after);
    assert!(diff.removed.is_empty() && diff.added.is_empty());
    // The update changed constants and the build paths in texts, not code.
    assert!(diff.changed().all(|pair| pair.changed == hereticus::matching::Changed::InDetail));
}
