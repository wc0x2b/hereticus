//! Lock where the report ranks the function each published fix edits.
//!
//! Each case is a fix of `real-life-reports/`, in the binaries that shipped
//! before and after it. The tool runs as a user runs it, with no options, so
//! the rank is the row a reader finds the fix on. `fixtures/cve_binaries.py`
//! fetches the binaries and pins them by their SHA-256.
//!
//! The Apple binaries come from IPSW files, so `just quick-test` skips this
//! test.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A published fix: its name, the binaries before and after it under
/// `~/.cache`, and the function of the first binary that the fix edits, as
/// the report names it.
struct Fix {
    name: &'static str,
    before: &'static str,
    after: &'static str,
    function: &'static str,
}

const FIXES: &[Fix] = &[
    Fix {
        name: "CVE-2021-30883 IOMobileFramebuffer",
        before: "hereticus-apple/cve/15.0.1/19A348__iPhone12,1/kernelcache.release.iPhone12,1",
        after: "hereticus-apple/cve/15.0.2/19A404__iPhone12,1/kernelcache.release.iPhone12,1",
        function: "sub_fffffff009c0b13c",
    },
    Fix {
        name: "CVE-2024-23265 AppleDiskImages2",
        before: "hereticus-apple/cve/17.3.1/com.apple.driver.AppleDiskImages2",
        after: "hereticus-apple/cve/17.4/com.apple.driver.AppleDiskImages2",
        function: "sub_fffffff028a156c8",
    },
    Fix {
        name: "CVE-2025-24257 IOGPUFamily",
        before: "hereticus-apple/cve/18.3.2/com.apple.iokit.IOGPUFamily",
        after: "hereticus-apple/cve/18.4/com.apple.iokit.IOGPUFamily",
        function: "sub_fffffff009a765c0",
    },
    Fix {
        name: "CVE-2026-28825 smbfs",
        before: "hereticus-apple/cve/26.3.1/com.apple.filesystems.smbfs",
        after: "hereticus-apple/cve/25E246/com.apple.filesystems.smbfs",
        function: "_smb2_rq_decompress_read",
    },
    Fix {
        name: "CVE-2025-62526 ubusd AArch64",
        before: "hereticus-openwrt-cve/24.10.3/armsr-armv8/sbin/ubusd",
        after: "hereticus-openwrt-cve/24.10.4/armsr-armv8/sbin/ubusd",
        function: "sub_4a3c",
    },
    Fix {
        name: "CVE-2025-62526 ubusd A32",
        before: "hereticus-openwrt-cve/24.10.3/armsr-armv7/sbin/ubusd",
        after: "hereticus-openwrt-cve/24.10.4/armsr-armv7/sbin/ubusd",
        function: "sub_3e34",
    },
    Fix {
        name: "CVE-2025-62526 ubusd MIPS16e BE",
        before: "hereticus-openwrt-cve/24.10.3/malta-be/sbin/ubusd",
        after: "hereticus-openwrt-cve/24.10.4/malta-be/sbin/ubusd",
        function: "sub_39e0",
    },
    Fix {
        name: "CVE-2025-62526 ubusd MIPS16e LE",
        before: "hereticus-openwrt-cve/24.10.3/malta-le/sbin/ubusd",
        after: "hereticus-openwrt-cve/24.10.4/malta-le/sbin/ubusd",
        function: "sub_3b0c",
    },
    Fix {
        name: "CVE-2025-14282 dropbear AArch64",
        before: "hereticus-openwrt-cve/24.10.4/armsr-armv8/usr/sbin/dropbear",
        after: "hereticus-openwrt-cve/24.10.5/armsr-armv8/usr/sbin/dropbear",
        function: "sub_15048",
    },
    Fix {
        name: "CVE-2025-14282 dropbear A32",
        before: "hereticus-openwrt-cve/24.10.4/armsr-armv7/usr/sbin/dropbear",
        after: "hereticus-openwrt-cve/24.10.5/armsr-armv7/usr/sbin/dropbear",
        function: "sub_148b8",
    },
    Fix {
        name: "CVE-2025-14282 dropbear MIPS32 BE",
        before: "hereticus-openwrt-cve/24.10.4/malta-be/usr/sbin/dropbear",
        after: "hereticus-openwrt-cve/24.10.5/malta-be/usr/sbin/dropbear",
        function: "sub_18eb0",
    },
    Fix {
        name: "CVE-2025-14282 dropbear MIPS32 LE",
        before: "hereticus-openwrt-cve/24.10.4/malta-le/usr/sbin/dropbear",
        after: "hereticus-openwrt-cve/24.10.5/malta-le/usr/sbin/dropbear",
        function: "sub_190dc",
    },
    Fix {
        name: "CVE-2026-55614 uhttpd AArch64",
        before: "hereticus-openwrt-cve/24.10.7/armsr-armv8/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/24.10.8/armsr-armv8/usr/sbin/uhttpd",
        function: "sub_5d78",
    },
    Fix {
        name: "CVE-2026-55614 uhttpd A32",
        before: "hereticus-openwrt-cve/24.10.7/armsr-armv7/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/24.10.8/armsr-armv7/usr/sbin/uhttpd",
        function: "sub_4218",
    },
    Fix {
        name: "CVE-2026-55614 uhttpd MIPS16e BE",
        before: "hereticus-openwrt-cve/24.10.7/malta-be/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/24.10.8/malta-be/usr/sbin/uhttpd",
        function: "sub_3f74",
    },
    Fix {
        name: "CVE-2026-55614 uhttpd MIPS16e LE",
        before: "hereticus-openwrt-cve/24.10.7/malta-le/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/24.10.8/malta-le/usr/sbin/uhttpd",
        function: "sub_3fc4",
    },
    Fix {
        name: "CVE-2026-102338 uhttpd AArch64",
        before: "hereticus-openwrt-cve/25.12.5/armsr-armv8/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/25.12.6/armsr-armv8/usr/sbin/uhttpd",
        function: "sub_42ec",
    },
    Fix {
        name: "CVE-2026-102338 uhttpd A32",
        before: "hereticus-openwrt-cve/25.12.5/armsr-armv7/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/25.12.6/armsr-armv7/usr/sbin/uhttpd",
        function: "sub_421c",
    },
    Fix {
        name: "CVE-2026-102338 uhttpd MIPS16e BE",
        before: "hereticus-openwrt-cve/25.12.5/malta-be/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/25.12.6/malta-be/usr/sbin/uhttpd",
        function: "sub_4020",
    },
    Fix {
        name: "CVE-2026-102338 uhttpd MIPS16e LE",
        before: "hereticus-openwrt-cve/25.12.5/malta-le/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/25.12.6/malta-le/usr/sbin/uhttpd",
        function: "sub_4070",
    },
    Fix {
        name: "CVE-2026-67277 RouterOS btest ARM",
        before: "hereticus-mikrotik/7.24.1/arm/nova/bin/btest",
        after: "hereticus-mikrotik/7.24.2/arm/nova/bin/btest",
        function: "sub_1dc28",
    },
    Fix {
        name: "CVE-2026-67277 RouterOS btest MIPS32 BE",
        before: "hereticus-mikrotik/7.24.1/mipsbe/nova/bin/btest",
        after: "hereticus-mikrotik/7.24.2/mipsbe/nova/bin/btest",
        function: "sub_40ecb8",
    },
    Fix {
        name: "CVE-2026-86060 RouterOS login MIPS32 BE",
        before: "hereticus-mikrotik/7.24.1/mipsbe/nova/bin/login",
        after: "hereticus-mikrotik/7.24.2/mipsbe/nova/bin/login",
        function: "sub_4090bc",
    },
    Fix {
        name: "CVE-2026-86060 RouterOS login ARM",
        before: "hereticus-mikrotik/7.24.1/arm/nova/bin/login",
        after: "hereticus-mikrotik/7.24.2/arm/nova/bin/login",
        function: "sub_19c54",
    },
    Fix {
        name: "CVE-2026-18368 modbusgwd MIPS32",
        before: "hereticus-teltonika/7.24/RUT9M/usr/sbin/modbusgwd",
        after: "hereticus-teltonika/7.24.3/RUT9M/usr/sbin/modbusgwd",
        function: "sub_404494",
    },
    Fix {
        name: "CVE-2026-50584 libmbedcrypto AArch64",
        before: "hereticus-openwrt-cve/25.12.5/armsr-armv8/usr/lib/libmbedcrypto.so.3.6.6",
        after: "hereticus-openwrt-cve/25.12.6/armsr-armv8/usr/lib/libmbedcrypto.so.3.6.7",
        function: "mbedtls_chacha20_update",
    },
    Fix {
        name: "CVE-2026-50584 libmbedcrypto A32",
        before: "hereticus-openwrt-cve/25.12.5/armsr-armv7/usr/lib/libmbedcrypto.so.3.6.6",
        after: "hereticus-openwrt-cve/25.12.6/armsr-armv7/usr/lib/libmbedcrypto.so.3.6.7",
        function: "mbedtls_chacha20_update",
    },
    Fix {
        name: "CVE-2026-50584 libmbedcrypto MIPS32 BE",
        before: "hereticus-openwrt-cve/25.12.5/malta-be/usr/lib/libmbedcrypto.so.3.6.6",
        after: "hereticus-openwrt-cve/25.12.6/malta-be/usr/lib/libmbedcrypto.so.3.6.7",
        function: "mbedtls_chacha20_update",
    },
    Fix {
        name: "CVE-2026-50584 libmbedcrypto MIPS32 LE",
        before: "hereticus-openwrt-cve/25.12.5/malta-le/usr/lib/libmbedcrypto.so.3.6.6",
        after: "hereticus-openwrt-cve/25.12.6/malta-le/usr/lib/libmbedcrypto.so.3.6.7",
        function: "mbedtls_chacha20_update",
    },
    Fix {
        name: "CVE-2026-35336 libmbedcrypto AArch64",
        before: "hereticus-openwrt-cve/25.12.5/armsr-armv8/usr/lib/libmbedcrypto.so.3.6.6",
        after: "hereticus-openwrt-cve/25.12.6/armsr-armv8/usr/lib/libmbedcrypto.so.3.6.7",
        function: "mbedtls_ecdh_calc_secret",
    },
    Fix {
        name: "CVE-2026-35336 libmbedcrypto A32",
        before: "hereticus-openwrt-cve/25.12.5/armsr-armv7/usr/lib/libmbedcrypto.so.3.6.6",
        after: "hereticus-openwrt-cve/25.12.6/armsr-armv7/usr/lib/libmbedcrypto.so.3.6.7",
        function: "mbedtls_ecdh_calc_secret",
    },
    Fix {
        name: "CVE-2026-35336 libmbedcrypto MIPS32 BE",
        before: "hereticus-openwrt-cve/25.12.5/malta-be/usr/lib/libmbedcrypto.so.3.6.6",
        after: "hereticus-openwrt-cve/25.12.6/malta-be/usr/lib/libmbedcrypto.so.3.6.7",
        function: "mbedtls_ecdh_calc_secret",
    },
    Fix {
        name: "CVE-2026-35336 libmbedcrypto MIPS32 LE",
        before: "hereticus-openwrt-cve/25.12.5/malta-le/usr/lib/libmbedcrypto.so.3.6.6",
        after: "hereticus-openwrt-cve/25.12.6/malta-le/usr/lib/libmbedcrypto.so.3.6.7",
        function: "mbedtls_ecdh_calc_secret",
    },
    Fix {
        name: "CVE-2026-53921 odhcpd AArch64",
        before: "hereticus-openwrt-cve/24.10.7/armsr-armv8/usr/sbin/odhcpd",
        after: "hereticus-openwrt-cve/24.10.8/armsr-armv8/usr/sbin/odhcpd",
        function: "sub_e12c",
    },
    Fix {
        name: "CVE-2026-53921 odhcpd A32",
        before: "hereticus-openwrt-cve/24.10.7/armsr-armv7/usr/sbin/odhcpd",
        after: "hereticus-openwrt-cve/24.10.8/armsr-armv7/usr/sbin/odhcpd",
        function: "sub_c1b8",
    },
    Fix {
        name: "CVE-2026-53921 odhcpd MIPS16e BE",
        before: "hereticus-openwrt-cve/24.10.7/malta-be/usr/sbin/odhcpd",
        after: "hereticus-openwrt-cve/24.10.8/malta-be/usr/sbin/odhcpd",
        function: "dhcpv6_ia_handle_IAs",
    },
    Fix {
        name: "CVE-2026-53921 odhcpd MIPS16e LE",
        before: "hereticus-openwrt-cve/24.10.7/malta-le/usr/sbin/odhcpd",
        after: "hereticus-openwrt-cve/24.10.8/malta-le/usr/sbin/odhcpd",
        function: "dhcpv6_ia_handle_IAs",
    },
    Fix {
        name: "CVE-2026-35385 dropbear AArch64",
        before: "hereticus-openwrt-cve/24.10.7/armsr-armv8/usr/sbin/dropbear",
        after: "hereticus-openwrt-cve/24.10.8/armsr-armv8/usr/sbin/dropbear",
        function: "sub_1650c",
    },
    Fix {
        name: "CVE-2026-35385 dropbear A32",
        before: "hereticus-openwrt-cve/24.10.7/armsr-armv7/usr/sbin/dropbear",
        after: "hereticus-openwrt-cve/24.10.8/armsr-armv7/usr/sbin/dropbear",
        function: "sub_157bc",
    },
    Fix {
        name: "CVE-2026-35385 dropbear MIPS32 BE",
        before: "hereticus-openwrt-cve/24.10.7/malta-be/usr/sbin/dropbear",
        after: "hereticus-openwrt-cve/24.10.8/malta-be/usr/sbin/dropbear",
        function: "sub_1a378",
    },
    Fix {
        name: "CVE-2026-35385 dropbear MIPS32 LE",
        before: "hereticus-openwrt-cve/24.10.7/malta-le/usr/sbin/dropbear",
        after: "hereticus-openwrt-cve/24.10.8/malta-le/usr/sbin/dropbear",
        function: "sub_1a34c",
    },
    Fix {
        name: "CVE-2025-62525 ltq-ptm MIPS32 BE",
        before: "hereticus-openwrt-cve/24.10.3/lantiq-xrx200/kmod/kmod-ltq-ptm-vr9/ltq_ptm_vr9.ko",
        after: "hereticus-openwrt-cve/24.10.4/lantiq-xrx200/kmod/kmod-ltq-ptm-vr9/ltq_ptm_vr9.ko",
        function: "sub_267c",
    },
    Fix {
        name: "CVE-2026-30874 procd AArch64",
        before: "hereticus-openwrt-cve/24.10.5/armsr-armv8/sbin/procd",
        after: "hereticus-openwrt-cve/24.10.6/armsr-armv8/sbin/procd",
        function: "sub_7630",
    },
    Fix {
        name: "CVE-2026-30874 procd A32",
        before: "hereticus-openwrt-cve/24.10.5/armsr-armv7/sbin/procd",
        after: "hereticus-openwrt-cve/24.10.6/armsr-armv7/sbin/procd",
        function: "sub_5254",
    },
    Fix {
        name: "CVE-2026-30874 procd MIPS32 BE",
        before: "hereticus-openwrt-cve/24.10.5/malta-be/sbin/procd",
        after: "hereticus-openwrt-cve/24.10.6/malta-be/sbin/procd",
        function: "sub_4528",
    },
    Fix {
        name: "CVE-2026-30874 procd MIPS32 LE",
        before: "hereticus-openwrt-cve/24.10.5/malta-le/sbin/procd",
        after: "hereticus-openwrt-cve/24.10.6/malta-le/sbin/procd",
        function: "sub_45b8",
    },
    Fix {
        name: "CVE-2026-30873 jsonfilter AArch64",
        before: "hereticus-openwrt-cve/24.10.5/armsr-armv8/usr/bin/jsonfilter",
        after: "hereticus-openwrt-cve/24.10.6/armsr-armv8/usr/bin/jsonfilter",
        function: "sub_402c48",
    },
    Fix {
        name: "CVE-2026-30873 jsonfilter A32",
        before: "hereticus-openwrt-cve/24.10.5/armsr-armv7/usr/bin/jsonfilter",
        after: "hereticus-openwrt-cve/24.10.6/armsr-armv7/usr/bin/jsonfilter",
        function: "sub_12580",
    },
    Fix {
        name: "CVE-2026-30873 jsonfilter MIPS16e BE",
        before: "hereticus-openwrt-cve/24.10.5/malta-be/usr/bin/jsonfilter",
        after: "hereticus-openwrt-cve/24.10.6/malta-be/usr/bin/jsonfilter",
        function: "sub_401c2c",
    },
    Fix {
        name: "CVE-2026-30873 jsonfilter MIPS16e LE",
        before: "hereticus-openwrt-cve/24.10.5/malta-le/usr/bin/jsonfilter",
        after: "hereticus-openwrt-cve/24.10.6/malta-le/usr/bin/jsonfilter",
        function: "sub_401c2c",
    },
    Fix {
        name: "CVE-2020-7248 libubox A64",
        before: "hereticus-openwrt-cve/19.07.0/armvirt-64/lib/libblobmsg_json.so",
        after: "hereticus-openwrt-cve/19.07.1/armvirt-64/lib/libblobmsg_json.so",
        function: "sub_1184",
    },
    Fix {
        name: "CVE-2020-7248 libubox A32",
        before: "hereticus-openwrt-cve/19.07.0/armvirt-32/lib/libblobmsg_json.so",
        after: "hereticus-openwrt-cve/19.07.1/armvirt-32/lib/libblobmsg_json.so",
        function: "sub_e80",
    },
    Fix {
        name: "CVE-2019-19945 uhttpd A64",
        before: "hereticus-openwrt-cve/18.06.5/armvirt-64/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/18.06.6/armvirt-64/usr/sbin/uhttpd",
        function: "sub_404288",
    },
    Fix {
        name: "CVE-2019-19945 uhttpd A32",
        before: "hereticus-openwrt-cve/18.06.5/armvirt-32/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/18.06.6/armvirt-32/usr/sbin/uhttpd",
        function: "sub_134d8",
    },
    Fix {
        name: "CVE-2020-7248 libubox MIPS16e BE",
        before: "hereticus-openwrt-cve/19.07.0/malta-be/lib/libblobmsg_json.so",
        after: "hereticus-openwrt-cve/19.07.1/malta-be/lib/libblobmsg_json.so",
        function: "sub_e50",
    },
    Fix {
        name: "CVE-2019-19945 uhttpd MIPS16e BE",
        before: "hereticus-openwrt-cve/18.06.5/malta-be/usr/sbin/uhttpd",
        after: "hereticus-openwrt-cve/18.06.6/malta-be/usr/sbin/uhttpd",
        function: "sub_402aac",
    },
    Fix {
        name: "CVE-2026-123633 nginx x86-64",
        before: "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.19/amd64/usr/sbin/nginx",
        after: "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.20/amd64/usr/sbin/nginx",
        function: "sub_b5470",
    },
    Fix {
        name: "CVE-2026-123633 nginx AArch64",
        before: "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.19/arm64/usr/sbin/nginx",
        after: "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.20/arm64/usr/sbin/nginx",
        function: "sub_ad830",
    },
    Fix {
        name: "CVE-2026-123007 nginx x86-64",
        before: "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.19/amd64/usr/sbin/nginx",
        after: "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.20/amd64/usr/sbin/nginx",
        function: "sub_b7740",
    },
    Fix {
        name: "CVE-2026-123007 nginx AArch64",
        before: "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.19/arm64/usr/sbin/nginx",
        after: "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.20/arm64/usr/sbin/nginx",
        function: "sub_af720",
    },
    Fix {
        name: "CVE-2026-109618 php-fpm x86-64",
        before: "hereticus-ubuntu/php8.3-fpm/8.3.6-0ubuntu0.24.04.12/amd64/usr/sbin/php-fpm8.3",
        after: "hereticus-ubuntu/php8.3-fpm/8.3.6-0ubuntu0.24.04.13/amd64/usr/sbin/php-fpm8.3",
        function: "sub_100afc",
    },
    Fix {
        name: "CVE-2026-109619 php-fpm x86-64",
        before: "hereticus-ubuntu/php8.3-fpm/8.3.6-0ubuntu0.24.04.12/amd64/usr/sbin/php-fpm8.3",
        after: "hereticus-ubuntu/php8.3-fpm/8.3.6-0ubuntu0.24.04.13/amd64/usr/sbin/php-fpm8.3",
        function: "php_request_startup",
    },
    Fix {
        name: "CVE-2026-123158 sshd-session x86-64",
        before: "hereticus-arch-linux/openssh/10.6p1-3/x86_64/usr/lib/ssh/sshd-session",
        after: "hereticus-arch-linux/openssh/10.6p2-1/x86_64/usr/lib/ssh/sshd-session",
        function: "sub_42810",
    },
];

/// The fixes in a library of the dyld shared cache, with the library.
const CACHED_FIXES: &[(&str, Fix)] = &[(
    "/System/Library/PrivateFrameworks/WebCore.framework/WebCore",
    Fix {
        name: "CVE-2022-22620 WebCore",
        before: "hereticus-dyld-cache/15.3/dyld_shared_cache_arm64e",
        after: "hereticus-dyld-cache/15.3.1/dyld_shared_cache_arm64e",
        function: "__ZN7WebCore11FrameLoader18loadInSameDocumentERKN3WTF3URLEPNS_21SerializedScriptValueEb",
    },
)];

fn cache() -> PathBuf {
    Path::new(&std::env::var("HOME").expect("HOME is set")).join(".cache")
}

/// The rows of the report, one line each, of the library `image` where the
/// binaries are caches.
fn report(fix: &Fix, image: Option<&str>) -> String {
    let [before, after] = [fix.before, fix.after].map(|file| cache().join(file));
    for file in [&before, &after] {
        assert!(file.exists(), "{} is missing, run `just test`", file.display());
    }
    let output = Command::new(env!("CARGO_BIN_EXE_hereticus"))
        .args(["--progress", "never", "--format", "compact"])
        .args(image.map(|image| format!("--image={image}")))
        .args([&before, &after])
        .output()
        .expect("the tool runs");
    assert!(output.status.success(), "{}: {}", fix.name, String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).expect("the report is UTF-8")
}

#[test]
fn the_rank_of_each_published_fix_is_locked() {
    // The ranks, and then the row of each fix, in a table of their own: the
    // reports quote the numbers of the first, which `hereticus/tests/docs.rs`
    // reads.
    let mut ranks = format!("{:36} {:>4} {:>5}\n", "fix", "rank", "rows");
    let mut fix_rows = format!("\n{:36} row\n", "fix");
    let cached = CACHED_FIXES.iter().map(|(image, fix)| (fix, Some(*image)));
    for (fix, image) in FIXES.iter().map(|fix| (fix, None)).chain(cached) {
        let report = report(fix, image);
        let rows: Vec<&str> = report.lines().collect();
        // Compact rows are tab separated: the change, then the function
        // before.
        let rank = rows.iter().position(|row| row.split('\t').nth(1) == Some(fix.function));
        let (rank, row) = match rank {
            Some(at) => ((at + 1).to_string(), rows[at].replace('\t', " ")),
            None => ("-".to_owned(), String::new()),
        };
        writeln!(ranks, "{:36} {rank:>4} {:>5}", fix.name, rows.len()).unwrap();
        writeln!(fix_rows, "{:36} {row}", fix.name).unwrap();
    }
    insta::assert_snapshot!(ranks + &fix_rows);
}

/// The output of the tool on two files of the cache.
fn run(before: &str, after: &str, options: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_hereticus"))
        .args(["--progress", "never"])
        .args(options)
        .args([cache().join(before), cache().join(after)])
        .output()
        .expect("the tool runs");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).expect("the output is UTF-8")
}

/// `jsonfilter` for `malta` is a MIPS16e executable that is not PIC, and
/// GNU `ld` puts its PLT after `.fini`. Each stub is a function named for
/// its import, and the call the CVE-2026-30873 fix adds names `free`.
#[test]
fn each_plt_stub_of_a_mips16e_executable_names_its_import() {
    for fix in FIXES.iter().filter(|fix| fix.name.starts_with("CVE-2026-30873 jsonfilter MIPS16e"))
    {
        let report = run(fix.before, fix.after, &["--all", "--format", "compact"]);
        let stubs = report.lines().filter(|row| row.contains("@plt")).count();
        assert!(stubs >= 50, "{}: {stubs} stubs\n{report}", fix.name);
        assert!(report.contains("free@plt"), "{}", fix.name);

        let diff = run(fix.before, fix.after, &["--diff", fix.function, "--view", "il"]);
        assert!(diff.contains("+ call free"), "{}:\n{diff}", fix.name);
    }
}
