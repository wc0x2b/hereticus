#!/usr/bin/env python3
"""Fetch and pin the shipped binaries of the published fixes.

`hereticus-cli/tests/truth_cves.rs` locks where the report ranks each fix of
`real-life-reports/`. Each binary is pinned by its SHA-256, so a snapshot
always tells of the same bytes.

The `ubusd`, `dropbear`, `uhttpd`, `odhcpd`, `procd`, `jsonfilter`,
`libblobmsg_json` and `libmbedcrypto` builds of OpenWrt come
from the root file system of each release, or from the initramfs of its
kernel where it ships none, and the `ltq-ptm` kernel
module from its package, which this script downloads. The Apple binaries
come from an IPSW with the `ipsw` tool, of which this script downloads the
version below. The MikroTik binaries
come from a RouterOS `.npk` package, and the Teltonika binaries from a
RUTOS firmware image, both read with `unsquashfs-backhand`. The Ubuntu
binaries come from the `.deb` of each security update, which Launchpad
keeps for each version it published, and the Arch Linux binaries from the
package of each version in the Arch Linux Archive.

The files land in ~/.cache, where `examples/research_bench.rs --cves` reads
them too.
"""

import gzip
import hashlib
import io
import os
import re
import sys
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

CACHE = Path.home() / ".cache"
MIRROR = "https://downloads.openwrt.org/releases"
LAUNCHPAD = "https://launchpad.net/ubuntu/+archive/primary/+files"
ARCH_ARCHIVE = "https://archive.archlinux.org/packages"

# The SHA-256 of each binary, by its path under CACHE.
PINNED = {
    "hereticus-teltonika/7.24/RUT9M/usr/sbin/modbusgwd":
        "8ce21e8861f057249db190ec8fd38a1d35560c8ccce98b458b92a995c7976c26",
    "hereticus-teltonika/7.24.3/RUT9M/usr/sbin/modbusgwd":
        "c88911f777b7461ff91c255bc9e826a614783c6cdffcea73402fca196c204cff",
    "hereticus-mikrotik/7.24.1/arm/nova/bin/login":
        "d58425e8383c2bd32f0840f686d60398fc34b6232212b3891ede5c836e6baf6e",
    "hereticus-mikrotik/7.24.2/arm/nova/bin/login":
        "3c8c4bacb9851e08fa70c3c287faa14b1f32efc2ecc005bdd770f3297f7b925d",
    "hereticus-mikrotik/7.24.1/mipsbe/nova/bin/login":
        "734e05324d180364b63ac785900a26e9822e0b97b24d738b7da8fa501fd1232a",
    "hereticus-mikrotik/7.24.2/mipsbe/nova/bin/login":
        "768ed88c55c1131d787c800c734e4aa7a8e22eba9e2bf293862171ea0ede7421",
    "hereticus-mikrotik/7.24.1/arm/nova/bin/btest":
        "5dadbeee4a706c754e96d5585cacae2018588b68304899a7dd27baadc618766c",
    "hereticus-mikrotik/7.24.2/arm/nova/bin/btest":
        "5f63ede67cbc9534b546fab8287642ccdfa56622cd3c81a5017aace05c8a3d0d",
    "hereticus-mikrotik/7.24.1/mipsbe/nova/bin/btest":
        "fff78c0ea110a80d5b882eeb23e271510258096610acbeb78fbbab88dab8bbf0",
    "hereticus-mikrotik/7.24.2/mipsbe/nova/bin/btest":
        "f078f40938602fa22d6f4e2178aea7f9f491008728e85a9eeafc432789644989",
    "hereticus-apple/cve/15.0.1/19A348__iPhone12,1/kernelcache.release.iPhone12,1":
        "2607a165f19cbfedbe315cb96520165de654f3b334cb53ea27891680d2188a64",
    "hereticus-apple/cve/15.0.2/19A404__iPhone12,1/kernelcache.release.iPhone12,1":
        "85e47c37c3eab9fc862c21537aa1a80709c6e9387c496d32124395cc2c8cf609",
    "hereticus-apple/cve/17.3.1/com.apple.driver.AppleDiskImages2":
        "26ff9f786f2199a50e56b5d9fc56ebe875d478a7df5dadb1aa4ca847fe31d300",
    "hereticus-apple/cve/17.4/com.apple.driver.AppleDiskImages2":
        "771ac1be2a4a91eabf17a3341f1066e36df559c222c48614d7e1c30990c02597",
    "hereticus-apple/cve/18.3.2/com.apple.iokit.IOGPUFamily":
        "d813e474514e45712e736d647b8ed53e2b447b2408ccdb378646ffd33c89ccb7",
    "hereticus-apple/cve/18.4/com.apple.iokit.IOGPUFamily":
        "77c28e8043744afb9db3ad6f471ff142463f2920e82afe13307ff926fdc4842e",
    "hereticus-apple/cve/27.0/24A437__iPhone15,2/kernelcache.release.iPhone15,2":
        "c28b503bb97760ef499c5c9876e5560ee39f91eb34ff780a3ec95a13a8c57ce7",
    "hereticus-apple/cve/27.0.1/24A446__iPhone15,2/kernelcache.release.iPhone15,2":
        "21a5fb87331651900521616a94e0222f4ff8e6ed53af6679bea3a1f440271abb",
    "hereticus-apple/cve/26.3.1/com.apple.filesystems.smbfs":
        "3722f187d8b9eb5a516ce80a2c0367899e3b9953c230b732ef55f409845247d1",
    "hereticus-apple/cve/25E246/com.apple.filesystems.smbfs":
        "a1462cfbe8d89502035c025109c3d870befbe326291d67ebd240cf50b002b1b9",
    "hereticus-openwrt-cve/24.10.3/armsr-armv7/sbin/ubusd":
        "d61614e909ab0e77a06e0087f24ee2f1eafc467d56c97d211d905234b79b14a7",
    "hereticus-openwrt-cve/24.10.3/armsr-armv8/sbin/ubusd":
        "56ce3953bf266b46dfdcad723f9d7fa5fad3d543dbbb1b022caa5fc1ab98b01c",
    "hereticus-openwrt-cve/24.10.3/malta-be/sbin/ubusd":
        "055fd5ebe233a92a190a4dabf06c3250edb878ba0ebaf9092f21439c2f62ec01",
    "hereticus-openwrt-cve/24.10.3/malta-le/sbin/ubusd":
        "d464aa05d1815308e25e74baf3c63a8507bf01a799ef97a5d27f4d7b2ec10ec5",
    "hereticus-openwrt-cve/24.10.4/armsr-armv7/sbin/ubusd":
        "f2b3c3afd5337e5dbda4a206f2577c587cba2923a1bfa5ddb276715f34470ab3",
    "hereticus-openwrt-cve/24.10.4/armsr-armv8/sbin/ubusd":
        "6b329c4c193eed1556da5feca66fc173ea933c877bbd7cf496370be55a372ca1",
    "hereticus-openwrt-cve/24.10.4/malta-be/sbin/ubusd":
        "4bd440a4a9ff97036b52126eb474fbdaa888dd5a01d5e5db0cec8e12ccc1e1b4",
    "hereticus-openwrt-cve/24.10.4/malta-le/sbin/ubusd":
        "cffa52774419885a10052f06aaf1257bb226aa34fa999365db2674586f47916f",
    "hereticus-openwrt-cve/24.10.4/armsr-armv7/usr/sbin/dropbear":
        "b0773a24dfbff1a511c582831a36a6572eb7dd1cc637a4a87189dbbf6d5949af",
    "hereticus-openwrt-cve/24.10.4/armsr-armv8/usr/sbin/dropbear":
        "cce48e316b43bcefb5c5457fd5bd2e9a838ca58e9da006f7b2695a09396911d0",
    "hereticus-openwrt-cve/24.10.4/malta-be/usr/sbin/dropbear":
        "7512316d87ff5c6c3e3f9ccc4f0c4384a52adcdc9d57289fb56c31bae9ebb90b",
    "hereticus-openwrt-cve/24.10.4/malta-le/usr/sbin/dropbear":
        "9b4470c6f642f0549f5185299de272dd003f81b1e79d505932a99025569d944e",
    "hereticus-openwrt-cve/24.10.5/armsr-armv7/usr/sbin/dropbear":
        "279b9f3973593ac5c6575e1b933da5faa374725b29f4270afa0045f26b140e5c",
    "hereticus-openwrt-cve/24.10.5/armsr-armv8/usr/sbin/dropbear":
        "87c5cebea6fc4d6d5474af37453d1d54382451d0730ea93594a757c466e0e26f",
    "hereticus-openwrt-cve/24.10.5/malta-be/usr/sbin/dropbear":
        "50a3fb3996a73ebf1ed32b8320c411ad5becead2d94128a893b443064fa578fa",
    "hereticus-openwrt-cve/24.10.5/malta-le/usr/sbin/dropbear":
        "c21e21d8fdd80dc67fc46504973021fd0490a776db72a976c3b01eb3e3402726",
    "hereticus-openwrt-cve/25.12.5/armsr-armv8/usr/lib/libmbedcrypto.so.3.6.6":
        "80a2b70a96742ff63d17459822566c74688f729e5e7256c69bebbee8085f413e",
    "hereticus-openwrt-cve/25.12.5/armsr-armv7/usr/lib/libmbedcrypto.so.3.6.6":
        "7a749617316701c204fa96770a96421c3faa31f861cc97df5b079e4b2fb1cfe0",
    "hereticus-openwrt-cve/25.12.5/malta-be/usr/lib/libmbedcrypto.so.3.6.6":
        "33c92598357f4bb185522136b91635f76213ed1c3c4625d1cb61eea518f78f6b",
    "hereticus-openwrt-cve/25.12.5/malta-le/usr/lib/libmbedcrypto.so.3.6.6":
        "e97a83e59ec11a1ebdcd5d2d74912f2bd12c8640709ab6f6762afed81ba821c4",
    "hereticus-openwrt-cve/25.12.6/armsr-armv8/usr/lib/libmbedcrypto.so.3.6.7":
        "4061f681c64ee61ad049d6b513890f27049b01a36cfe7eaefed0c319f05e2ac9",
    "hereticus-openwrt-cve/25.12.6/armsr-armv7/usr/lib/libmbedcrypto.so.3.6.7":
        "dfd6f37e2d63207b197e2daec57f5bca3035ba9f3cdb7ddd59aa5a7c504cf42b",
    "hereticus-openwrt-cve/25.12.6/malta-be/usr/lib/libmbedcrypto.so.3.6.7":
        "f1140d044032cda73289902674f93eb37eef8e4669931c00b470a24b14ea65b4",
    "hereticus-openwrt-cve/25.12.6/malta-le/usr/lib/libmbedcrypto.so.3.6.7":
        "067437d4cc017464092a50b180fa08508968633640e47791b32eb9793e5ad3fa",
    "hereticus-openwrt-cve/25.12.5/armsr-armv8/usr/sbin/uhttpd":
        "122549b5b9e5d736f35e0ef3c7f7c4e39194ab34f4dd746c2cfd7ac29a7690fd",
    "hereticus-openwrt-cve/25.12.5/armsr-armv7/usr/sbin/uhttpd":
        "684bbc10184cfebb19956fab17fe576e0ff1b0cf374d56e1368707e246438112",
    "hereticus-openwrt-cve/25.12.5/malta-be/usr/sbin/uhttpd":
        "38d5785343bd1ee68f7e23e40de744af84374c98395e8da39081efc5b6fb9ac4",
    "hereticus-openwrt-cve/25.12.5/malta-le/usr/sbin/uhttpd":
        "7595673c155060c38222e7da9c437da2a3ea54f9dc03f138dae4dd39723ccf19",
    "hereticus-openwrt-cve/25.12.6/armsr-armv8/usr/sbin/uhttpd":
        "dc0f9ab02d0350c861f2ab3951c69fb13ba20e53f56cd59e57c7d880a91d9f83",
    "hereticus-openwrt-cve/25.12.6/armsr-armv7/usr/sbin/uhttpd":
        "9b0c51280c16e0c1361512c834e6842229908159a0ba77f5cfef479bcc0c6699",
    "hereticus-openwrt-cve/25.12.6/malta-be/usr/sbin/uhttpd":
        "c389072f37adafde90829ad61d385c642a74da3672360f22b526997caced2a2e",
    "hereticus-openwrt-cve/25.12.6/malta-le/usr/sbin/uhttpd":
        "2ce9d839d9c999b6b3c4c6dbf7cd1f7a6343a369d6c90dd9252f5542dc400c59",
    "hereticus-openwrt-cve/24.10.7/armsr-armv7/usr/sbin/uhttpd":
        "bd90b99ece8e8d7ec4cb1b7e008c71895096964f43552c9fefea047652dbc341",
    "hereticus-openwrt-cve/24.10.7/armsr-armv8/usr/sbin/uhttpd":
        "3e5c0ce4cbaa41b77bd3592c628a767ece5dcce16af2ac12cee6eff255b910de",
    "hereticus-openwrt-cve/24.10.7/malta-be/usr/sbin/uhttpd":
        "f13513d33286b2597d16979e5ba9499231d732b2f590844512b8d82a57d7ad62",
    "hereticus-openwrt-cve/24.10.7/malta-le/usr/sbin/uhttpd":
        "2384f481beb862c4b87441b9109eabd065c55364c138bab82daefd6ad82669e7",
    "hereticus-openwrt-cve/24.10.8/armsr-armv7/usr/sbin/uhttpd":
        "ff51377eb7796a4f27ed2bda2b78dda0dfbbc03d957300677a2cd22c8dddd913",
    "hereticus-openwrt-cve/24.10.8/armsr-armv8/usr/sbin/uhttpd":
        "5fddaa309fa5183ffba5f3dce8a079b6d68e0664815e452f4c6619c25a71c491",
    "hereticus-openwrt-cve/24.10.8/malta-be/usr/sbin/uhttpd":
        "43239e6a246c35897123c12c1ccc2f64842174b24a8545b5b93ef2cd663dba56",
    "hereticus-openwrt-cve/24.10.8/malta-le/usr/sbin/uhttpd":
        "d8f0c68027892eaa1106ff63868d467f550e55915538f587a767dc1e57c8182b",
    "hereticus-openwrt-cve/24.10.7/armsr-armv7/usr/sbin/odhcpd":
        "9a6fa1e61cafaf9d7ea16704972450bb2f71948d6eed0f51f25dd18bb00f033b",
    "hereticus-openwrt-cve/24.10.7/armsr-armv8/usr/sbin/odhcpd":
        "e8dc4908a656aa91f0bb707cc798abbb7614974c6cecbd7fed4173907ddbcc1c",
    "hereticus-openwrt-cve/24.10.7/malta-be/usr/sbin/odhcpd":
        "e083b82c75e01a175aad25a0c2cf2e9f4eb1010d517e1e8d20aa9746b774f160",
    "hereticus-openwrt-cve/24.10.7/malta-le/usr/sbin/odhcpd":
        "03843f30c6ea82c374adcbfd39adb2c04bb2a3e2b62255abce6149ecab10338c",
    "hereticus-openwrt-cve/24.10.8/armsr-armv7/usr/sbin/odhcpd":
        "9b4cd5b86e2909a7d2737540608948bf396548c5ef85aa6d9024990cc308e420",
    "hereticus-openwrt-cve/24.10.8/armsr-armv8/usr/sbin/odhcpd":
        "db21cfb72e4bdfd4e5eaa3cf05b69d0d86e2047049a2eb25db3653c211f861d3",
    "hereticus-openwrt-cve/24.10.8/malta-be/usr/sbin/odhcpd":
        "92eb5b2bdb1dec79f53793dbc3b8b286db0e6efb20052caeea54bcc1c033ff83",
    "hereticus-openwrt-cve/24.10.8/malta-le/usr/sbin/odhcpd":
        "440e1659e44aec570fb502136ddcf2d24e6cb1d496929e08dad98e487eb33ef0",
    "hereticus-openwrt-cve/24.10.7/armsr-armv7/usr/sbin/dropbear":
        "279b9f3973593ac5c6575e1b933da5faa374725b29f4270afa0045f26b140e5c",
    "hereticus-openwrt-cve/24.10.7/armsr-armv8/usr/sbin/dropbear":
        "87c5cebea6fc4d6d5474af37453d1d54382451d0730ea93594a757c466e0e26f",
    "hereticus-openwrt-cve/24.10.7/malta-be/usr/sbin/dropbear":
        "50a3fb3996a73ebf1ed32b8320c411ad5becead2d94128a893b443064fa578fa",
    "hereticus-openwrt-cve/24.10.7/malta-le/usr/sbin/dropbear":
        "c21e21d8fdd80dc67fc46504973021fd0490a776db72a976c3b01eb3e3402726",
    "hereticus-openwrt-cve/24.10.8/armsr-armv7/usr/sbin/dropbear":
        "79cc7cdaff6e81d8c4f1db8e83ff2ec646655255e71eb23981e1aa2a730f0152",
    "hereticus-openwrt-cve/24.10.8/armsr-armv8/usr/sbin/dropbear":
        "613a87671b6a3a361da41ff330a69e34bf00926f5cbdf92e7da7126cb65930a6",
    "hereticus-openwrt-cve/24.10.8/malta-be/usr/sbin/dropbear":
        "6cc99aa25d942d3d9cd5a23fc76c32f6029e09fb0f40b04d0e5ee1c935a74a1d",
    "hereticus-openwrt-cve/24.10.8/malta-le/usr/sbin/dropbear":
        "0916a47632470d571b0ec1c144a331ca6242ab0249f46b4db42fefeb06cc1945",
    "hereticus-openwrt-cve/24.10.5/armsr-armv7/sbin/procd":
        "d11654f4151d509144f6b98325edc490fa3e6ae629938cbf909655ee528c12d4",
    "hereticus-openwrt-cve/24.10.5/armsr-armv8/sbin/procd":
        "7112955bab62ef58d90b456c4e8e74a6a6a7880db66931239465e149c3df8630",
    "hereticus-openwrt-cve/24.10.5/malta-be/sbin/procd":
        "24a88ed01acc1179a00495d3e95bff46a6236a7a49c359f271aeef810964b31d",
    "hereticus-openwrt-cve/24.10.5/malta-le/sbin/procd":
        "0b40f209887f0a1789667fd9c4ddea0e2a92f262a56247380a4cd0d79774ab7f",
    "hereticus-openwrt-cve/24.10.6/armsr-armv7/sbin/procd":
        "1fa7fd8e46f987f5272d0fb9030c06b6afaad347089f3645994d2c8bd1fee191",
    "hereticus-openwrt-cve/24.10.6/armsr-armv8/sbin/procd":
        "d95bbc2d7e6859ecda95018916a3cb959731a0e4d3ca120e0aac9348ec5cd751",
    "hereticus-openwrt-cve/24.10.6/malta-be/sbin/procd":
        "38437a6b4e363461b4e9d53a637228b2e2250f1b4f28cb614ac10edcee604496",
    "hereticus-openwrt-cve/24.10.6/malta-le/sbin/procd":
        "0986a9fd489f756102183b9fbe390e70284009ed0eefc7e34fc645666226bdfb",
    "hereticus-openwrt-cve/24.10.5/armsr-armv7/usr/bin/jsonfilter":
        "18bd0efd2245e34be7054109129428deb1b835fe9fc1a2e25dd66f139cc93f40",
    "hereticus-openwrt-cve/24.10.5/armsr-armv8/usr/bin/jsonfilter":
        "c5422e061f558766371c656a7fcf328d769c61f3246d34c15f9032769be6313f",
    "hereticus-openwrt-cve/24.10.5/malta-be/usr/bin/jsonfilter":
        "9f6f3432188fd3c065a5fa34a720584982cef4b597258c62e7dd6b8063dc938b",
    "hereticus-openwrt-cve/24.10.5/malta-le/usr/bin/jsonfilter":
        "2b1b21c752ee348fe41aa135774fec40aaf1629ef713352572a9e018763d0838",
    "hereticus-openwrt-cve/24.10.6/armsr-armv7/usr/bin/jsonfilter":
        "aec8d23dc84576770a739debad201adb982a5dfa7ef45769c79154cf9d0e8568",
    "hereticus-openwrt-cve/24.10.6/armsr-armv8/usr/bin/jsonfilter":
        "35f002a6b55f04993880a2ce635aa3581aaa1d4feb8a341b2bf6fdd4567f7cd9",
    "hereticus-openwrt-cve/24.10.6/malta-be/usr/bin/jsonfilter":
        "1ce3171e3503e0af6893c6732dc4f50a9ca8cc865c8fc04c8c19d32fd73a76f3",
    "hereticus-openwrt-cve/24.10.6/malta-le/usr/bin/jsonfilter":
        "aac0c73dd4e872c902e4043a552d83872631790666be7414d604e82f02b5d13d",
    "hereticus-openwrt-cve/24.10.3/lantiq-xrx200/kmod/kmod-ltq-ptm-vr9/ltq_ptm_vr9.ko":
        "894254504b177e26a17b0d84ce3776ec23065373fc3e9594e4ab754e78be5509",
    "hereticus-openwrt-cve/24.10.4/lantiq-xrx200/kmod/kmod-ltq-ptm-vr9/ltq_ptm_vr9.ko":
        "36acfb05c54365983c94ba27516870dad3c19c29226f5635c7ac7c4d0c5c131e",
    "hereticus-openwrt-cve/19.07.0/armvirt-32/lib/libblobmsg_json.so":
        "72f059db90c6ac5a44ccb3aa67f2e9e8664698c18679d5b608de5fd7e5122694",
    "hereticus-openwrt-cve/19.07.0/armvirt-64/lib/libblobmsg_json.so":
        "4077a1da5237228ce55d8aa2008cbfa745234c32ac194c074683fe9ac152854c",
    "hereticus-openwrt-cve/19.07.1/armvirt-32/lib/libblobmsg_json.so":
        "3f91cca8e214c38bb1084d857bf9c9b8b575c915f14f8711578571cc9a84c865",
    "hereticus-openwrt-cve/19.07.1/armvirt-64/lib/libblobmsg_json.so":
        "8f811f00b500887ffdd8640eacb9bbbbca8f4c4f247ebabe2f21a39abd4a134e",
    "hereticus-openwrt-cve/18.06.5/armvirt-32/usr/sbin/uhttpd":
        "f30a12be242c2e64d4f2709bce10ad44966210fe4f647e15641a1fb7aff1040f",
    "hereticus-openwrt-cve/18.06.5/armvirt-64/usr/sbin/uhttpd":
        "b32ccb39fa690761a641ff09d7710b86fbefcfeab322e3e321c48d585069645d",
    "hereticus-openwrt-cve/18.06.6/armvirt-32/usr/sbin/uhttpd":
        "adcf264d25fab36d12ca943025dd55060edfc01403f34e0c199b2209ffa356f8",
    "hereticus-openwrt-cve/18.06.6/armvirt-64/usr/sbin/uhttpd":
        "a3f9cf3f3656ecb35e629aa3c8d16b2330b76ed9c603654a74241bd01ed1bec9",
    "hereticus-openwrt-cve/19.07.0/malta-be/lib/libblobmsg_json.so":
        "f5748a9e250fe610a038ee4d5645549e65d1e8bb8819ae94877a6fbbea4a1d55",
    "hereticus-openwrt-cve/19.07.1/malta-be/lib/libblobmsg_json.so":
        "03507b37509b4c9ebf19a65ecbf08ddc1f1f9a7b0a161fa0b179c30c6e0b0c21",
    "hereticus-openwrt-cve/18.06.5/malta-be/usr/sbin/uhttpd":
        "b78a5c0e2735bfe84f5712b32c561fa6d5f7f7568e2762b71193411461580247",
    "hereticus-openwrt-cve/18.06.6/malta-be/usr/sbin/uhttpd":
        "02492c2cc82d2c9c611e46c85974b2732ad636ff00916c530fb981f54d5528a3",
    "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.19/amd64/usr/sbin/nginx":
        "5bfff15e0a9e0bce5c71be8179d77880f9b17c3f575194ff93c912a415756eed",
    "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.20/amd64/usr/sbin/nginx":
        "1a2d979e8b1b7682e3dd056e174854047d406228d25ebe9e973c92cb8a212a61",
    "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.19/arm64/usr/sbin/nginx":
        "0e687c97734280980a06eb223a3ebbe9c7f06911d637e6e369c3f4c363e875b0",
    "hereticus-ubuntu/nginx/1.24.0-2ubuntu7.20/arm64/usr/sbin/nginx":
        "b0fc163d6fffa461f68bed1c8b4e0d6cccf2945913679718de80746e5c14ddf8",
    "hereticus-ubuntu/php8.3-fpm/8.3.6-0ubuntu0.24.04.12/amd64/usr/sbin/php-fpm8.3":
        "a7bdf61476a81fa2a4a833db0100fc484b4aa958ce0bd393e96ab9ecb694dcd7",
    "hereticus-ubuntu/php8.3-fpm/8.3.6-0ubuntu0.24.04.13/amd64/usr/sbin/php-fpm8.3":
        "58df25cae6fcf7e48c0d7c568047d7061b1c0f9c7785ff5ff1995395e822c13e",
    "hereticus-arch-linux/openssh/10.6p1-3/x86_64/usr/lib/ssh/sshd-session":
        "0f5485a9f2e7153f464a2278b23fb6449f2322d9840e3e1447c140094f9b09e4",
    "hereticus-arch-linux/openssh/10.6p2-1/x86_64/usr/lib/ssh/sshd-session":
        "9970d62690760ec1478c5b36e9f72852f0ed2eefd2fc292df72ae92cd241062d",
}

# Another version of `ipsw` can write other bytes: 3.1.764 rewrites the pointers
# of a kernel extension in another way than 3.1.730 does.
IPSW_URL = (
    "https://github.com/blacktop/ipsw/releases/download/v3.1.730/ipsw_3.1.730_linux_x86_64.tar.gz"
)
IPSW_SHA256 = "7a9bb4f0b52046344e540a89f8623206bd2d7ec7a9fc0b9cd27ba41d7a4f9c28"

# The commands that put the Apple binaries in CACHE / "hereticus-apple/cve",
# as `real-life-reports/` gives them.
IPSW_COMMANDS = """\
ipsw download ipsw --device iPhone12,1 --build 19A348 --kernel --confirm --output 15.0.1
ipsw download ipsw --device iPhone12,1 --build 19A404 --kernel --confirm --output 15.0.2
ipsw download ipsw --device iPhone15,4 --build 21D61 --kernel --confirm --output 17.3.1
ipsw download ipsw --device iPhone15,4 --build 21E219 --kernel --confirm --output 17.4
ipsw kernel extract 17.3.1/*/kernelcache.release.iPhone15,4 com.apple.driver.AppleDiskImages2 --output 17.3.1
ipsw kernel extract 17.4/*/kernelcache.release.iPhone15,4 com.apple.driver.AppleDiskImages2 --output 17.4
ipsw download ipsw --device iPhone15,2 --build 22D82 --kernel --confirm --output 18.3.2
ipsw download ipsw --device iPhone15,2 --build 22E240 --kernel --confirm --output 18.4
ipsw kernel extract 18.3.2/*/kernelcache.release.iPhone15,2 com.apple.iokit.IOGPUFamily --output 18.3.2
ipsw kernel extract 18.4/*/kernelcache.release.iPhone15,2 com.apple.iokit.IOGPUFamily --output 18.4
ipsw download ipsw --device iPhone15,2 --build 24A437 --kernel --confirm --output 27.0
ipsw download ipsw --device iPhone15,2 --build 24A446 --kernel --confirm --output 27.0.1
ipsw download ipsw --macos --device VirtualMac2,1 --build 25D2128 --kernel --confirm --output 26.3.1
ipsw download ipsw --macos --device VirtualMac2,1 --build 25E246 --kernel --confirm --output 25E246
ipsw kernel extract 26.3.1/*/kernelcache.release.VirtualMac2,1 com.apple.filesystems.smbfs --output 26.3.1
ipsw kernel extract 25E246/*/kernelcache.release.VirtualMac2,1 com.apple.filesystems.smbfs --output 25E246
"""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cpio_member(archive: bytes, wanted: str) -> bytes:
    """The bytes of one file of a `newc` cpio archive."""
    at = 0
    while at < len(archive):
        header = archive[at : at + 110]
        if header[:6] != b"070701":
            raise ValueError(f"no cpio header at {at}")
        size = int(header[54:62], 16)
        name_size = int(header[94:102], 16)
        name = archive[at + 110 : at + 110 + name_size - 1].decode()
        # The name and the data each pad to a multiple of four bytes.
        data_at = (at + 110 + name_size + 3) & ~3
        if name == "TRAILER!!!":
            break
        if name.lstrip("./") == wanted:
            return archive[data_at : data_at + size]
        at = (data_at + size + 3) & ~3
    raise FileNotFoundError(wanted)


def fetch_from_rootfs(path: str) -> bytes:
    """Download a file of the root file system of its release.

    Releases before 21.02 ship an empty `rootfs.cpio.gz` for `armvirt`, and
    the same files in `default-rootfs.tar.gz`, which is read instead. They
    ship no root file system for `malta` at all, but a kernel that holds it
    as its initramfs, which is read then.
    """
    # hereticus-openwrt-cve/<release>/<target>-<subtarget>/<file>
    _, release, target, *member = path.split("/")
    board, subtarget = target.split("-")
    base = f"{MIRROR}/{release}/targets/{board}/{subtarget}/openwrt-{release}-{target}"
    url = f"{base}-rootfs.cpio.gz"
    print(f"cve_binaries: downloading {url}", file=sys.stderr)
    try:
        with urllib.request.urlopen(url, timeout=600) as response:
            archive = gzip.decompress(response.read())
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        return initramfs_member(f"{base}-vmlinux-initramfs.elf", "/".join(member))
    if archive:
        return cpio_member(archive, "/".join(member))
    url = f"{base}-default-rootfs.tar.gz"
    print(f"cve_binaries: downloading {url}", file=sys.stderr)
    with urllib.request.urlopen(url, timeout=600) as response:
        tar = tarfile.open(fileobj=io.BytesIO(response.read()))
    return tar.extractfile("./" + "/".join(member)).read()


def initramfs_member(url: str, wanted: str) -> bytes:
    """The bytes of one file of the initramfs that the kernel at `url`
    holds, as an uncompressed `newc` cpio archive."""
    print(f"cve_binaries: downloading {url}", file=sys.stderr)
    with urllib.request.urlopen(url, timeout=600) as response:
        kernel = response.read()
    # The kernel holds the text `070701` too, so the archive starts at the
    # first one that a header of hex digits follows.
    start = re.search(rb"070701[0-9A-Fa-f]{104}", kernel)
    if not start:
        raise FileNotFoundError(f"no initramfs in {url}")
    return cpio_member(kernel[start.start() :], wanted)


def fetch_kmod(path: str) -> bytes:
    """Download a kernel module from the package of its release."""
    # hereticus-openwrt-cve/<release>/<target>-<subtarget>/kmod/<package>/<file>.ko
    _, release, target, _, package, name = path.split("/")
    board, subtarget = target.split("-")
    kmods = f"{MIRROR}/{release}/targets/{board}/{subtarget}/kmods/"
    with urllib.request.urlopen(kmods, timeout=600) as response:
        listing = response.read().decode()
    # The one directory of the kernel the release builds.
    kernel = re.findall(r'href="([0-9][^"]*/)"', listing)[0]
    with urllib.request.urlopen(kmods + kernel, timeout=600) as response:
        listing = response.read().decode()
    ipk = re.findall(rf'href="({re.escape(package)}_[^"]*\.ipk)"', listing)[0]
    print(f"cve_binaries: downloading {kmods}{kernel}{ipk}", file=sys.stderr)
    with urllib.request.urlopen(kmods + kernel + ipk, timeout=600) as response:
        outer = tarfile.open(fileobj=io.BytesIO(response.read()))
    data = outer.extractfile("./data.tar.gz").read()
    inner = tarfile.open(fileobj=io.BytesIO(data))
    member = next(member for member in inner.getmembers() if member.name.endswith("/" + name))
    return inner.extractfile(member).read()


def fetch_mikrotik(path: str) -> bytes:
    """Download a MikroTik RouterOS package and take one file out of it.

    A `.npk` is a short header, then a SquashFS image at offset 0x1000.
    `unsquashfs-backhand`, of the `backhand-cli` crate, reads it at that
    offset, so there is no C SquashFS tool to install. Run
    `cargo install backhand-cli` where it is missing.
    """
    # hereticus-mikrotik/<version>/<arch>/<path in the package>
    _, version, arch, *member = path.split("/")
    url = f"https://download.mikrotik.com/routeros/{version}/routeros-{version}-{arch}.npk"
    print(f"cve_binaries: downloading {url}", file=sys.stderr)
    with urllib.request.urlopen(url, timeout=600) as response:
        npk = response.read()
    with tempfile.TemporaryDirectory() as work:
        package = Path(work) / "package.npk"
        package.write_bytes(npk)
        wanted = "/" + "/".join(member)
        subprocess.run(
            ["unsquashfs-backhand", "-o", "4096", "--path-filter", wanted, "-d", work, str(package)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        return (Path(work) / "/".join(member)).read_bytes()


def fetch_teltonika(path: str) -> bytes:
    """Download a Teltonika RUTOS firmware image and take one file out of it.

    The `_WEBUI.bin` image holds a SquashFS root at offset 0x260000, which
    `unsquashfs-backhand` reads with `--auto-offset`. Run
    `cargo install backhand-cli` where it is missing.
    """
    # hereticus-teltonika/<version>/<device>/<path in the image>
    _, version, device, *member = path.split("/")
    url = f"https://firmware.teltonika-networks.com/{version}/{device}/{device}_R_00.0{version}_WEBUI.bin"
    print(f"cve_binaries: downloading {url}", file=sys.stderr)
    with urllib.request.urlopen(url, timeout=600) as response:
        image = response.read()
    squashfs = image.index(b"hsqs")
    with tempfile.TemporaryDirectory() as work:
        blob = Path(work) / "image.bin"
        blob.write_bytes(image)
        subprocess.run(
            ["unsquashfs-backhand", "-o", str(squashfs), "--path-filter", "/" + "/".join(member),
             "-d", work, str(blob)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        return (Path(work) / "/".join(member)).read_bytes()


def fetch_ubuntu(path: str) -> bytes:
    """Download an Ubuntu binary package and take one file out of it.

    A `.deb` is an `ar` archive that holds the files in `data.tar.*`.
    """
    # hereticus-ubuntu/<package>/<version>/<arch>/<path in the package>
    _, package, version, arch, *member = path.split("/")
    url = f"{LAUNCHPAD}/{package}_{version}_{arch}.deb"
    print(f"cve_binaries: downloading {url}", file=sys.stderr)
    with urllib.request.urlopen(url, timeout=600) as response:
        deb = response.read()
    with tempfile.TemporaryDirectory() as work:
        (Path(work) / "package.deb").write_bytes(deb)
        subprocess.run(["ar", "x", "package.deb"], cwd=work, check=True)
        data = next(Path(work).glob("data.tar.*"))
        wanted = "./" + "/".join(member)
        subprocess.run(["bsdtar", "-xf", str(data), "-C", work, wanted], check=True)
        return (Path(work) / "/".join(member)).read_bytes()


def fetch_arch_linux(path: str) -> bytes:
    """Download an Arch Linux package and take one file out of it.

    A package is a tar archive compressed with zstd, which `bsdtar` reads.
    """
    # hereticus-arch-linux/<package>/<version>/<arch>/<path in the package>
    _, package, version, arch, *member = path.split("/")
    url = f"{ARCH_ARCHIVE}/{package[0]}/{package}/{package}-{version}-{arch}.pkg.tar.zst"
    print(f"cve_binaries: downloading {url}", file=sys.stderr)
    with urllib.request.urlopen(url, timeout=600) as response:
        archive = response.read()
    with tempfile.TemporaryDirectory() as work:
        (Path(work) / "package.pkg.tar.zst").write_bytes(archive)
        wanted = "/".join(member)
        subprocess.run(["bsdtar", "-xf", "package.pkg.tar.zst", wanted], cwd=work, check=True)
        return (Path(work) / wanted).read_bytes()


def fetch_apple() -> None:
    """Put each Apple binary in the cache, with the pinned `ipsw`."""
    print(f"cve_binaries: downloading {IPSW_URL} and the Apple kernels", file=sys.stderr)
    with urllib.request.urlopen(IPSW_URL, timeout=600) as response:
        archive = response.read()
    actual = sha256(archive)
    if actual != IPSW_SHA256:
        raise ValueError(f"{IPSW_URL}: SHA-256 is {actual}, expected {IPSW_SHA256}")
    folder = CACHE / "hereticus-apple/cve"
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        with tarfile.open(fileobj=io.BytesIO(archive)) as files:
            files.extract("ipsw", work, filter="data")
        path = f"{work}:{os.environ['PATH']}"
        subprocess.run(
            ["bash", "-euc", IPSW_COMMANDS], cwd=folder, env={**os.environ, "PATH": path}, check=True
        )


def main() -> int:
    if any(path.startswith("hereticus-apple/") and not (CACHE / path).exists() for path in PINNED):
        fetch_apple()
    for path, expected in PINNED.items():
        out = CACHE / path
        if out.exists():
            data = out.read_bytes()
        elif path.startswith("hereticus-openwrt-cve/") and "/kmod/" in path:
            data = fetch_kmod(path)
        elif path.startswith("hereticus-openwrt-cve/"):
            data = fetch_from_rootfs(path)
        elif path.startswith("hereticus-mikrotik/"):
            data = fetch_mikrotik(path)
        elif path.startswith("hereticus-teltonika/"):
            data = fetch_teltonika(path)
        elif path.startswith("hereticus-ubuntu/"):
            data = fetch_ubuntu(path)
        elif path.startswith("hereticus-arch-linux/"):
            data = fetch_arch_linux(path)
        else:
            print(f"{out} is missing, and no fetch gives it", file=sys.stderr)
            return 1
        actual = sha256(data)
        if actual != expected:
            print(f"{out}: SHA-256 is {actual}, expected {expected}", file=sys.stderr)
            return 1
        if not out.exists():
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
    print(f"cve_binaries: {len(PINNED)} binaries in {CACHE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
