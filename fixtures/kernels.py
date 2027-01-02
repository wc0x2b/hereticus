#!/usr/bin/env python3
"""Fetch shipped Linux kernels, with the symbols that each was built with.

`crates/hereticus-kernel/tests/truth_kernel_names.rs` checks the names that
the crate reads from each image against these symbols. The kernels cover the
formats that kallsyms and the export table had from Linux 2.6 on: 32 and 64
bits, both byte orders, absolute and relative addresses, and each order of
the arrays.

A distribution ships the symbols of most kernels as `System.map`, beside the
kernel. Ubuntu puts it in the package of the modules, Raspberry Pi and Android
publish it as a file of its own, and CachyOS puts it in the package of the
headers. Arch Linux ships an unstripped `vmlinux` in place of it, and OpenWrt
a `vmlinux` with symbols and no code. `nm` lists the symbols of these two.

Each kernel lands in ~/.cache/hereticus-kernels/<name>/:

* `kernel`: the kernel as its loader decompresses it, an ELF file or a flat
  image.
* `image.bin`: the bytes as they lie in memory, from the first loaded byte
  on. A flat `kernel` is the same file.
* `base`: the address that `image.bin` is linked at, in hex.
* `System.map`: the symbols, as `nm` prints them.

Each download is pinned by its SHA-256. CachyOS, and Alpine Linux for its newest
branches, delete old packages from their mirrors, so a pin of theirs can stop to
download. The cached copy stays good. Pin a kernel of an archive where you can.

Needs `ar`, `bsdtar`, `nm`, `zstd` and `lz4` on the path. Give the names of
kernels to fetch only those.
"""

import bz2
import hashlib
import lzma
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import firmware
import openwrt_debug

CACHE = Path.home() / ".cache" / "hereticus-kernels"
DEBIAN_ARCHIVE = "https://archive.debian.org/debian/pool/main/l"
UBUNTU = "https://launchpad.net/ubuntu/+archive/primary/+files"
ALPINE = "https://dl-cdn.alpinelinux.org/alpine"
ARCH_LINUX = "https://archive.archlinux.org/packages/l"
CACHYOS = "https://mirror.cachyos.org/repo/x86_64/cachyos"
DEBIAN_SNAPSHOT = "https://snapshot.debian.org/archive"
MAINLINE = "https://kernel.ubuntu.com/mainline"
OPENSUSE = "https://download.opensuse.org"
RASPBERRY_PI = "https://raw.githubusercontent.com/raspberrypi/firmware"
ANDROID = "https://ci.android.com/builds/submitted"
OPENWRT = "https://downloads.openwrt.org/releases/24.10.0/targets"

# The smallest stream that can be a whole kernel. A compressed kernel holds
# other streams too, as its configuration.
SMALLEST_KERNEL = 2 << 20

# The magic word of a flat arm64 `Image`, at offset 56.
ARM64_MAGIC = b"ARM\x64"

# The start of the text that a kernel prints first.
BANNER = re.compile(rb"Linux version \d")


@dataclass(frozen=True)
class Package:
    """A package of a distribution, or one file of it, that holds a kernel or
    its symbols."""

    url: str
    sha256: str
    # The name of the cached copy, where the end of the URL names no version.
    saved_as: str | None = None

    @property
    def file_name(self) -> str:
        return self.saved_as or self.url.rsplit("/", 1)[1]


@dataclass(frozen=True)
class Kernel:
    """A kernel, and the package with its symbols where it is another."""

    package: Package
    symbols: Package | None = None


KERNELS = {
    "x86-64-2.6.26": Kernel(Package(f"{DEBIAN_ARCHIVE}/linux-2.6/linux-image-2.6.26-2-amd64_2.6.26-29_amd64.deb", "21df1942cd4a9e327bfee9840ef622f30d464cfd69bb7fdb9f4465f45ed9d24e")),
    "x86-3.2.78": Kernel(Package(f"{DEBIAN_ARCHIVE}/linux/linux-image-3.2.0-4-686-pae_3.2.78-1_i386.deb", "a88e876e82c0567bb00e470688978ef84f1d232dbc3b6b73099dc7e6e0ca7e18")),
    "mips32-be-3.16.56": Kernel(Package(f"{DEBIAN_ARCHIVE}/linux/linux-image-3.16.0-6-4kc-malta_3.16.56-1+deb8u1_mips.deb", "71b58653bef886f9224d8f953e2831880d55604e871f1a8683a8310a4afdde0c")),
    "powerpc-3.16.56": Kernel(Package(f"{DEBIAN_ARCHIVE}/linux/linux-image-3.16.0-6-powerpc-smp_3.16.56-1+deb8u1_powerpc.deb", "22cc78c1ee20a1145806499a9c4642a01ef14def47c08e27da6f6c3e27d69d2e")),
    "powerpc64-3.16.56": Kernel(Package(f"{DEBIAN_ARCHIVE}/linux/linux-image-3.16.0-6-powerpc64_3.16.56-1+deb8u1_powerpc.deb", "db019102ed20a99cc0b312b611a6052726d454d12a6d39c8e1a7aba702bf94e0")),
    "aarch64-4.4.0": Kernel(Package(f"{UBUNTU}/linux-image-4.4.0-21-generic_4.4.0-21.37_arm64.deb", "fb5f80dd763340f1f8f80d1361233b3559c9e615f26879ec38e41600d59d15b3")),
    "arm32-4.9.88": Kernel(Package(f"{DEBIAN_ARCHIVE}/linux/linux-image-4.9.0-0.bpo.6-armmp_4.9.88-1+deb9u1~bpo8+1_armhf.deb", "0e2efb866ded956cee54fb4cd5264e6a94812188b5a35382cfd9f028fae86553")),
    "mips32-4.19.118": Kernel(Package(f"{DEBIAN_ARCHIVE}/linux/linux-image-4.19.0-0.bpo.9-4kc-malta_4.19.118-2+deb10u1~bpo9+1_mipsel.deb", "76c3102f78dc6a2860b6829faaef6f226b2acb359637557cc4227b700962d3e1")),
    "aarch64-5.10.180": Kernel(Package(f"{ALPINE}/v3.14/main/aarch64/linux-virt-5.10.180-r0.apk", "8d6809fd3bc5fec390fabad568ddd9e7c842fbdb63ced161e622ec9d99f5d372")),
    "x86-64-6.1.175": Kernel(Package(f"{ALPINE}/v3.18/main/x86_64/linux-virt-6.1.175-r0.apk", "9358520cbf2f636d559cff096989bcbbfb6188877f5b7f9b2b4ec587bf959deb")),
    "aarch64-6.6.142": Kernel(Package(f"{ALPINE}/v3.20/main/aarch64/linux-virt-6.6.142-r0.apk", "35cb4b105e28bf34ed192a33cf23dc834e90492d9d7e8467a699885cf12b0e89")),
    "powerpc64-le-6.12.123": Kernel(Package(f"{ALPINE}/v3.22/main/ppc64le/linux-virt-6.12.123-r0.apk", "c9361ab309cf12d53871947a0a2d5799f55617f9b5621da6ef79e1150f9809c1")),
    "arm32-7.3.11": Kernel(Package(f"{ALPINE}/edge/main/armv7/linux-virt-7.3.11-r0.apk", "6388ff7775ec9664e4e39da41ddb8413db2f957eb103367898c5ca77f58e7e2e")),
    "x86-64-7.3.6": Kernel(
        Package(f"{ARCH_LINUX}/linux/linux-7.3.6.arch1-1-x86_64.pkg.tar.zst", "0c0afce21e0b0f974c2d85da8190d25e0ee468174098b970f5aaec7f6c83d8c2"),
        Package(f"{ARCH_LINUX}/linux-headers/linux-headers-7.3.6.arch1-1-x86_64.pkg.tar.zst", "69e943096413c7d2810ef9698e522f222f20c86eedca8bfded834971fc691998"),
    ),
    "x86-64-4.1.12": Kernel(Package(f"{OPENSUSE}/distribution/leap/42.1/repo/oss/suse/x86_64/kernel-default-4.1.12-1.1.x86_64.rpm", "0d0fb52146573a519aa073ebb3f2531f1a57ea125308e52a8caef6ca9d71f8c1")),
    "x86-4.2.8": Kernel(Package(f"{MAINLINE}/v4.2.8-wily/linux-image-4.2.8-040208-generic_4.2.8-040208.201512150620_i386.deb", "293efdc9b415632a6a12bdea64eaefe39e21e511895ebec4d3c922cf96d34ea4")),
    "arm32-4.4.26": Kernel(
        Package(f"{RASPBERRY_PI}/1.20161020/boot/kernel7.img", "1baba27e7e236eadbb55b6f5939c3c9283bcc3f7e94e38242a406769e9913a8f", "raspberrypi-1.20161020-kernel7.img"),
        Package(f"{RASPBERRY_PI}/1.20161020/extra/System7.map", "8bb72a4d9b4fd39250eb1bfbd93a415808f575ab7612bb7079a30d63c3bc93ef", "raspberrypi-1.20161020-System7.map"),
    ),
    "powerpc-4.12.6": Kernel(Package(f"{DEBIAN_SNAPSHOT}/debian/20170814T033053Z/pool/main/l/linux/linux-image-4.12.0-1-powerpc-smp_4.12.6-1_powerpc.deb", "9029e2ba6ba063ee7f6934e7ecdefedaae138f716e33ce09d5fef0f375eb0d06")),
    "x86-64-4.12.14": Kernel(Package(f"{OPENSUSE}/distribution/leap/15.1/repo/oss/x86_64/kernel-default-4.12.14-lp151.26.4.x86_64.rpm", "61bb9feb79e2d3a6ac0c1f4594dc4b54cbc5b6c5b0ee747c20f80fad472192ba")),
    "arm32-4.14.34": Kernel(
        Package(f"{RASPBERRY_PI}/1.20180417/boot/kernel7.img", "072b94662a0400273fa8b2eec3cb5f2d33c959cedbdff8f23f15acd1dea3ad2f", "raspberrypi-1.20180417-kernel7.img"),
        Package(f"{RASPBERRY_PI}/1.20180417/extra/System7.map", "665c23304a554fdab3d080793858de7261a076bee80ce7e2b151fec1e0fc951c", "raspberrypi-1.20180417-System7.map"),
    ),
    "x86-4.15.17": Kernel(
        Package(f"{UBUNTU}/linux-image-4.15.0-20-generic_4.15.0-20.21_i386.deb", "2e2d460b67bff8876c324625b7ab0373005a87ef4cedd34abb467cfda51495d8"),
        Package(f"{UBUNTU}/linux-modules-4.15.0-20-generic_4.15.0-20.21_i386.deb", "e9045f4a6d3bcd0d39153082a8929186200f99703b383f8b3e59d8381cace2c8"),
    ),
    "powerpc64-le-4.15.17": Kernel(
        Package(f"{UBUNTU}/linux-image-4.15.0-20-generic_4.15.0-20.21_ppc64el.deb", "229aeed9e5626daa882f1337f9fb682f26f2405ee771163e7c6f5a9494306bc0"),
        Package(f"{UBUNTU}/linux-modules-4.15.0-20-generic_4.15.0-20.21_ppc64el.deb", "bfc3a427e0f8326799a1bc7fd13c6a33f8af1ae5a877388cfb2e07825a855370"),
    ),
    "powerpc64-5.2.17": Kernel(Package(f"{DEBIAN_SNAPSHOT}/debian-ports/20190927T022803Z/pool-ppc64/main/l/linux/linux-image-5.2.0-3-powerpc64_5.2.17-1_ppc64.deb", "012564a832fc4dcf38946cc129a17611e5891384b17f9051bd75809bfc0f16f1")),
    "aarch64-5.4.0": Kernel(
        Package(f"{MAINLINE}/v5.4/linux-image-unsigned-5.4.0-050400-generic_5.4.0-050400.201911242031_arm64.deb", "3adaec56c1f11946b8848a9d76675b7d7a1d9f8d5296972e0ac2570db58f75a6"),
        Package(f"{MAINLINE}/v5.4/linux-modules-5.4.0-050400-generic_5.4.0-050400.201911242031_arm64.deb", "a3658ef3d0d55ad8abf009455aeeaa0d57c0b6c65217196d8fcb5c1da7f3e299"),
    ),
    "aarch64-5.10-android12": Kernel(
        Package(f"{ANDROID}/17299412/kernel_aarch64/latest/raw/Image", "ac8e7841310da3e45f577c9ea967c92067feb0186745264cbb3ec72bfd9fde30", "android-17299412-Image"),
        Package(f"{ANDROID}/17299412/kernel_aarch64/latest/raw/System.map", "def53bf8ff592bef72e067e8fd818c58adbdd951a4a87aa8f74435473398cac8", "android-17299412-System.map"),
    ),
    "aarch64-5.15-android13": Kernel(
        Package(f"{ANDROID}/14281108/kernel_aarch64/latest/raw/Image", "a8311a75f891797e7c1273091ac3c5ab9e17e5e75a18dad7ccec38a2b5431a0e", "android-14281108-Image"),
        Package(f"{ANDROID}/14281108/kernel_aarch64/latest/raw/System.map", "27b841b07120bcbb809a0c38e88cae263fe46dc02e9012ec1cdcdffe49702048", "android-14281108-System.map"),
    ),
    "x86-64-6.2.0": Kernel(
        Package(f"{MAINLINE}/v6.2/amd64/linux-image-unsigned-6.2.0-060200-generic_6.2.0-060200.202302191831_amd64.deb", "8e0a99c2e1102b832199a0576d646a76a3677b708502b7fb86fdfb8306c2ae82"),
        Package(f"{MAINLINE}/v6.2/amd64/linux-modules-6.2.0-060200-generic_6.2.0-060200.202302191831_amd64.deb", "0c4decaad41c6b9ce701a540d3c5807cd0b7de2b060384eac8e94d81989ceb2c"),
    ),
    "arm32-6.2.0": Kernel(
        Package(f"{MAINLINE}/v6.2/armhf/linux-image-6.2.0-060200-generic_6.2.0-060200.202302191831_armhf.deb", "68a6ed55499b79762de27bcf517d14773960c2ddfabd2d50116f761d9c26dd60"),
        Package(f"{MAINLINE}/v6.2/armhf/linux-modules-6.2.0-060200-generic_6.2.0-060200.202302191831_armhf.deb", "f7e7bdac544600b54a0bd237fdba726f3ba42155d375b41bf92f9abae6d7985d"),
    ),
    "aarch64-6.3.0": Kernel(
        Package(f"{MAINLINE}/v6.3/arm64/linux-image-unsigned-6.3.0-060300-generic_6.3.0-060300.202304232030_arm64.deb", "218cca4573d0900ca55f775b7587acccd13f5cb636be2c687904dc468a405a7b"),
        Package(f"{MAINLINE}/v6.3/arm64/linux-modules-6.3.0-060300-generic_6.3.0-060300.202304232030_arm64.deb", "4ee8ed65f986ca77efd9a5137a2ccb4edd6c02fcbb334946e2a112db7e93a3d3"),
    ),
    "x86-6.6.142": Kernel(Package(f"{ALPINE}/v3.20/main/x86/linux-virt-6.6.142-r0.apk", "09ae482cadcb6e1753a388365595363a2d762814ffbb3553204c492aff144a4b", "alpine-x86-linux-virt-6.6.142-r0.apk")),
    "x86-64-7.3.9-clang": Kernel(
        Package(f"{CACHYOS}/linux-cachyos-7.3.9-1-x86_64.pkg.tar.zst", "d5f71331873ef94c20870204402ca3683f9b08271fe0abde518195b1b40a7969"),
        Package(f"{CACHYOS}/linux-cachyos-headers-7.3.9-1-x86_64.pkg.tar.zst", "040923fa807443c01ce3279827fb4e98cbf60be846768666c9119d55a7fe9c3d"),
    ),
    "openwrt-arm32-be-6.6.73": Kernel(
        Package(f"{OPENWRT}/ixp4xx/generic/openwrt-24.10.0-ixp4xx-generic-gateworks_avila-squashfs-kernel.bin", "bb87466968d9fb2b7e095755bd2fa142c3acc0edb23fe98efe5dfd8a1010226c", "openwrt-24.10.0-ixp4xx-kernel.bin"),
        Package(f"{OPENWRT}/ixp4xx/generic/kernel-debug.tar.zst", "f8e6b23ed328eb6fa1f2db75f4769e8fcdf6025b30f62ce26fb9131a4145fc87", "openwrt-24.10.0-ixp4xx-kernel-debug.tar.zst"),
    ),
    "openwrt-powerpc-6.6.73": Kernel(
        Package(f"{OPENWRT}/mpc85xx/p1010/openwrt-24.10.0-mpc85xx-p1010-watchguard_firebox-t10-initramfs-kernel.bin", "339fb0882345fa82f63a7375debfe4bb6110c5941284162a03a48ac529c4fba9", "openwrt-24.10.0-mpc85xx-kernel.bin"),
        Package(f"{OPENWRT}/mpc85xx/p1010/kernel-debug.tar.zst", "f8349cfd6997d26f550dc84ea0fbfbf150fd6027a7cd36fa264b17eb0734ad50", "openwrt-24.10.0-mpc85xx-kernel-debug.tar.zst"),
    ),
    "openwrt-aarch64-6.6.73": Kernel(
        Package(f"{OPENWRT}/mediatek/filogic/openwrt-24.10.0-mediatek-filogic-glinet_gl-mt3000-initramfs-kernel.bin", "f15f497445fbd2a8de204614b507c1bb027af38042e471d40d1665548599fb32", "openwrt-24.10.0-filogic-kernel.bin"),
        Package(f"{OPENWRT}/mediatek/filogic/kernel-debug.tar.zst", "0a18b2d6cebaa954f8c2676b06378a98624d946d3e5c178ef7adc2e8c6d1a525", "openwrt-24.10.0-filogic-kernel-debug.tar.zst"),
    ),
    "openwrt-x86-64-6.6.73": Kernel(
        Package(f"{OPENWRT}/x86/64/openwrt-24.10.0-x86-64-generic-kernel.bin", "2a0deaeab7dd3edf23c68597e1c79e0bd0f1ad92381cc90b3abd0187e96f28fe", "openwrt-24.10.0-x86-64-kernel.bin"),
        Package(f"{OPENWRT}/x86/64/kernel-debug.tar.zst", "17a689d954c638ccb0a00a8827b9a24c8dc0868e71aae43b13a619f445d4a380", "openwrt-24.10.0-x86-64-kernel-debug.tar.zst"),
    ),
}

# Kernels of OpenWrt, which have an export table and no kallsyms, by their
# board and release in `firmware.py`.
OPENWRT_KERNELS = {
    "openwrt-arm32-5.4.238": ("arm-ex6100v2", "21.02.7"),
    "openwrt-arm32-5.15.167": ("arm-ex6100v2", "23.05.5"),
    "openwrt-mips32-be-5.10.146": ("mipsbe-vr200", "22.03.2"),
    "openwrt-mips32-be-5.15.167": ("mipsbe-eap245v3", "23.05.5"),
    "openwrt-mips32-5.15.167": ("mipsel-r6220", "23.05.5"),
}


class KernelError(Exception):
    """A package does not hold what the pinned one does."""


def check(file: Path, expected: str) -> None:
    with file.open("rb") as data:
        actual = hashlib.file_digest(data, "sha256").hexdigest()
    if actual != expected:
        raise KernelError(f"{file}: SHA-256 is {actual}, expected {expected or 'a pin'}")


def download(package: Package) -> Path:
    """The file of `package`, downloaded once and checked each time. A cached
    file that is not the pinned one is downloaded again."""
    out = CACHE / "download" / package.file_name
    if out.exists():
        try:
            check(out, package.sha256)
            return out
        except KernelError as error:
            print(f"kernels: {error}", file=sys.stderr)
    print(f"kernels: downloading {package.url}", file=sys.stderr)
    out.parent.mkdir(parents=True, exist_ok=True)
    partial = out.with_name(out.name + ".partial")
    request = urllib.request.Request(package.url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(request, timeout=600) as response, partial.open("wb") as file:
        shutil.copyfileobj(response, file)
    # `copyfileobj` gives no error when the server closes the connection early,
    # so check the file before the next run can find it in the cache.
    check(partial, package.sha256)
    partial.rename(out)
    return out


# The suffixes of the packages that bsdtar reads.
ARCHIVES = {".apk", ".deb", ".rpm", ".zst"}


def unpack(package: Path, into: Path) -> list[Path]:
    """The boot files, the `System.map` and the `vmlinux` of a package,
    unpacked in `into`, or the one file that is no archive."""
    if package.suffix not in ARCHIVES:
        return [package]
    archive = package
    if package.suffix == ".deb":
        subprocess.run(["ar", "x", str(package)], cwd=into, check=True)
        archive = next(into.glob("data.tar*"))
    out = into / "files"
    out.mkdir()
    # Alpine puts the signature of a package in tar streams of their own
    # before the files, which bsdtar reads as one archive. It fails where a
    # pattern matches no file, so the caller checks what it got.
    subprocess.run(
        ["bsdtar", "-xf", str(archive), "-C", str(out)]
        + ["--include", "*boot/*", "--include", "*/vmlinuz", "--include", "*/vmlinux", "--include", "*/System.map"],
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return [path for path in out.rglob("*") if path.is_file() and not path.is_symlink()]


def by_tool(tool: str, data: bytes) -> bytes:
    """What `tool` decompresses of a stream with other bytes after it. The
    tool fails on those bytes, after it wrote the stream."""
    return subprocess.run([tool, "-dc"], input=data, capture_output=True, check=False).stdout


# The magic of each format a kernel is compressed with, and how to read it.
STREAMS = [
    (b"\x1f\x8b\x08", lambda data: zlib.decompressobj(zlib.MAX_WBITS | 16).decompress(data)),
    (b"\xfd7zXZ\x00", lambda data: lzma.LZMADecompressor(lzma.FORMAT_XZ).decompress(data)),
    (b"\x5d\x00\x00", lambda data: lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(data)),
    # The `-lc1 -lp2` that OpenWrt gives to lzma.
    (b"\x6d\x00\x00", lambda data: lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(data)),
    (b"BZh9", lambda data: bz2.BZ2Decompressor().decompress(data)),
    (b"\x02\x21\x4c\x18", lambda data: by_tool("lz4", data)),
    (b"\x28\xb5\x2f\xfd", lambda data: by_tool("zstd", data)),
]


def kernels_in(data: bytes) -> Iterator[bytes]:
    """Each stream of `data` that is large enough for a kernel."""
    for magic, read in STREAMS:
        at = data.find(magic)
        while at != -1:
            try:
                kernel = read(data[at:])
            except (zlib.error, lzma.LZMAError, OSError):
                kernel = b""
            if len(kernel) >= SMALLEST_KERNEL:
                yield kernel
                break
            at = data.find(magic, at + 1)


def decompressed(data: bytes) -> bytes:
    """The kernel that a boot file holds, or the file itself where it is not
    compressed. An unstripped `vmlinux` is the same kernel, so it needs no
    search."""
    if data[:4] == b"\x7fELF" or data[56:60] == ARM64_MAGIC:
        return data
    # An OpenWrt image can hold a file system that is larger than its kernel.
    return max(kernels_in(data), key=lambda found: (bool(BANNER.search(found)), len(found)), default=data)


def flat(kernel: bytes) -> tuple[bytes, int | None]:
    """The bytes of `kernel` as they lie in memory, and the address of the
    first where the file says it: an ELF file does, and a flat one does not.

    The segments are placed by their physical addresses, as the loader does.
    The virtual ones leave a gap: x86-64 links the variables of each CPU at
    zero.
    """
    if kernel[:4] != b"\x7fELF":
        return kernel, None
    is_64, order = kernel[4] == 2, "<" if kernel[5] == 1 else ">"
    if is_64:
        table, size, count = (struct.unpack_from(order + f, kernel, at)[0] for f, at in (("Q", 32), ("H", 54), ("H", 56)))
    else:
        table, size, count = (struct.unpack_from(order + f, kernel, at)[0] for f, at in (("I", 28), ("H", 42), ("H", 44)))
    segments = []
    for at in range(table, table + size * count, size):
        if is_64:
            kind, _, offset, virtual, physical, length = struct.unpack_from(order + "IIQQQQ", kernel, at)
        else:
            kind, offset, virtual, physical, length = struct.unpack_from(order + "IIIII", kernel, at)
        if kind == 1 and length:
            segments.append((physical, virtual, kernel[offset : offset + length]))
    segments.sort()
    start = segments[0][0]
    image = bytearray(max(physical + len(data) for physical, _, data in segments) - start)
    for physical, _, data in segments:
        image[physical - start : physical - start + len(data)] = data
    return bytes(image), segments[0][1]


def symbols_of(vmlinux: Path) -> bytes:
    """The symbols of an ELF file, as a `System.map` lists them."""
    return subprocess.run(["nm", "-n", str(vmlinux)], capture_output=True, check=True).stdout


def address_of(symbols: bytes, name: bytes) -> int | None:
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] == name:
            return int(fields[0], 16)
    return None


def store(name: str, kernel: bytes, symbols: bytes) -> None:
    """Write one kernel, the folder last, so a stopped run leaves none that
    looks whole."""
    image, base = flat(kernel)
    if base is None:
        # A flat image starts at `_text`, or at `_stext` where it has none.
        base = address_of(symbols, b"_text") or address_of(symbols, b"_stext")
    if base is None:
        raise KernelError(f"{name}: the symbols have no _text")
    CACHE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as work:
        out = Path(work) / name
        out.mkdir()
        (out / "kernel").write_bytes(kernel)
        if image == kernel:
            (out / "image.bin").symlink_to("kernel")
        else:
            (out / "image.bin").write_bytes(image)
        (out / "base").write_text(f"{base:#x}\n")
        (out / "System.map").write_bytes(symbols)
        out.rename(CACHE / name)


def boot_file(files: list[Path]) -> Path | None:
    """The kernel of a package. openSUSE ships an ELF `vmlinux` beside the
    `vmlinuz` that boots."""
    if len(files) == 1:
        return files[0]
    for prefix in ("vmlinuz", "vmlinux"):
        for path in files:
            if path.name.startswith(prefix):
                return path
    return None


def symbols_in(files: list[Path]) -> bytes:
    """The symbols of a package, from its `System.map` or else its `vmlinux`."""
    for path in files:
        if "System" in path.name and ".map" in path.name:
            return path.read_bytes()
    return next((symbols_of(path) for path in files if path.name == "vmlinux"), b"")


def fetch(name: str, wanted: Kernel) -> None:
    with tempfile.TemporaryDirectory() as work:
        files = unpack(download(wanted.package), Path(work))
        boot = boot_file(files)
        if boot is None:
            raise KernelError(f"{name}: the package holds no kernel")
        kernel = decompressed(boot.read_bytes())
        if wanted.symbols is not None:
            into = Path(work) / "symbols"
            into.mkdir()
            files = unpack(download(wanted.symbols), into)
        symbols = symbols_in(files)
    # Newer Debian packages hold a `System.map` of one line, that names the
    # package with the real one.
    if symbols.count(b"\n") < 1000:
        raise KernelError(f"{name}: the package holds no symbols")
    store(name, kernel, symbols)


def fetch_openwrt(name: str, board: str, release: str) -> None:
    kernel = firmware.EXTRACTORS[board](firmware.fetch(firmware.BOARDS[board], release))["kernel"]
    vmlinux = openwrt_debug.fetch(release, firmware.BOARDS[board]["path"])
    store(name, kernel, symbols_of(vmlinux))


def main(names: list[str]) -> int:
    known = [*KERNELS, *OPENWRT_KERNELS]
    unknown = set(names) - set(known)
    if unknown:
        print(f"kernels: no kernel {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    failures = 0
    for name in names or known:
        if (CACHE / name / "System.map").exists():
            continue
        try:
            if name in KERNELS:
                fetch(name, KERNELS[name])
            else:
                fetch_openwrt(name, *OPENWRT_KERNELS[name])
        except (KernelError, OSError, subprocess.CalledProcessError) as error:
            print(f"kernels: {error}", file=sys.stderr)
            failures += 1
    print(f"kernels: {len(names or known) - failures} kernels in {CACHE}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
