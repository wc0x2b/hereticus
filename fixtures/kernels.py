#!/usr/bin/env python3
"""Fetch shipped Linux kernels, with the symbols that each was built with.

`crates/hereticus-kernel/tests/truth_kernel_names.rs` checks the names that
the crate reads from each image against these symbols. The kernels cover the
formats that kallsyms and the export table had from Linux 2.6 on: 32 and 64
bits, both byte orders, absolute and relative addresses, and each order of
the arrays.

A distribution ships the symbols of most kernels as `System.map`, beside the
kernel. Arch Linux ships an unstripped `vmlinux` in place of it, and OpenWrt
a `vmlinux` with symbols and no code, which `openwrt_debug.py` fetches. `nm`
lists the symbols of these two.

Each kernel lands in ~/.cache/hereticus-kernels/<name>/:

* `kernel`: the kernel as its loader decompresses it, an ELF file or a flat
  image.
* `image.bin`: the bytes as they lie in memory, from the first loaded byte
  on. A flat `kernel` is the same file.
* `base`: the address that `image.bin` is linked at, in hex.
* `System.map`: the symbols, as `nm` prints them.

Each download is pinned by its SHA-256. Alpine Linux and Debian delete old
packages from their mirrors, so a pin of theirs can stop to download. The
cached copy stays good.

Needs `ar`, `bsdtar`, `nm`, `zstd` and `lz4` on the path. Give the names of
kernels to fetch only those.
"""

import bz2
import hashlib
import lzma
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

# The smallest stream that can be a whole kernel. A compressed kernel holds
# other streams too, as its configuration.
SMALLEST_KERNEL = 2 << 20


@dataclass(frozen=True)
class Package:
    """A package of a distribution, that holds a kernel."""

    url: str
    sha256: str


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


def download(package: Package) -> Path:
    """The file of `package`, downloaded once and checked each time."""
    out = CACHE / "download" / package.url.rsplit("/", 1)[1]
    if not out.exists():
        print(f"kernels: downloading {package.url}", file=sys.stderr)
        out.parent.mkdir(parents=True, exist_ok=True)
        partial = out.with_name(out.name + ".partial")
        request = urllib.request.Request(package.url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(request, timeout=600) as response, partial.open("wb") as file:
            shutil.copyfileobj(response, file)
        partial.rename(out)
    actual = hashlib.sha256(out.read_bytes()).hexdigest()
    if actual != package.sha256:
        raise KernelError(f"{out}: SHA-256 is {actual}, expected {package.sha256 or 'a pin'}")
    return out


def unpack(package: Path, into: Path) -> list[Path]:
    """The boot files and the `vmlinux` of a package, unpacked in `into`."""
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
        + ["--include", "*boot/*", "--include", "*/vmlinuz", "--include", "*/vmlinux"],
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
    if data[:4] == b"\x7fELF":
        return data
    return max(kernels_in(data), key=len, default=data)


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


def fetch(name: str, wanted: Kernel) -> None:
    with tempfile.TemporaryDirectory() as work:
        files = unpack(download(wanted.package), Path(work))
        boot = [path for path in files if path.name.startswith(("vmlinuz", "vmlinux"))]
        if len(boot) != 1:
            raise KernelError(f"{name}: the package holds {len(boot)} kernels")
        kernel = decompressed(boot[0].read_bytes())
        if wanted.symbols is None:
            maps = [path for path in files if path.name.startswith("System.map")]
            symbols = maps[0].read_bytes() if maps else b""
        else:
            into = Path(work) / "symbols"
            into.mkdir()
            vmlinux = [p for p in unpack(download(wanted.symbols), into) if p.name == "vmlinux"]
            symbols = symbols_of(vmlinux[0])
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
