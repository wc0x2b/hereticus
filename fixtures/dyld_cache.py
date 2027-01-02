#!/usr/bin/env python3
"""Fetch the dyld shared caches that `tests/truth_dyld_cache.rs` compares.

They come from the IPSWs of iOS 15.3 and 15.3.1. An IPSW is a ZIP file, and
this script downloads only the image of the system in it, about 6.5 GB for each
release. The image is not encrypted, so `7z` takes the cache out of it. Each
file is pinned by its SHA-256, because the test locks the counts they give.

The caches take about 6 GB in ~/.cache/hereticus-dyld-cache/<release>, and a
second run reads them there. Needs `7z` on the path.
"""

import hashlib
import io
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

CACHE = Path.home() / ".cache" / "hereticus-dyld-cache"
NAME = "dyld_shared_cache_arm64e"

# The SHA-256 of each file, by release and suffix.
PINNED = {
    ("15.3", ""): "d8933487800c6ff0743a0dd95d6d23f7f13664873b4ea8b6d880ee1a5485d48c",
    ("15.3", ".1"): "b279ddb1d461288990851cee7f39c6236bf006eb3fcaa2ef46441d2ffcdab462",
    ("15.3", ".symbols"): "a71321b860159a4e1ab0c938c73533c96fa24d065b33f0375d6053f9fc67e9fd",
    ("15.3.1", ""): "8ddcc51354b04d0c5dc5ab7a896a78cc3d2eae4b13993cdfabd5cf90fbf4b7c4",
    ("15.3.1", ".1"): "ae4b6c94efb9cf1c2bc6dcdb0f56abf7cb415e61abd360e79faf6103ffdb6862",
    ("15.3.1", ".symbols"): "b7f2e973864609043562fd790763d47c15ba6ec517ecde0fe58e14b2315a4249",
}

APPLE = "https://updates.cdn-apple.com/2022FCSWinter/fullrestores"

# The IPSW of each release, and the image of the system in it.
IMAGES = {
    "15.3": (
        f"{APPLE}/002-57474/A2905647-E9B1-4ACC-974E-E496668A0E90/iPhone11,8,iPhone12,1_15.3_19D50_Restore.ipsw",
        "018-91937-061.dmg",
    ),
    "15.3.1": (
        f"{APPLE}/002-64116/ED161F7F-36CE-4A7B-9C7E-A7F8DFCC1CA4/iPhone12,8_15.3.1_19D52_Restore.ipsw",
        "018-92195-063.dmg",
    ),
}
FOLDER = "System/Library/Caches/com.apple.dyld"

BLOCK = 64 << 20


class RemoteFile(io.RawIOBase):
    """A file on a web server, of which only the parts that are read load."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.position = 0
        request = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(request, timeout=60) as response:
            self.size = int(response.headers["Content-Length"])

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        start = {io.SEEK_SET: 0, io.SEEK_CUR: self.position, io.SEEK_END: self.size}[whence]
        self.position = start + offset
        return self.position

    def readinto(self, buffer) -> int:
        end = min(self.position + len(buffer), self.size)
        if self.position >= end:
            return 0
        headers = {"Range": f"bytes={self.position}-{end - 1}"}
        request = urllib.request.Request(self.url, headers=headers)
        with urllib.request.urlopen(request, timeout=600) as response:
            if response.status != 206:
                raise OSError(f"{self.url}: the server sends no part of a file")
            data = response.read()
        buffer[: len(data)] = data
        self.position += len(data)
        return len(data)


def fetch(release: str) -> None:
    url, image = IMAGES[release]
    out = CACHE / release
    out.mkdir(parents=True, exist_ok=True)
    print(f"dyld_cache: downloading {image} of {url}", file=sys.stderr)
    with tempfile.TemporaryDirectory(dir=CACHE) as work:
        remote = io.BufferedReader(RemoteFile(url), BLOCK)
        with zipfile.ZipFile(remote) as ipsw, ipsw.open(image) as packed:
            with (Path(work) / image).open("wb") as file:
                shutil.copyfileobj(packed, file, BLOCK)
        subprocess.run(
            ["7z", "e", "-y", f"-o{out}", str(Path(work) / image), f"{FOLDER}/{NAME}*"],
            check=True,
            stdout=subprocess.DEVNULL,
        )


def main() -> int:
    paths = {CACHE / release / (NAME + suffix): pin for (release, suffix), pin in PINNED.items()}
    for release in sorted({path.parent.name for path in paths if not path.exists()}):
        fetch(release)
    for path, expected in paths.items():
        with path.open("rb") as file:
            actual = hashlib.file_digest(file, "sha256").hexdigest()
        if actual != expected:
            print(f"{path}: SHA-256 is {actual}, expected {expected}", file=sys.stderr)
            return 1
    print(f"dyld_cache: {len(paths)} files in {CACHE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
