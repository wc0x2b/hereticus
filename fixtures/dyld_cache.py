#!/usr/bin/env python3
"""Check the dyld shared caches that `tests/truth_dyld_cache.rs` compares.

They come from the IPSWs of iOS 15.3 and 15.3.1. This script does not get
them: it checks that each file is in ~/.cache/hereticus-dyld-cache/<release>
and has the pinned SHA-256, because the test locks the counts they give. If a
file is missing, it prints the commands that get it.

The two releases together are a download of about 12.5 GB, and the caches
take about 6 GB.
"""

import hashlib
import sys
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

# The image of the system in each IPSW holds the cache. The images of these
# two releases are not encrypted, and `7z` reads them.
COMMANDS = """\
curl -O https://updates.cdn-apple.com/2022FCSWinter/fullrestores/002-57474/A2905647-E9B1-4ACC-974E-E496668A0E90/iPhone11,8,iPhone12,1_15.3_19D50_Restore.ipsw
curl -O https://updates.cdn-apple.com/2022FCSWinter/fullrestores/002-64116/ED161F7F-36CE-4A7B-9C7E-A7F8DFCC1CA4/iPhone12,8_15.3.1_19D52_Restore.ipsw
unzip iPhone11,8,iPhone12,1_15.3_19D50_Restore.ipsw 018-91937-061.dmg
unzip iPhone12,8_15.3.1_19D52_Restore.ipsw 018-92195-063.dmg
7z e -o15.3 018-91937-061.dmg 'System/Library/Caches/com.apple.dyld/*'
7z e -o15.3.1 018-92195-063.dmg 'System/Library/Caches/com.apple.dyld/*'"""


def main() -> int:
    paths = {CACHE / release / (NAME + suffix): pin for (release, suffix), pin in PINNED.items()}
    missing = [path for path in paths if not path.exists()]
    if missing:
        print("dyld_cache: missing, from an IPSW:", file=sys.stderr)
        for path in missing:
            print(f"  {path}", file=sys.stderr)
        print(f"In {CACHE} run:\n{COMMANDS}", file=sys.stderr)
        return 1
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
