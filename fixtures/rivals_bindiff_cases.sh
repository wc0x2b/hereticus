#!/usr/bin/env bash
# Give the pairs of the published fixes or of the Ubuntu security updates to
# BinDiff, and write what it reports. Run by `just rivals-cves` and
# `just rivals-ubuntu`, in the image of fixtures/bindiff/Dockerfile, with the
# cache of the binaries at /cache.
#
# Usage: rivals_bindiff_cases.sh cves|ubuntu
#
# The cases and the names of the files are those of fixtures/rivals_cves.sh
# and fixtures/rivals_ubuntu.sh, and this writes
# build/rivals/bindiff-<cases>/<name>.json. rivals/bindiff_pair.sh says how
# BinDiff runs.
#
# This is a script of its own, as rivals_cves.sh and rivals_ubuntu.sh hash
# themselves, and a change to them makes Ghidra run again for hours.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
kind="${1:?usage: rivals_bindiff_cases.sh cves|ubuntu}"
cache=/cache
out="$here/build/rivals/bindiff-$kind"
case "$kind" in
    cves) cases="$here/rivals/cves.txt" ;;
    ubuntu) cases="$here/ubuntu_cases.json" ;;
    *) echo "rivals-bindiff: unknown cases $kind" >&2; exit 2 ;;
esac

# shellcheck source=rivals/bindiff_pair.sh
source "$here/rivals/bindiff_pair.sh"

# One line for each case: its name for a file, and the binary before and
# after, each a path in the cache.
list_cases() {
    case "$kind" in
        cves)
            grep -v '^#' "$cases" | while IFS='|' read -r name before after; do
                echo "$(echo "$name" | sed -E 's/[^A-Za-z0-9]+/-/g') $before $after"
            done
            ;;
        ubuntu)
            python3 - "$cases" <<'EOF'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as file:
    for case in json.load(file):
        name = "-".join([case["library"], case["arch"], case["before"], case["after"]])
        print(name, case["files"][0][0]["path"], case["files"][1][0]["path"])
EOF
            ;;
    esac
}

version="BinDiff 8, BinExport $(grep -o 'BINEXPORT_COMMIT=[0-9a-f]*' "$here/bindiff/Dockerfile" | cut -d= -f2)"

# The binaries are pinned by their SHA-256, so the list and the tools decide
# the output. A second run with the same inputs keeps what the first wrote.
inputs_hash="$(
    cat "$here/rivals_bindiff_cases.sh" "$cases" "$here/bindiff/Dockerfile" \
        "$here/rivals/HereticusBinExport.java" "$here/rivals/bindiff.py" \
        "$here/rivals/bindiff_pair.sh" "$here/rivals/rows.py" \
        "$GHIDRA_HOME/Ghidra/application.properties" | sha256sum | cut -d' ' -f1
)"
stamp="$out/.inputs"
if [ -z "${RIVALS_FORCE:-}" ] && [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$inputs_hash" ]; then
    echo "rivals-bindiff: $kind up to date in $out"
    exit 0
fi
rm -rf "$out"
mkdir -p "$out"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

compare() {
    local name="$1" before="$2" after="$3"
    # A version can hold `:` and `+`, and Ghidra takes neither in a path.
    local dir="$work/${name//[^A-Za-z0-9._-]/_}"
    mkdir -p "$dir"
    bindiff_pair "$cache/$before" "$cache/$after" "$dir" "$out/$name.json"
    rm -rf "$dir"
    echo "rivals-bindiff: $kind $name"
}

# Four cases at once, as the Ghidra runs of rivals_cves.sh. Each start of
# Ghidra saves the JDK it found in a file of its settings, and starts at once
# can each find that file half written, and stop to ask for the JDK. One save
# first leaves the file whole.
export GHIDRA_MAXMEM=8G
java -cp "$GHIDRA_HOME/support/LaunchSupport.jar" LaunchSupport "$GHIDRA_HOME" \
    -jdk_home -save >/dev/null
pids=()
failed=0
while read -r name before after; do
    compare "$name" "$before" "$after" &
    pids+=("$!")
    if [ "${#pids[@]}" -eq 4 ]; then
        for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
        pids=()
    fi
done < <(list_cases)
for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
# A failed comparison printed its log. Without the stamp, the next run
# compares again.
[ "$failed" -eq 0 ] || exit 1
echo "$version" >"$out/VERSION"
echo "$inputs_hash" >"$stamp"
