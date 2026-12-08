#!/usr/bin/env bash
# Give the stripped backport pairs to BinDiff, and write what it reports. Run
# by `just rivals-bindiff`, in the image of fixtures/bindiff/Dockerfile.
#
# Usage: rivals_bindiff.sh
#
# Ghidra analyses each library with its default analyzers, and
# rivals/HereticusBinExport.java exports it. `bindiff` then pairs the two
# exports with its default settings. For each build of
# fixtures/rivals/builds.txt this writes
# build/rivals/bindiff/<project>-<arch>-<level>.json, in the form that
# fixtures/rivals.sh describes. "seconds" counts the analysis of Ghidra, the
# export and BinDiff.
#
# This is a script of its own, as fixtures/rivals.sh hashes itself, and a
# change to it makes radiff2 and Ghidra run again.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
backports="$here/build/backports"
builds="$here/rivals/builds.txt"
out="$here/build/rivals/bindiff"

# Each build of builds.txt, one a line: its name, its project and arch, and
# the level of each side. A line with no fourth field builds both sides at
# one level.
each_build() {
    grep -v '^#' "$builds" | while read -r project arch level after; do
        [ -n "$project" ] || continue
        if [ -n "$after" ]; then
            echo "$project-$arch-$level-to-$after $project $arch $level $after"
        else
            echo "$project-$arch-$level $project $arch $level $level"
        fi
    done
}

# The stripped library of one side of a build.
stripped() {
    local project="$1" arch="$2" level="$3" variant="$4"
    echo "$backports/$project-$variant/$arch-$level/lib-stripped.so"
}

version="$(cat "$GHIDRA_HOME/Ghidra/application.properties")"

# What decides the output: this script and what it reads, the tools, and the
# binaries. A second run with the same inputs keeps what the first wrote.
inputs_hash="$(
    {
        cat "$here/rivals_bindiff.sh" "$builds" "$here/bindiff/Dockerfile" \
            "$here/rivals/HereticusBinExport.java" "$here/rivals/bindiff.py" \
            "$here/rivals/rows.py"
        echo "$version"
        each_build | while read -r name project arch before after; do
            cat "$(stripped "$project" "$arch" "$before" before)" \
                "$(stripped "$project" "$arch" "$after" after)"
        done
    } | sha256sum | cut -d' ' -f1
)"
stamp="$out/.inputs"
if [ -z "${RIVALS_FORCE:-}" ] && [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$inputs_hash" ]; then
    echo "rivals: bindiff up to date in $out"
    exit 0
fi
rm -rf "$out"
mkdir -p "$out"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Write a pair with no rows, and the error of the log.
failed() {
    local log="$1" rows="$2" start="$3" end
    end="$(date +%s.%N)"
    grep -E '^Error:|SCRIPT ERROR' "$log" >&2 || true
    python3 "$here/rivals/bindiff.py" --failed "$log" "$rows" \
        "$(python3 -c "print(round($end - $start, 3))")"
}

# Export both sides, then let BinDiff pair them, and write the rows.
run_bindiff() {
    local before="$1" after="$2" rows="$3"
    local project="$work/ghidra" exports="$work/exports"
    rm -rf "$project" "$exports"
    mkdir -p "$project" "$exports"
    cp "$before" "$work/before.so"
    cp "$after" "$work/after.so"
    local start end
    start="$(date +%s.%N)"
    "$GHIDRA_HOME/support/analyzeHeadless" "$project" rivals \
        -import "$work/before.so" "$work/after.so" \
        -scriptPath "$here/rivals" -postScript HereticusBinExport.java "$exports" \
        >"$work/ghidra.log" 2>&1 \
        || { cat "$work/ghidra.log" >&2; return 1; }
    # BinExport stops on some programs, and BinDiff 8 on some exports, as
    # "flow graph already attached". A user then gets no report, thus the
    # pair gets no rows, and the error. The headless analyzer exits with zero
    # when a script throws.
    if [ ! -f "$exports/before.so.BinExport" ] || [ ! -f "$exports/after.so.BinExport" ]; then
        failed "$work/ghidra.log" "$rows" "$start"
        return
    fi
    if ! bindiff --primary="$exports/before.so.BinExport" \
        --secondary="$exports/after.so.BinExport" --output_dir="$exports" \
        >"$work/bindiff.log" 2>&1; then
        failed "$work/bindiff.log" "$rows" "$start"
        return
    fi
    end="$(date +%s.%N)"
    local database
    database="$(echo "$exports"/*.BinDiff)"
    [ -f "$database" ] || { cat "$work/bindiff.log" >&2; return 1; }
    python3 "$here/rivals/bindiff.py" "$database" \
        "$exports/before.so.functions.json" "$exports/after.so.functions.json" "$rows" \
        "$(python3 -c "print(round($end - $start, 3))")"
}

each_build | while read -r name project arch before after; do
    echo "rivals: bindiff $name"
    run_bindiff \
        "$(stripped "$project" "$arch" "$before" before)" \
        "$(stripped "$project" "$arch" "$after" after)" \
        "$out/$name.json"
done
echo "BinDiff 8, BinExport $(grep -o 'BINEXPORT_COMMIT=[0-9a-f]*' "$here/bindiff/Dockerfile" | cut -d= -f2)" >"$out/VERSION"
echo "$inputs_hash" >"$stamp"
