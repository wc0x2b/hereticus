#!/usr/bin/env bash
# Give the stripped backport pairs to BinDiff, and write what it reports. Run
# by `just rivals-bindiff`, in the image of fixtures/bindiff/Dockerfile.
#
# Usage: rivals_bindiff.sh [default|unnamed|crossed]
#
# rivals/bindiff_pair.sh says how BinDiff runs. The setups are those of
# fixtures/rivals.sh, with no deeper one, as BinDiff has no deeper analysis.
# For each build this writes
# build/rivals/bindiff[-<setup>]/<project>-<arch>-<level>.json, in the form
# that fixtures/rivals.sh describes.
#
# This is a script of its own, as fixtures/rivals.sh hashes itself, and a
# change to it makes radiff2 and Ghidra run again.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
setup="${1:-default}"
backports="$here/build/backports"
unnamed="$here/build/rivals/unnamed"
builds="$here/rivals/builds.txt"
[ "$setup" = crossed ] && builds="$here/rivals/crossed-builds.txt"
case "$setup" in
    default) out="$here/build/rivals/bindiff" ;;
    unnamed | crossed) out="$here/build/rivals/bindiff-$setup" ;;
    *) echo "rivals: unknown setup $setup" >&2; exit 2 ;;
esac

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

# The library of one side of a build, as the setup gives it to BinDiff.
library() {
    local name="$1" variant="$5"
    case "$setup" in
        unnamed) echo "$unnamed/$name/$variant.so" ;;
        *) stripped "${@:2}" ;;
    esac
}

# The unnamed copies, as fixtures/rivals.sh writes them. A move puts each one
# in place whole, as another run can read it.
if [ "$setup" = unnamed ]; then
    each_build | while read -r name project arch before after; do
        mkdir -p "$unnamed/$name"
        python3 "$here/rivals/unname.py" \
            "$(stripped "$project" "$arch" "$before" before)" "$unnamed/$name/before.so.$$"
        mv "$unnamed/$name/before.so.$$" "$unnamed/$name/before.so"
        python3 "$here/rivals/unname.py" \
            "$(stripped "$project" "$arch" "$after" after)" "$unnamed/$name/after.so.$$"
        mv "$unnamed/$name/after.so.$$" "$unnamed/$name/after.so"
    done
fi

version="$(cat "$GHIDRA_HOME/Ghidra/application.properties")"

# What decides the output: this script and what it reads, the tools, and the
# binaries. A second run with the same inputs keeps what the first wrote.
inputs_hash="$(
    {
        cat "$here/rivals_bindiff.sh" "$builds" "$here/bindiff/Dockerfile" \
            "$here/rivals/HereticusBinExport.java" "$here/rivals/bindiff.py" \
            "$here/rivals/rows.py" "$here/rivals/bindiff_pair.sh"
        echo "$version $setup"
        each_build | while read -r name project arch before after; do
            cat "$(library "$name" "$project" "$arch" "$before" before)" \
                "$(library "$name" "$project" "$arch" "$after" after)"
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

# shellcheck source=rivals/bindiff_pair.sh
source "$here/rivals/bindiff_pair.sh"

each_build | while read -r name project arch before after; do
    echo "rivals: bindiff $setup $name"
    rm -rf "$work/pair"
    mkdir -p "$work/pair"
    bindiff_pair \
        "$(library "$name" "$project" "$arch" "$before" before)" \
        "$(library "$name" "$project" "$arch" "$after" after)" \
        "$work/pair" "$out/$name.json"
done
echo "BinDiff 8, BinExport $(grep -o 'BINEXPORT_COMMIT=[0-9a-f]*' "$here/bindiff/Dockerfile" | cut -d= -f2)" >"$out/VERSION"
echo "$inputs_hash" >"$stamp"
