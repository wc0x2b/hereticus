#!/usr/bin/env bash
# Take a screenshot of the flow graphs that BinDiff shows for one fixed
# function. Run by `just rival-views`, in the image of
# fixtures/views/Dockerfile.
#
# Usage: bindiff.sh BEFORE AFTER ADDRESS IMAGE
#
# Ghidra exports both programs with BinExport, and `bindiff` pairs them, as
# rivals/bindiff_pair.sh does. The BinDiff window then opens the result,
# filters the matched functions to ADDRESS, the start of the fixed function
# in BEFORE as Ghidra places it, in hex, and opens the flow graphs of the
# pair. IMAGE is the screenshot of that window, as a user first sees it.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
before="$1" after="$2" address="$3" image="$4"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/ghidra" "$work/exports"
cp "$before" "$work/before.so"
cp "$after" "$work/after.so"
"$GHIDRA_HOME/support/analyzeHeadless" "$work/ghidra" views \
    -import "$work/before.so" "$work/after.so" \
    -scriptPath "$here/../rivals" -postScript HereticusBinExport.java "$work/exports" \
    >"$work/ghidra.log" 2>&1 || { cat "$work/ghidra.log" >&2; exit 1; }
bindiff --primary="$work/exports/before.so.BinExport" \
    --secondary="$work/exports/after.so.BinExport" --output_dir="$work/exports" \
    >"$work/bindiff.log" 2>&1 || { cat "$work/bindiff.log" >&2; exit 1; }

# A workspace that lists the one result, in the form of the WorkspaceDatabase
# class of bindiff.jar. The window opens it from the command line, which is
# more sure than its dialogs.
python3 - "$work/views.BinDiffWorkspace" "$work/exports/before.so_vs_after.so.BinDiff" <<'EOF'
import sqlite3
import sys

database = sqlite3.connect(sys.argv[1])
database.execute("CREATE TABLE metadata (version INT NOT NULL)")
database.execute("INSERT INTO metadata VALUES (1)")
database.execute(
    "CREATE TABLE diffs (matchesDbPath VARCHAR NOT NULL, isfunctiondiff NUMERIC NOT NULL DEFAULT 0)"
)
database.execute("INSERT INTO diffs VALUES (?, 0)", (sys.argv[2],))
database.commit()
EOF

# shellcheck source=screen.sh
source "$here/screen.sh"
start_screen
# With no user of that ID in the image, Java names the home `?`, and BinDiff
# writes its settings and logs to `?/` in the working folder.
/opt/bindiff/jre/bin/java -Duser.home="$HOME" -jar /opt/bindiff/bin/bindiff.jar \
    "$work/views.BinDiffWorkspace" \
    >"$work/ui.log" 2>&1 &
window="$(wait_for_window '^BinDiff$')"
fill_screen "$window"
# The places are those of the window at 1600 by 1000: the result in the tree,
# its matched functions, the filter, and the first row.
xdotool mousemove 50 105 click --repeat 2 1
sleep 8
xdotool mousemove 120 139 click 1
sleep 2
xdotool mousemove 640 319 click 1
xdotool type --delay 80 "$address"
xdotool key Return
sleep 2
xdotool mousemove 326 369 click --repeat 2 1
wait_for_window ' vs ' >/dev/null
sleep 5
take_screenshot "$image"
