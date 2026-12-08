#!/usr/bin/env bash
# Take screenshots of the function comparison window of Ghidra for one fixed
# function. Run by `just rival-views`, in the image of
# fixtures/views/Dockerfile.
#
# Usage: ghidra.sh BEFORE AFTER BEFORE_ADDRESS AFTER_ADDRESS IMAGE_PREFIX
#
# Ghidra analyses both programs with its default analyzers, as
# fixtures/rivals.sh does. The CodeBrowser then opens BEFORE, and
# HereticusCompare.java opens the comparison of the function at
# BEFORE_ADDRESS with the one at AFTER_ADDRESS, each in hex as Ghidra places
# it. Version Tracking shows the same panels for a match. This writes
# IMAGE_PREFIX-listing.png, the tab the window opens on, and
# IMAGE_PREFIX-decompiler.png.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
before="$1" after="$2" prefix="$5"
export VIEW_BEFORE="$3" VIEW_AFTER="$4"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/project"
cp "$before" "$work/before.so"
cp "$after" "$work/after.so"
"$GHIDRA_HOME/support/analyzeHeadless" "$work/project" views \
    -import "$work/before.so" "$work/after.so" \
    >"$work/import.log" 2>&1 || { cat "$work/import.log" >&2; exit 1; }
mkdir -p "$HOME/ghidra_scripts"
cp "$here/HereticusCompare.java" "$HOME/ghidra_scripts/"

# shellcheck source=screen.sh
source "$here/screen.sh"
start_screen
# ghidraRun starts Ghidra in the background and exits; the foreground mode
# keeps the log.
"$GHIDRA_HOME/support/launch.sh" fg jdk Ghidra "" "" ghidra.GhidraRun "$work/project/views.gpr" \
    >"$work/gui.log" 2>&1 &
# The places are those of the windows as a first start places them on a
# screen of 1600 by 1000. A first start asks for the user agreement, and
# then shows a tip. xdotool must not close a window of Java, as Java then
# throws, so each closes by its own button.
wait_for_window '^Ghidra User Agreement$|^$' >/dev/null
sleep 5
xdotool mousemove 737 728 click 1
wait_for_window '^Tip of the Day$' >/dev/null
sleep 3
xdotool mousemove 842 606 click 1
sleep 2
xdotool mousemove 503 396 click --repeat 2 1
fill_screen "$(wait_for_window '^CodeBrowser: ')"
xdotool mousemove 560 30 click 1
sleep 2
xdotool mousemove 606 633 click 1
wait_for_window '^Script Manager' >/dev/null
sleep 3
xdotool mousemove 1000 784 click 1
xdotool type --delay 80 HereticusCompare
sleep 2
xdotool mousemove 800 287 click --repeat 2 1
fill_screen "$(wait_for_window '^Function Comparison')"
sleep 5
take_screenshot "$prefix-listing.png"
xdotool mousemove 70 109 click 1
sleep 8
take_screenshot "$prefix-decompiler.png"
