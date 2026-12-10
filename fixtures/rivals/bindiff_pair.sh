# Let BinDiff pair two programs, and write the rows. Sourced by
# fixtures/rivals_bindiff.sh, fixtures/rivals_cves.sh and
# fixtures/rivals_ubuntu.sh, in the image of fixtures/bindiff/Dockerfile.
#
# Usage: bindiff_pair BEFORE AFTER DIR ROWS_JSON
#
# Ghidra analyses each program with its default analyzers, and
# HereticusBinExport.java exports it. `bindiff` then pairs the two exports
# with its default settings, and bindiff.py writes the rows to ROWS_JSON, in
# the form that fixtures/rivals.sh describes. "seconds" counts the analysis
# of Ghidra, the export and BinDiff. DIR is an empty folder for the work.

bindiff_rivals="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Write a pair with no rows, and the error of the log.
bindiff_failed() {
    local log="$1" rows="$2" start="$3" end
    end="$(date +%s.%N)"
    grep -E '^Error:|SCRIPT ERROR' "$log" >&2 || true
    python3 "$bindiff_rivals/bindiff.py" --failed "$log" "$rows" \
        "$(python3 -c "print(round($end - $start, 3))")"
}

bindiff_pair() {
    local before="$1" after="$2" dir="$3" rows="$4"
    local project="$dir/ghidra" exports="$dir/exports"
    mkdir -p "$project" "$exports"
    cp "$before" "$dir/before.so"
    cp "$after" "$dir/after.so"
    local start end
    start="$(date +%s.%N)"
    "$GHIDRA_HOME/support/analyzeHeadless" "$project" rivals \
        -import "$dir/before.so" "$dir/after.so" \
        -scriptPath "$bindiff_rivals" -postScript HereticusBinExport.java "$exports" \
        >"$dir/ghidra.log" 2>&1 \
        || { cat "$dir/ghidra.log" >&2; return 1; }
    # BinExport stops on some programs, and BinDiff 8 on some exports, as
    # "flow graph already attached". A user then gets no report, thus the
    # pair gets no rows, and the error. The headless analyzer exits with zero
    # when a script throws.
    if [ ! -f "$exports/before.so.BinExport" ] || [ ! -f "$exports/after.so.BinExport" ]; then
        bindiff_failed "$dir/ghidra.log" "$rows" "$start"
        return
    fi
    if ! bindiff --primary="$exports/before.so.BinExport" \
        --secondary="$exports/after.so.BinExport" --output_dir="$exports" \
        >"$dir/bindiff.log" 2>&1; then
        bindiff_failed "$dir/bindiff.log" "$rows" "$start"
        return
    fi
    end="$(date +%s.%N)"
    local database
    database="$(echo "$exports"/*.BinDiff)"
    [ -f "$database" ] || { cat "$dir/bindiff.log" >&2; return 1; }
    python3 "$bindiff_rivals/bindiff.py" "$database" \
        "$exports/before.so.functions.json" "$exports/after.so.functions.json" "$rows" \
        "$(python3 -c "print(round($end - $start, 3))")"
}
