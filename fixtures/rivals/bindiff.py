"""Turn a BinDiff result into the rows of fixtures/rivals_bindiff.sh.

Usage: bindiff.py BINDIFF_DB BEFORE_FUNCTIONS AFTER_FUNCTIONS ROWS_JSON SECONDS
       bindiff.py --failed BINDIFF_LOG ROWS_JSON SECONDS

BINDIFF_DB is the SQLite file that `bindiff` writes. Its `function` table
holds one row for each pair, with the similarity of the two functions. A pair
counts as changed when its similarity is below 1, as the BinDiff window marks
it. The two function lists are what HereticusBinExport.java writes. A
function with code that BinDiff pairs with nothing is gone or new.

The rows hold file addresses, in the form and order of rows.py. When the
export or `bindiff` fails, the second form writes no rows, and the error of
the log of Ghidra or of `bindiff` as "error".
"""

import json
import sqlite3
import sys

from rows import by_score, ghidra_rows


class Side:
    """The functions of one program, and how to turn its addresses into file addresses."""

    def __init__(self, path):
        with open(path, encoding="utf-8") as file:
            listing = json.load(file)
        self.offset = listing["linked_base"] - listing["image_base"]
        self.functions = listing["functions"]

    def file_address(self, address):
        return address + self.offset


def write(target, seconds, rows, error=None):
    report = {"seconds": float(seconds), "rows": rows}
    if error is not None:
        report["error"] = error
    with open(target, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=1)
        file.write("\n")


def write_failure(log, target, seconds):
    with open(log, encoding="utf-8") as file:
        lines = [line.strip() for line in file if line.strip()]
    errors = [line for line in lines if line.startswith("Error:") or "SCRIPT ERROR" in line]
    write(target, seconds, [], (errors or lines or ["no output"])[-1])


def main():
    if sys.argv[1] == "--failed":
        write_failure(*sys.argv[2:])
        return
    database, before_path, after_path, target, seconds = sys.argv[1:]
    before = Side(before_path)
    after = Side(after_path)
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
        pairs = connection.execute(
            "SELECT address1, address2, similarity FROM function"
        ).fetchall()

    # BinDiff also pairs thunks and imports, which have no code of their own.
    with_code = set(before.functions)
    changed = [
        {
            "before": before.file_address(primary),
            "after": after.file_address(secondary),
            "score": similarity,
        }
        for primary, secondary, similarity in pairs
        if similarity < 1.0 and primary in with_code
    ]
    paired_before = {primary for primary, _, _ in pairs}
    paired_after = {secondary for _, secondary, _ in pairs}
    report = {
        "changed": changed,
        "gone": [before.file_address(entry) for entry in before.functions if entry not in paired_before],
        "new": [after.file_address(entry) for entry in after.functions if entry not in paired_after],
    }
    rows = ghidra_rows(report)
    rows.sort(key=by_score)
    write(target, seconds, rows)


if __name__ == "__main__":
    main()
