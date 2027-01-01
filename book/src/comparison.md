# Comparison with other tools

Tests compare `hereticus` with radiff2 of radare2 6.2.4, with Ghidra 12.2
Version Tracking, and with BinDiff 8. All four tools read the same
64<!-- from rivals_radare2: hereticus / builds --> pairs of stripped
libraries. Each pair is one release of zlib, Lua, tinyxml2 or smallvec, before
and after one upstream fix. The builds are for ARM, Thumb-2, AArch64, MIPS,
x86-64, i686 and PowerPC. The functions that the fix edits are known, so each
report gets a score.

> [!WARNING]
> These numbers are a narrow test, not a full measure of the other tools.
> Read [How accurate these numbers are](#how-accurate-these-numbers-are)
> before you quote them.

| Tool      | Fixes found | Fix on row 1 | Rows | Rows the fix did not touch |
|-----------|-------------|--------------|------|----------------------------|
| hereticus | 64<!-- from rivals_radare2: hereticus / found --> | 38<!-- from rivals_radare2: hereticus / first --> | 138<!-- from rivals_radare2: hereticus / rows --> | 0<!-- from rivals_radare2: hereticus / extras --> |
| radiff2   | 35<!-- from rivals_radare2: radare2 / found --> | 18<!-- from rivals_radare2: radare2 / first --> | 4522<!-- from rivals_radare2: radare2 / rows --> | 4450<!-- from rivals_radare2: radare2 / extras --> |
| Ghidra    | 60<!-- from truth_ghidra: ghidra / found --> | 8<!-- from truth_ghidra: ghidra / first --> | 3593<!-- from truth_ghidra: ghidra / rows --> | 3381<!-- from truth_ghidra: ghidra / extras --> |
| BinDiff   | 47<!-- from truth_bindiff: bindiff / found --> | 23<!-- from truth_bindiff: bindiff / first --> | 127<!-- from truth_bindiff: bindiff / rows --> | 18<!-- from truth_bindiff: bindiff / extras --> |

The charts give the same scores as a percent of the fixes of each set of
pairs, from the tables of this page.

<!-- code from
"hereticus" { data: <<rivals_radare2: hereticus / found % of rivals_radare2: hereticus / builds>>, <<rivals_radare2_unnamed: hereticus / found % of rivals_radare2_unnamed: hereticus / builds>>, <<rivals_radare2_crossed: hereticus / found % of rivals_radare2_crossed: hereticus / builds>>, <<truth_cves_rivals: all hereticus / found % of truth_cves_rivals: all hereticus / fixes>>, <<truth_ubuntu_rivals: all hereticus / found % of truth_ubuntu_rivals: all hereticus / cases>>;
"radiff2" { data: <<rivals_radare2: radare2 / found % of rivals_radare2: radare2 / builds>>, <<rivals_radare2_unnamed: radare2-unnamed / found % of rivals_radare2_unnamed: radare2-unnamed / builds>>, <<rivals_radare2_crossed: radare2-crossed / found % of rivals_radare2_crossed: radare2-crossed / builds>>, <<truth_cves_rivals: all radare2 / found % of truth_cves_rivals: all radare2 / fixes>>, <<truth_ubuntu_rivals: all radare2 / found % of truth_ubuntu_rivals: all radare2 / cases>>;
"Ghidra" { data: <<truth_ghidra: ghidra / found % of truth_ghidra: ghidra / builds>>, <<truth_ghidra_unnamed: ghidra-unnamed / found % of truth_ghidra_unnamed: ghidra-unnamed / builds>>, <<truth_ghidra_crossed: ghidra-crossed / found % of truth_ghidra_crossed: ghidra-crossed / builds>>, <<truth_cves_rivals: all ghidra / found % of truth_cves_rivals: all ghidra / fixes>>, <<truth_ubuntu_rivals: all ghidra / found % of truth_ubuntu_rivals: all ghidra / cases>>;
"BinDiff" { data: <<truth_bindiff: bindiff / found % of truth_bindiff: bindiff / builds>>, <<truth_bindiff_unnamed: bindiff-unnamed / found % of truth_bindiff_unnamed: bindiff-unnamed / builds>>, <<truth_bindiff_crossed: bindiff-crossed / found % of truth_bindiff_crossed: bindiff-crossed / builds>>, <<truth_cves_rivals: all bindiff / found % of truth_cves_rivals: all bindiff / fixes>>, <<truth_ubuntu_rivals: all bindiff / found % of truth_ubuntu_rivals: all bindiff / cases>>;
-->
```lini
|chart| "Fixes found (%)" {
  width: 720; height: 300; categories: "Backports", "No names", "Built two ways", "Published fixes", "Ubuntu updates";
} [
  |axis| { side: left; range: 0 100; unit: "%"; }
  |bars| "hereticus" { data: 100, 100, 100, 100, 100; fill: --rose-deep; stroke: none; }
  |bars| "radiff2" { data: 55, 0, 57, 38, 64; fill: --teal-deep; stroke: none; }
  |bars| "Ghidra" { data: 94, 73, 100, 67, 97; fill: --orange-deep; stroke: none; }
  |bars| "BinDiff" { data: 73, 64, 71, 48, 99; fill: --sky-deep; stroke: none; }
]
```

<!-- code from
"hereticus" { data: <<rivals_radare2: hereticus / first % of rivals_radare2: hereticus / builds>>, <<rivals_radare2_unnamed: hereticus / first % of rivals_radare2_unnamed: hereticus / builds>>, <<rivals_radare2_crossed: hereticus / first % of rivals_radare2_crossed: hereticus / builds>>, <<truth_cves_rivals: all hereticus / first % of truth_cves_rivals: all hereticus / fixes>>, <<truth_ubuntu_rivals: all hereticus / first % of truth_ubuntu_rivals: all hereticus / cases>>;
"radiff2" { data: <<rivals_radare2: radare2 / first % of rivals_radare2: radare2 / builds>>, <<rivals_radare2_unnamed: radare2-unnamed / first % of rivals_radare2_unnamed: radare2-unnamed / builds>>, <<rivals_radare2_crossed: radare2-crossed / first % of rivals_radare2_crossed: radare2-crossed / builds>>, <<truth_cves_rivals: all radare2 / first % of truth_cves_rivals: all radare2 / fixes>>, <<truth_ubuntu_rivals: all radare2 / first % of truth_ubuntu_rivals: all radare2 / cases>>;
"Ghidra" { data: <<truth_ghidra: ghidra / first % of truth_ghidra: ghidra / builds>>, <<truth_ghidra_unnamed: ghidra-unnamed / first % of truth_ghidra_unnamed: ghidra-unnamed / builds>>, <<truth_ghidra_crossed: ghidra-crossed / first % of truth_ghidra_crossed: ghidra-crossed / builds>>, <<truth_cves_rivals: all ghidra / first % of truth_cves_rivals: all ghidra / fixes>>, <<truth_ubuntu_rivals: all ghidra / first % of truth_ubuntu_rivals: all ghidra / cases>>;
"BinDiff" { data: <<truth_bindiff: bindiff / first % of truth_bindiff: bindiff / builds>>, <<truth_bindiff_unnamed: bindiff-unnamed / first % of truth_bindiff_unnamed: bindiff-unnamed / builds>>, <<truth_bindiff_crossed: bindiff-crossed / first % of truth_bindiff_crossed: bindiff-crossed / builds>>, <<truth_cves_rivals: all bindiff / first % of truth_cves_rivals: all bindiff / fixes>>, <<truth_ubuntu_rivals: all bindiff / first % of truth_ubuntu_rivals: all bindiff / cases>>;
-->
```lini
|chart| "Fix on row 1 (%)" {
  width: 720; height: 300; categories: "Backports", "No names", "Built two ways", "Published fixes", "Ubuntu updates";
} [
  |axis| { side: left; range: 0 100; unit: "%"; }
  |bars| "hereticus" { data: 59, 59, 25, 46, 89; fill: --rose-deep; stroke: none; }
  |bars| "radiff2" { data: 28, 0, 0, 2, 11; fill: --teal-deep; stroke: none; }
  |bars| "Ghidra" { data: 13, 9, 0, 8, 24; fill: --orange-deep; stroke: none; }
  |bars| "BinDiff" { data: 36, 17, 0, 6, 20; fill: --sky-deep; stroke: none; }
]
```

<!-- code from
"hereticus" { data: <<rivals_radare2: hereticus / rows>>, <<rivals_radare2_unnamed: hereticus / rows>>, <<rivals_radare2_crossed: hereticus / rows>>, <<truth_cves_rivals: all hereticus / rows>>, <<truth_ubuntu_rivals: all hereticus / rows>>;
"radiff2" { data: <<rivals_radare2: radare2 / rows>>, <<rivals_radare2_unnamed: radare2-unnamed / rows>>, <<rivals_radare2_crossed: radare2-crossed / rows>>, <<truth_cves_rivals: all radare2 / rows>>, <<truth_ubuntu_rivals: all radare2 / rows>>;
"Ghidra" { data: <<truth_ghidra: ghidra / rows>>, <<truth_ghidra_unnamed: ghidra-unnamed / rows>>, <<truth_ghidra_crossed: ghidra-crossed / rows>>, <<truth_cves_rivals: all ghidra / rows>>, <<truth_ubuntu_rivals: all ghidra / rows>>;
"BinDiff" { data: <<truth_bindiff: bindiff / rows>>, <<truth_bindiff_unnamed: bindiff-unnamed / rows>>, <<truth_bindiff_crossed: bindiff-crossed / rows>>, <<truth_cves_rivals: all bindiff / rows>>, <<truth_ubuntu_rivals: all bindiff / rows>>;
-->
```lini
|chart| "Rows a reader gets (log scale)" {
  width: 720; height: 300; categories: "Backports", "No names", "Built two ways", "Published fixes", "Ubuntu updates";
} [
  |axis| { side: left; scale: log; range: 100 100000; }
  |bars| "hereticus" { data: 138, 145, 7024, 1585, 4072; fill: --rose-deep; stroke: none; }
  |bars| "radiff2" { data: 4522, 137, 5227, 15471, 81203; fill: --teal-deep; stroke: none; }
  |bars| "Ghidra" { data: 3593, 3025, 8009, 5353, 39943; fill: --orange-deep; stroke: none; }
  |bars| "BinDiff" { data: 127, 281, 4614, 1362, 6998; fill: --sky-deep; stroke: none; }
]
```

A tool **finds** a fix when its report shows every function that the fix
edits. The **row** of a fix is the last row that a reader must read to see all
of those functions. A fix that edits more than one function cannot be on row
1. The smallvec fix edits six copies of `insert_many`, so it takes six rows.

A **row the fix did not touch** names no function that the fix edits or
that can change with it. Such rows are noise: most come from code that
moved, and thus has new addresses in it. For example, radiff2 shows the
zlib fix for MIPS, built by GCC at `-O2`, on
row 36<!-- from rivals_radare2: zlib-mips-gcc-O2 / rank:radare2 --> of
80<!-- from rivals_radare2: zlib-mips-gcc-O2 / rows:radare2 -->. `hereticus` shows it
on row 1<!-- from rivals_radare2: zlib-mips-gcc-O2 / rank:hereticus -->, and on no
other row.

## How the tests score each tool

- `hereticus` runs with no options, as a user runs it. Its rows are read
  as it lists them.
- radiff2 runs as `radiff2 -A -C`. A row counts as changed when its
  similarity is below 1, or when radiff2 labels it `UNMATCH`.
- Ghidra runs Auto Version Tracking with the options of its own
  `AutoVersionTrackingScript`. Version Tracking pairs functions, but does
  not say which pairs changed. Thus a pair counts as changed by the rule of
  `FindChangedFunctionsScript`, which ships with Ghidra: no exact match of
  the instructions pairs it.
- BinDiff reads the BinExport file of each program, which Ghidra writes
  after its default analysis. `bindiff` then pairs the two files with its
  default settings. A pair counts as changed when its similarity is below
  1, and a function with no pair counts as gone or new.
- The rows of radiff2, Ghidra and BinDiff are read the lowest score first.
  Rows with the same score have no order. The rows of the fix are thus read in
  the middle of them, which is where a reader finds them on average. Ghidra
  gives most changed pairs the same score. A rule that read the fix first
  among them would put it on row 1 where Ghidra did not rank it.

On each build, `hereticus` must find the fix, and show it on the same row as
the other tool or on an earlier one. It must also show no more rows that the
fix did not touch. If a change makes `hereticus` worse than the other tool on
one build, the test fails.

BinDiff shows few rows that the fix did not touch, but it finds fewer fixes.
On most MIPS builds, and on tinyxml2 for x86-64, it gives no report. The
BinExport exporter of Ghidra throws, or `bindiff` stops with "couldn't find
call graph node for flow graph 00000000". Where it gives a report, it misses
the zlib fix on some builds for MIPS, PowerPC and i686: it shows no row for
`inflate`. On MIPS at `-O2` the fix adds two instructions to `inflate`. On
each build of Lua by clang at `-O2` that it reads, BinDiff shows the fix
earlier than `hereticus`. For ARM, BinDiff shows it on row
2<!-- from truth_bindiff: lua-arm-O2 / rank:bindiff -->, and `hereticus` on
row 4<!-- from truth_bindiff: lua-arm-O2 / rank:hereticus -->. BinDiff scores
`luaZ_init`, of which the fix changed one instruction, as less alike than
`luaZ_read` and `luaZ_lookahead`, which changed more.

## Real security updates

The backports are small, and each has one fix. A test also gives all four
tools the security updates of C libraries of Ubuntu 22.04, for arm64 and
armhf. `fixtures/ubuntu_cases.json` pins them, as each pair of a release and
the next. The patches of each update name the functions that the fix edits,
and the debug files of Ubuntu name the functions of each library. An update
counts where the code of a function that its patches edit changed, as
177<!-- from truth_ubuntu_rivals: all hereticus / cases --> updates do. A
report shows the fix at the first row that names such a function. A function
that holds a copy of it, which the compiler inlined, counts too. The tools
read the libraries as Ubuntu ships them, with the names of the functions they
export. A real update can change more than its fix, so the table gives no
count of rows that the fix did not touch.

| Tool | Fixes found | Fix on row 1 | Fix in the first 10 rows | Rows |
|------|-------------|--------------|--------------------------|------|
| hereticus | 177<!-- from truth_ubuntu_rivals: all hereticus / found --> | 157<!-- from truth_ubuntu_rivals: all hereticus / first --> | 175<!-- from truth_ubuntu_rivals: all hereticus / top10 --> | 4072<!-- from truth_ubuntu_rivals: all hereticus / rows --> |
| radiff2 | 114<!-- from truth_ubuntu_rivals: all radare2 / found --> | 19<!-- from truth_ubuntu_rivals: all radare2 / first --> | 55<!-- from truth_ubuntu_rivals: all radare2 / top10 --> | 81203<!-- from truth_ubuntu_rivals: all radare2 / rows --> |
| Ghidra | 171<!-- from truth_ubuntu_rivals: all ghidra / found --> | 42<!-- from truth_ubuntu_rivals: all ghidra / first --> | 110<!-- from truth_ubuntu_rivals: all ghidra / top10 --> | 39943<!-- from truth_ubuntu_rivals: all ghidra / rows --> |
| BinDiff | 176<!-- from truth_ubuntu_rivals: all bindiff / found --> | 36<!-- from truth_ubuntu_rivals: all bindiff / first --> | 145<!-- from truth_ubuntu_rivals: all bindiff / top10 --> | 6998<!-- from truth_ubuntu_rivals: all bindiff / rows --> |

The order of the rows is where the tools differ most. `hereticus` shows
the fix earlier than Ghidra in
132<!-- from truth_ubuntu_rivals: ghidra / hereticus-earlier --> updates, and Ghidra shows it
earlier than `hereticus` in
2<!-- from truth_ubuntu_rivals: ghidra / rival-earlier -->. Against radiff2, the counts are
158<!-- from truth_ubuntu_rivals: radare2 / hereticus-earlier --> and
1<!-- from truth_ubuntu_rivals: radare2 / rival-earlier -->, and against BinDiff
138<!-- from truth_ubuntu_rivals: bindiff / hereticus-earlier --> and
4<!-- from truth_ubuntu_rivals: bindiff / rival-earlier -->.
[Where `hereticus` does worse](#where-hereticus-does-worse) says why.


<!-- code from
"hereticus earlier" { data: <<truth_ubuntu_rivals: radare2 / hereticus-earlier>>, <<truth_ubuntu_rivals: ghidra / hereticus-earlier>>, <<truth_ubuntu_rivals: bindiff / hereticus-earlier>>;
"the other tool earlier" { data: <<truth_ubuntu_rivals: radare2 / rival-earlier>>, <<truth_ubuntu_rivals: ghidra / rival-earlier>>, <<truth_ubuntu_rivals: bindiff / rival-earlier>>;
-->
```lini
|chart| "Ubuntu updates where one tool shows the fix earlier" {
  width: 720; height: 280; categories: "against radiff2", "against Ghidra", "against BinDiff";
} [
  |bars| "hereticus earlier" { data: 158, 132, 138; fill: --rose-deep; stroke: none; }
  |bars| "the other tool earlier" { data: 1, 2, 4; fill: --gray-deep; stroke: none; }
]
```

## Published fixes

The [Real-life examples](./real-life-examples.md) are fixes that vendors
shipped. They cover daemons and the crypto library of OpenWrt for AArch64,
A32, MIPS32 and MIPS16e. They also cover the `btest` server of MikroTik
RouterOS for ARM and MIPS32, and drivers of iOS. A test gives the binaries
before and after each fix to all four tools, but the kernelcache of iOS, which
Ghidra reads for hours. A report shows the fix at the first row whose function
of the earlier binary starts where the function that the fix edits starts.
radiff2 runs with `anal.hasnext=true`, as for a raw kernel. With `-A` alone,
it finds one fixed function of the stripped executables.

| Tool | Fixes found | Fix on row 1 | Fix in the first 10 rows | Rows |
|------|-------------|--------------|--------------------------|------|
| hereticus | 52<!-- from truth_cves_rivals: all hereticus / found --> | 24<!-- from truth_cves_rivals: all hereticus / first --> | 51<!-- from truth_cves_rivals: all hereticus / top10 --> | 1585<!-- from truth_cves_rivals: all hereticus / rows --> |
| radiff2 | 20<!-- from truth_cves_rivals: all radare2 / found --> | 1<!-- from truth_cves_rivals: all radare2 / first --> | 4<!-- from truth_cves_rivals: all radare2 / top10 --> | 15471<!-- from truth_cves_rivals: all radare2 / rows --> |
| Ghidra | 35<!-- from truth_cves_rivals: all ghidra / found --> | 4<!-- from truth_cves_rivals: all ghidra / first --> | 12<!-- from truth_cves_rivals: all ghidra / top10 --> | 5353<!-- from truth_cves_rivals: all ghidra / rows --> |
| BinDiff | 25<!-- from truth_cves_rivals: all bindiff / found --> | 3<!-- from truth_cves_rivals: all bindiff / first --> | 17<!-- from truth_cves_rivals: all bindiff / top10 --> | 1362<!-- from truth_cves_rivals: all bindiff / rows --> |

radiff2 reads no kext of iOS, and finds few functions of a stripped
executable. Ghidra misses the fix in each kext of iOS. It also misses the fix
of CVE-2026-30874 in procd on each architecture but AArch64, and that of
CVE-2026-102338 in uhttpd for MIPS16e. BinDiff also misses the fix in each
kext of iOS, and BinExport throws, or `bindiff` stops, on most MIPS builds, as
on the backports. BinDiff shows two fixes earlier than `hereticus` does. It
shows the fix of CVE-2025-62526 in ubusd for AArch64 on row
3<!-- from truth_cves_rivals: CVE-2025-62526 ubusd AArch64 / rank:bindiff -->,
and `hereticus` shows it on row
5<!-- from truth_cves_rivals: CVE-2025-62526 ubusd AArch64 / rank:hereticus -->.
It shows the fix of CVE-2026-35336 in `libmbedcrypto` for AArch64 on row
5<!-- from truth_cves_rivals: CVE-2026-35336 libmbedcrypto AArch64 / rank:bindiff -->,
and `hereticus` shows it on row
9<!-- from truth_cves_rivals: CVE-2026-35336 libmbedcrypto AArch64 / rank:hereticus -->.
radiff2 and Ghidra show no fix earlier than `hereticus`. On the `btest` server
of RouterOS for ARM, the fix of CVE-2026-67277 is on row
1<!-- from truth_cves_rivals: CVE-2026-67277 RouterOS btest ARM / rank:hereticus -->
for `hereticus`. radiff2 shows no changed function at all, and Ghidra shows
the fix on row
4<!-- from truth_cves_rivals: CVE-2026-67277 RouterOS btest ARM / rank:ghidra -->.

## The view of one fix

The tables count rows. After a reader finds the row of the fix, the reader
opens the function to see what changed. The screenshots below are the
first screen that each tool shows for three of the published fixes.
`hereticus --view hil --diff` and `radiff2 -A -m a -g` run in a terminal
of 1600 by 1000 pixels, in `less`. Ghidra shows its function comparison
window on the Decompiler View tab, which Version Tracking also shows for a
match. BinDiff shows the flow graphs of the pair in its window. Each tool
gets the pair that `hereticus` makes, also where the tool itself pairs the
function with another one, or with none. `just rival-views` records the
screenshots again.

### CVE-2025-62526 in ubusd for AArch64

The fix adds a check after `strlen`, so that an empty pattern returns
before it writes. `hereticus` shows the new check, `if (ret.32 <= 0)`,
directly after the call to `strlen`.

![hereticus on the ubusd fix](./images/rivals/ubusd-hereticus.png)

Ghidra Version Tracking pairs this function with none, so its report shows
one function as gone and one as new. With the pair, the decompiler marks
the new `if (0 < iVar3)`.

![Ghidra on the ubusd fix](./images/rivals/ubusd-ghidra.png)

BinDiff pairs the two functions. Its graphs mark the changed blocks in
yellow, a removed block in red and a new block in gray. To read the
instructions of a block, a reader zooms in on it.

![BinDiff on the ubusd fix](./images/rivals/ubusd-bindiff.png)

radiff2 marks each instruction whose address or offset moved, as
`add x1, x1, 0x7c6` to `add x1, x1, 0xb5f`. The first screen holds only such
lines, and not the new check.

![radiff2 on the ubusd fix](./images/rivals/ubusd-radiff2.png)

### CVE-2025-14282 in dropbear for AArch64

The fix moves the drop of the privileges of root into this function, so
that the server drops them when the user logs in. `hereticus` shows the
new calls to `setgid`, `initgroups`, `setresgid` and `setuid`, with their
error strings.

![hereticus on the dropbear fix](./images/rivals/dropbear-hereticus.png)

Ghidra Version Tracking pairs this function with none. With the pair, the
decompiler marks the same calls.

![Ghidra on the dropbear fix](./images/rivals/dropbear-ghidra.png)

BinDiff pairs the two functions. The new function has more blocks than
the old one, and the graphs show them at a size where the instructions
cannot be read.

![BinDiff on the dropbear fix](./images/rivals/dropbear-bindiff.png)

`radiff2 -g` shows only the function before the fix, with no line marked
as added or removed.

![radiff2 on the dropbear fix](./images/rivals/dropbear-radiff2.png)

### CVE-2026-67277 in the btest server of RouterOS for ARM

The fix adds two checks to the handler of a bandwidth-test connection.
`hereticus` shows the two new tests of a byte,
`if ((load.8 [r5 + 0x5]) == 0)` and `if ((load.8 [r5 + 0x6]) == 0)`, and
the new `close(r6)`.

![hereticus on the btest fix](./images/rivals/btest-hereticus.png)

Ghidra Version Tracking gives this pair a score of 1, the highest. The
first screen of the decompiler marks two parameters, and not the new
checks.

![Ghidra on the btest fix](./images/rivals/btest-ghidra.png)

BinDiff marks the new blocks in gray.

![BinDiff on the btest fix](./images/rivals/btest-bindiff.png)

radiff2 marks each instruction of the first blocks as removed and added
again, also where only a register or the target of a branch changed.

![radiff2 on the btest fix](./images/rivals/btest-radiff2.png)

## Deeper settings

The table above runs each other tool with its default settings. The tests also
run each one with its deepest analysis. radiff2 runs as `radiff2 -AA -C`,
which runs `aaaa`. Ghidra runs with three more correlators after Auto Version
Tracking. These are BSim Function Matching, Exact Function Mnemonics and
Combined Function and Data Reference. The Version Tracking window has them,
but Auto Version Tracking does not run them. Of the matches that they make,
the test accepts the best match of each function that is not in a pair yet. A
person does the same in that window. `hereticus` runs with no options, as
before.

| Tool | Fixes found | Fix on row 1 | Rows | Rows the fix did not touch |
|------|-------------|--------------|------|----------------------------|
| hereticus | 64<!-- from rivals_radare2_deeper: hereticus / found --> | 38<!-- from rivals_radare2_deeper: hereticus / first --> | 138<!-- from rivals_radare2_deeper: hereticus / rows --> | 0<!-- from rivals_radare2_deeper: hereticus / extras --> |
| radiff2 `-AA` | 58<!-- from rivals_radare2_deeper: radare2-deeper / found --> | 17<!-- from rivals_radare2_deeper: radare2-deeper / first --> | 7532<!-- from rivals_radare2_deeper: radare2-deeper / rows --> | 7313<!-- from rivals_radare2_deeper: radare2-deeper / extras --> |
| Ghidra, more correlators | 60<!-- from truth_ghidra_deeper: ghidra-deeper / found --> | 8<!-- from truth_ghidra_deeper: ghidra-deeper / first --> | 2596<!-- from truth_ghidra_deeper: ghidra-deeper / rows --> | 2454<!-- from truth_ghidra_deeper: ghidra-deeper / extras --> |

With `-AA`, radiff2 finds more fixes, but it shows more rows that the fix did
not touch, and it shows fewer fixes on row 1. With more correlators, Ghidra
pairs more functions, so fewer rows show a function as gone and new. On each
build of Lua that clang made at `-O2`, Ghidra shows the fix one or two rows
earlier than `hereticus` does. For ARM, Ghidra shows it on row
3<!-- from truth_ghidra_deeper: lua-arm-O2 / rank:ghidra-deeper -->, and
`hereticus` on row
4<!-- from truth_ghidra_deeper: lua-arm-O2 / rank:hereticus -->. The fix edits
`luaZ_fill` and `luaZ_init`, and `luaZ_read` changes with it. A reference
correlator gives the pair of `luaZ_read` a score of 1, so Ghidra lists it
last. `hereticus` lists `luaZ_read` before `luaZ_init`, as more of its code
changed. radiff2 with `-AA` also shows the fix earlier on Lua for 64-bit
PowerPC, as it scores `luaZ_init` 0. The tests of these setups thus check only
the fixes found and the rows that the fix did not touch.

## Libraries with no names

A shared library keeps a symbol for each function that it exports, with the
name and the start of the function. `fixtures/rivals/unname.py` writes a copy
of each stripped library with no symbol that the library defines, as for a
library or a program that exports nothing. A relocation that stored the
address of such a symbol stores the same address with no symbol. A linker does
the same for a symbol that it does not export. All four tools read these
copies with their default settings.

| Tool | Fixes found | Fix on row 1 | Rows | Rows the fix did not touch |
|------|-------------|--------------|------|----------------------------|
| hereticus | 64<!-- from rivals_radare2_unnamed: hereticus / found --> | 38<!-- from rivals_radare2_unnamed: hereticus / first --> | 145<!-- from rivals_radare2_unnamed: hereticus / rows --> | 7<!-- from rivals_radare2_unnamed: hereticus / extras --> |
| radiff2 | 0<!-- from rivals_radare2_unnamed: radare2-unnamed / found --> | 0<!-- from rivals_radare2_unnamed: radare2-unnamed / first --> | 137<!-- from rivals_radare2_unnamed: radare2-unnamed / rows --> | 130<!-- from rivals_radare2_unnamed: radare2-unnamed / extras --> |
| Ghidra | 47<!-- from truth_ghidra_unnamed: ghidra-unnamed / found --> | 6<!-- from truth_ghidra_unnamed: ghidra-unnamed / first --> | 3025<!-- from truth_ghidra_unnamed: ghidra-unnamed / rows --> | 2829<!-- from truth_ghidra_unnamed: ghidra-unnamed / extras --> |
| BinDiff | 41<!-- from truth_bindiff_unnamed: bindiff-unnamed / found --> | 11<!-- from truth_bindiff_unnamed: bindiff-unnamed / first --> | 281<!-- from truth_bindiff_unnamed: bindiff-unnamed / rows --> | 180<!-- from truth_bindiff_unnamed: bindiff-unnamed / extras --> |

`hereticus` finds each fix, and shows as many on row 1 as with the names. On
tinyxml2 for x86-64, it shows
6<!-- from rivals_radare2_unnamed: tinyxml2-x86_64-O2 / extras:hereticus -->
rows that the fix did not touch: PLT stubs, which show as gone and as new.
`unname.py` keeps the stubs of the functions that the library exported, which
a linker does not write for a library that exports nothing. With no symbols,
`radiff2 -C` lists the function at the entry point, one or two other functions
of a pair, or none. The analysis of `aaa` finds many more. Ghidra finds fewer
fixes than with the names, as the Exact Symbol Name correlator pairs no
function. On the tinyxml2 build for AArch64 at `-O2`, it shows
54<!-- from truth_ghidra_unnamed: tinyxml2-aarch64-O2 / rows:ghidra-unnamed -->
rows, and `hereticus` shows
1<!-- from truth_ghidra_unnamed: tinyxml2-aarch64-O2 / rows:hereticus -->.
BinDiff shows fewer rows that the fix did not touch than Ghidra, but it finds
fewer fixes than with the names. With no names it also stops on three builds
of zlib for MIPS that it reads with the names.

This test found two errors in `hereticus`. With no symbols, it read the code
of an ARM library as A32 code, also where the code was Thumb-2. It now reads
bit 0 of the addresses of functions that the relocations store. It also took a
PLT stub with no name for the function that it calls. Where the stubs moved,
each caller thus read as changed, and tinyxml2 for x86 showed dozens of rows
that the fix did not touch. A stub whose slot a relocation fills with the
address of a function now stands for that function.

## Pairs built two ways

A vendor can build the next release with another compiler, or at another
level of optimization. Then most functions change, not only those of the
fix. `fixtures/rivals/crossed-builds.txt` lists such pairs of the
backports: clang at `-O2` before the fix and GCC at `-O2` after it, or
`-Os` before and `-O3` after. All four tools read them with their default
settings.

| Tool | Fixes found | Fix on row 1 | Rows | Rows the fix did not touch |
|------|-------------|--------------|------|----------------------------|
| hereticus | 28<!-- from rivals_radare2_crossed: hereticus / found --> | 7<!-- from rivals_radare2_crossed: hereticus / first --> | 7024<!-- from rivals_radare2_crossed: hereticus / rows --> | 6943<!-- from rivals_radare2_crossed: hereticus / extras --> |
| radiff2 | 16<!-- from rivals_radare2_crossed: radare2-crossed / found --> | 0<!-- from rivals_radare2_crossed: radare2-crossed / first --> | 5227<!-- from rivals_radare2_crossed: radare2-crossed / rows --> | 5185<!-- from rivals_radare2_crossed: radare2-crossed / extras --> |
| Ghidra | 28<!-- from truth_ghidra_crossed: ghidra-crossed / found --> | 0<!-- from truth_ghidra_crossed: ghidra-crossed / first --> | 8009<!-- from truth_ghidra_crossed: ghidra-crossed / rows --> | 7873<!-- from truth_ghidra_crossed: ghidra-crossed / extras --> |
| BinDiff | 20<!-- from truth_bindiff_crossed: bindiff-crossed / found --> | 0<!-- from truth_bindiff_crossed: bindiff-crossed / first --> | 4614<!-- from truth_bindiff_crossed: bindiff-crossed / rows --> | 4535<!-- from truth_bindiff_crossed: bindiff-crossed / extras --> |

`hereticus` finds every fix, but a reader must read far to see a small
one. On zlib the fix is on row 1 or 2, and on Lua on row
149<!-- from rivals_radare2_crossed: lua-x86_64-Os-to-O3 / rank:hereticus --> to
391<!-- from rivals_radare2_crossed: lua-mips-O2-to-gcc-O2 / rank:hereticus -->. The Lua fix changes a few
instructions of `luaZ_fill`, and the other compiler changes many
instructions of almost every function. On the ARM pair of clang and GCC, no
order that `--sort` gives puts the fix in the first hundred rows. `hereticus` also shows more rows than
radiff2, as it pairs more functions, and each pair changed.

Ghidra gives every changed pair of tinyxml2 the same score, so it does not
rank the fix. A reader reads the fix on row
91<!-- from truth_ghidra_crossed: tinyxml2-arm-Os-to-O3 / rank:ghidra-crossed -->
to
127<!-- from truth_ghidra_crossed: tinyxml2-mips-O2-to-gcc-O2 / rank:ghidra-crossed -->,
and `hereticus` shows it on row 2 to
31<!-- from truth_ghidra_crossed: tinyxml2-x86_64-O2-to-gcc-O2 / rank:hereticus -->.
BinDiff ranks the fix of Lua better than `hereticus` does. On the x86-64 pair
of clang and GCC, BinDiff shows it on row
248<!-- from truth_bindiff_crossed: lua-x86_64-O2-to-gcc-O2 / rank:bindiff-crossed -->,
and `hereticus` on row
338<!-- from truth_bindiff_crossed: lua-x86_64-O2-to-gcc-O2 / rank:hereticus -->.
BinDiff lists first the function that is least alike, and `hereticus` lists
first the function that gained the most instructions. Where the compiler
changes every function, the first is more often the fix. Ghidra shows the fix
of Lua earlier only on the MIPS pair of clang and GCC. On zlib and smallvec,
`hereticus` shows the fix earlier, but for smallvec on AArch64 at `-Os` and
`-O3`, where BinDiff shows it earlier. BinDiff shows no fix on row 1 of these
pairs. It stops on each pair for MIPS but that of zlib at `-Os` and `-O3`, and
on both pairs of tinyxml2 for x86-64.

## Pairs in raw kernels

A kernel holds about twenty thousand functions, and a fix has no known place
in it. The tests thus check the pairs of each tool, not the row of a fix. Each
tool compares the raw kernels of OpenWrt 22.03.2 and 22.03.5 for the six
boards of `tests/openwrt.rs`. Two of them are ARM and four are MIPS. This is a
point release, which keeps the kernel. It also compares the two kernel
upgrades, 21.02.7 to 22.03.2 and 22.03.5 to 23.05.5, on the first three
boards, where the kernel changes series. The symbols of each build say which
function starts where. A pair is **judged** if a symbol starts at each of its
two starts. It is **right** if the two symbols have the same name and come
from source files that correspond. All other judged pairs are wrong.

| Releases | Tool | Pairs | Judged | Right | Wrong | Share wrong |
|----------|------|-------|--------|-------|-------|-------------|
| 22.03.2/22.03.5 | hereticus | 147952<!-- from truth_kernel_rivals: 22.03.2/22.03.5 hereticus / pairs --> | 145546<!-- from truth_kernel_rivals: 22.03.2/22.03.5 hereticus / judged --> | 145330<!-- from truth_kernel_rivals: 22.03.2/22.03.5 hereticus / right --> | 216<!-- from truth_kernel_rivals: 22.03.2/22.03.5 hereticus / wrong --> | 0.15%<!-- from truth_kernel_rivals: 22.03.2/22.03.5 hereticus / wrong% --> |
| 22.03.2/22.03.5 | radiff2 | 17792<!-- from truth_kernel_rivals: 22.03.2/22.03.5 radare2 / pairs --> | 14138<!-- from truth_kernel_rivals: 22.03.2/22.03.5 radare2 / judged --> | 13582<!-- from truth_kernel_rivals: 22.03.2/22.03.5 radare2 / right --> | 556<!-- from truth_kernel_rivals: 22.03.2/22.03.5 radare2 / wrong --> | 3.93%<!-- from truth_kernel_rivals: 22.03.2/22.03.5 radare2 / wrong% --> |
| 22.03.2/22.03.5 | Ghidra | 93213<!-- from truth_kernel_rivals: 22.03.2/22.03.5 ghidra / pairs --> | 91134<!-- from truth_kernel_rivals: 22.03.2/22.03.5 ghidra / judged --> | 91025<!-- from truth_kernel_rivals: 22.03.2/22.03.5 ghidra / right --> | 109<!-- from truth_kernel_rivals: 22.03.2/22.03.5 ghidra / wrong --> | 0.12%<!-- from truth_kernel_rivals: 22.03.2/22.03.5 ghidra / wrong% --> |
| 21.02.7/22.03.2 | hereticus | 61780<!-- from truth_kernel_rivals: 21.02.7/22.03.2 hereticus / pairs --> | 60904<!-- from truth_kernel_rivals: 21.02.7/22.03.2 hereticus / judged --> | 58930<!-- from truth_kernel_rivals: 21.02.7/22.03.2 hereticus / right --> | 1974<!-- from truth_kernel_rivals: 21.02.7/22.03.2 hereticus / wrong --> | 3.24%<!-- from truth_kernel_rivals: 21.02.7/22.03.2 hereticus / wrong% --> |
| 21.02.7/22.03.2 | radiff2 | 11003<!-- from truth_kernel_rivals: 21.02.7/22.03.2 radare2 / pairs --> | 2071<!-- from truth_kernel_rivals: 21.02.7/22.03.2 radare2 / judged --> | 1537<!-- from truth_kernel_rivals: 21.02.7/22.03.2 radare2 / right --> | 534<!-- from truth_kernel_rivals: 21.02.7/22.03.2 radare2 / wrong --> | 25.78%<!-- from truth_kernel_rivals: 21.02.7/22.03.2 radare2 / wrong% --> |
| 21.02.7/22.03.2 | Ghidra | 10740<!-- from truth_kernel_rivals: 21.02.7/22.03.2 ghidra / pairs --> | 10402<!-- from truth_kernel_rivals: 21.02.7/22.03.2 ghidra / judged --> | 9920<!-- from truth_kernel_rivals: 21.02.7/22.03.2 ghidra / right --> | 482<!-- from truth_kernel_rivals: 21.02.7/22.03.2 ghidra / wrong --> | 4.63%<!-- from truth_kernel_rivals: 21.02.7/22.03.2 ghidra / wrong% --> |
| 22.03.5/23.05.5 | hereticus | 68767<!-- from truth_kernel_rivals: 22.03.5/23.05.5 hereticus / pairs --> | 67887<!-- from truth_kernel_rivals: 22.03.5/23.05.5 hereticus / judged --> | 66320<!-- from truth_kernel_rivals: 22.03.5/23.05.5 hereticus / right --> | 1567<!-- from truth_kernel_rivals: 22.03.5/23.05.5 hereticus / wrong --> | 2.31%<!-- from truth_kernel_rivals: 22.03.5/23.05.5 hereticus / wrong% --> |
| 22.03.5/23.05.5 | radiff2 | 10013<!-- from truth_kernel_rivals: 22.03.5/23.05.5 radare2 / pairs --> | 3846<!-- from truth_kernel_rivals: 22.03.5/23.05.5 radare2 / judged --> | 3234<!-- from truth_kernel_rivals: 22.03.5/23.05.5 radare2 / right --> | 612<!-- from truth_kernel_rivals: 22.03.5/23.05.5 radare2 / wrong --> | 15.91%<!-- from truth_kernel_rivals: 22.03.5/23.05.5 radare2 / wrong% --> |
| 22.03.5/23.05.5 | Ghidra | 27087<!-- from truth_kernel_rivals: 22.03.5/23.05.5 ghidra / pairs --> | 26468<!-- from truth_kernel_rivals: 22.03.5/23.05.5 ghidra / judged --> | 25974<!-- from truth_kernel_rivals: 22.03.5/23.05.5 ghidra / right --> | 494<!-- from truth_kernel_rivals: 22.03.5/23.05.5 ghidra / wrong --> | 1.87%<!-- from truth_kernel_rivals: 22.03.5/23.05.5 ghidra / wrong% --> |

<!-- code from
"hereticus" { data: <<truth_kernel_rivals: 22.03.2/22.03.5 hereticus / wrong%>>, <<truth_kernel_rivals: 21.02.7/22.03.2 hereticus / wrong%>>, <<truth_kernel_rivals: 22.03.5/23.05.5 hereticus / wrong%>>;
"radiff2" { data: <<truth_kernel_rivals: 22.03.2/22.03.5 radare2 / wrong%>>, <<truth_kernel_rivals: 21.02.7/22.03.2 radare2 / wrong%>>, <<truth_kernel_rivals: 22.03.5/23.05.5 radare2 / wrong%>>;
"Ghidra" { data: <<truth_kernel_rivals: 22.03.2/22.03.5 ghidra / wrong%>>, <<truth_kernel_rivals: 21.02.7/22.03.2 ghidra / wrong%>>, <<truth_kernel_rivals: 22.03.5/23.05.5 ghidra / wrong%>>;
-->
```lini
|chart| "Wrong pairs in raw kernels (% of the judged pairs)" {
  width: 720; height: 280; categories: "22.03.2 to 22.03.5", "21.02.7 to 22.03.2", "22.03.5 to 23.05.5";
} [
  |axis| { side: left; unit: "%"; }
  |bars| "hereticus" { data: 0.15, 3.24, 2.31; fill: --rose-deep; stroke: none; }
  |bars| "radiff2" { data: 3.93, 25.78, 15.91; fill: --teal-deep; stroke: none; }
  |bars| "Ghidra" { data: 0.12, 4.63, 1.87; fill: --orange-deep; stroke: none; }
]
```

`hereticus` makes the most right pairs on each pair of releases. Ghidra makes
fewer pairs. On the point release and on the upgrade to 23.05.5, a smaller
part of them is wrong. On that upgrade,
1.87%<!-- from truth_kernel_rivals: 22.03.5/23.05.5 ghidra / wrong% --> of the
pairs of Ghidra are wrong, and
2.31%<!-- from truth_kernel_rivals: 22.03.5/23.05.5 hereticus / wrong% --> of
those of `hereticus`. On the upgrade from 21.02.7, the parts are
4.63%<!-- from truth_kernel_rivals: 21.02.7/22.03.2 ghidra / wrong% --> and
3.24%<!-- from truth_kernel_rivals: 21.02.7/22.03.2 hereticus / wrong% -->.
The rule calls a function that a release renamed wrong for each tool, and an
upgrade renames many. `tests/truth_kernels.rs` judges the pairs of `hereticus`
with more care, and it finds such renamed functions. Ghidra does not pair a
large kernel the same way on each run: two runs of the point release gave a
few other counts. The snapshot locks one run.

radiff2 cannot read a raw image at its load address. The test thus gives it
each kernel in an ELF file with one segment at that address. With `-A` or
`-AA`, radiff2 reads such a kernel as one function, and shows two rows. So the
test runs it as `radiff2 -A -e anal.hasnext=true -C`, which reads on after the
end of each function. Ghidra reads each raw kernel as in [Functions in a raw
kernel](#functions-in-a-raw-kernel), and Auto Version Tracking pairs the
functions.

## Where `hereticus` does worse

The tests above find these weak points of `hereticus`:

- **More wrong pairs in a kernel of a point release.** `hereticus` makes
  216<!-- from truth_kernel_rivals: 22.03.2/22.03.5 hereticus / wrong -->
  wrong pairs in the kernels, and Ghidra
  109<!-- from truth_kernel_rivals: 22.03.2/22.03.5 ghidra / wrong -->. Of the
  functions that `hereticus` pairs wrong, Ghidra pairs
  7<!-- from truth_kernel_rivals: 22.03.2/22.03.5 / ghidra-right --> right and
  31<!-- from truth_kernel_rivals: 22.03.2/22.03.5 / ghidra-wrong --> wrong,
  and leaves
  178<!-- from truth_kernel_rivals: 22.03.2/22.03.5 / ghidra-unpaired --> with
  no judged pair. On the upgrade to 23.05.5, Ghidra pairs
  31<!-- from truth_kernel_rivals: 22.03.5/23.05.5 / ghidra-right --> of the
  functions that `hereticus` pairs wrong right. Of those that Ghidra leaves,
  many are small functions whose code is almost the same. Examples are
  `memory_high_show` and `swap_high_show`, or the `show` functions of the
  regulator class. `hereticus` pairs such a function with one of them, and
  Ghidra with none. Others are functions of `io_uring` that a backport in
  22.03.5 renamed or moved. Where `hereticus` shows a wrong pair, a reader of
  Ghidra sees one function gone and one new.
- **A lower rank for some fixes.** In
  2<!-- from truth_ubuntu_rivals: ghidra / rival-earlier --> of the Ubuntu
  updates, Ghidra shows the fix earlier than `hereticus`, and BinDiff in
  4<!-- from truth_ubuntu_rivals: bindiff / rival-earlier -->. `hereticus`
  puts the function that gained the most instructions first, and BinDiff and
  Ghidra the function that they score least alike. A fix of one instruction
  thus sinks below functions with larger changes that the fix did not make. In
  the update of libxml2 for arm64 to 2.9.13+dfsg-1ubuntu0.10, `hereticus`
  shows the fix on row
  7<!-- from truth_ubuntu_rivals: libxml2-arm64-2.9.13+dfsg-1ubuntu0.9-2.9.13+dfsg-1ubuntu0.10 / rank:hereticus -->,
  and Ghidra on row
  4<!-- from truth_ubuntu_rivals: libxml2-arm64-2.9.13+dfsg-1ubuntu0.9-2.9.13+dfsg-1ubuntu0.10 / rank:ghidra -->.
  With more correlators, Ghidra also shows the fix of Lua earlier on each
  build by clang at `-O2`, as [Deeper settings](#deeper-settings) says.
  BinDiff does so with its default settings.
- **Changes that the IL view hides.** The rank counts the normalized
  instructions that a function gained, and the IL view folds more of what a
  rebuild changes. An example is the update of zlib for armhf to
  1:1.2.11.dfsg-2ubuntu9. The fix did not edit `inflateBack`, but it gained 43
  normalized instructions and lost 39, and so came first. The IL view shows no
  changed line in it. The fix is on row
  2<!-- from truth_ubuntu_rivals: zlib1g-armhf-1:1.2.11.dfsg-2ubuntu7-1:1.2.11.dfsg-2ubuntu9 / rank:hereticus -->,
  and radiff2 and BinDiff show it on row
  1<!-- from truth_ubuntu_rivals: zlib1g-armhf-1:1.2.11.dfsg-2ubuntu7-1:1.2.11.dfsg-2ubuntu9 / rank:bindiff -->.
- **Pairs built two ways.** Where another compiler built the next release,
  BinDiff shows the fix of Lua earlier than `hereticus` does. The fix of Lua
  is then far down the report of each tool, as [Pairs built two
  ways](#pairs-built-two-ways) says.

## Time

`just rival-times` shows how long each tool takes on each pair of the
backports, of the published fixes and of the Ubuntu updates. On the small
libraries of the backports, `hereticus` and radiff2 each take less than a
second. Ghidra takes much longer, as it analyses each program and then tracks
the versions. The time of BinDiff includes the analysis of Ghidra and the
export. The tests check only that `hereticus` takes less time than Ghidra and
BinDiff in all, on each of the three sets. The other tools ran four published
fixes or updates at once. A time depends on the machine. The chart gives the
times of one run on an AMD Ryzen 7 9800X3D with 16 threads.

```lini
|chart| "Time on all the pairs of a set (seconds, log scale)" {
  width: 720; height: 300; categories: "Backports", "Published fixes", "Ubuntu updates";
} [
  |axis| { side: left; scale: log; range: 1 100000; }
  |bars| "hereticus" { data: 2.5, 5.6, 96; fill: --rose-deep; stroke: none; }
  |bars| "radiff2" { data: 13.2, 49.9, 419; fill: --teal-deep; stroke: none; }
  |bars| "Ghidra" { data: 1321, 1224, 9590; fill: --orange-deep; stroke: none; }
  |bars| "BinDiff" { data: 1292, 1293, 16140; fill: --sky-deep; stroke: none; }
]
```

## Functions in a raw kernel

Before a tool can compare functions, it must find them. A test counts the
functions that `hereticus` and Ghidra find in one raw OpenWrt kernel. It is
22.03.2 for the GL.iNet GL-MT300N v2, MIPS32 little-endian, with no symbols
and no sections. The symbols of its build say where each of its
20988<!-- from truth_function_starts: hereticus / symbols --> functions really
starts.

| Tool | Starts found | Real | Not real |
|------|--------------|------|----------|
| hereticus | 20981<!-- from truth_function_starts: hereticus / found --> | 20446<!-- from truth_function_starts: hereticus / real --> | 535<!-- from truth_function_starts: hereticus / not real --> |
| Ghidra, default | 13803<!-- from truth_function_starts: ghidra default / found --> | 13213<!-- from truth_function_starts: ghidra default / real --> | 591<!-- from truth_function_starts: ghidra default / not real --> |
| Ghidra, Aggressive Instruction Finder | 14146<!-- from truth_function_starts: ghidra aggressive / found --> | 13548<!-- from truth_function_starts: ghidra aggressive / real --> | 599<!-- from truth_function_starts: ghidra aggressive / not real --> |

Ghidra finds a function when code calls it, or when its first bytes look
like the start of a function. Of the real functions that Ghidra finds,
77%<!-- from truth_function_starts: ghidra default finds / jal% --> have a direct call. Of the
7249<!-- from truth_function_starts: only hereticus finds / count --> real functions that only `hereticus`
finds, 4%<!-- from truth_function_starts: only hereticus finds / jal% --> have a direct call, and the
address of 77%<!-- from truth_function_starts: only hereticus finds / word% --> is in a data word. These
functions are callbacks: system calls, `file_operations`, `net_device_ops`,
sysfs handlers. The kernel calls them through tables of pointers. A raw
image does not show where those tables are, and Ghidra does not read data
words as pointers unless it is told to. The Aggressive Instruction Finder
does not follow them either.

Ghidra does this on purpose. It is made for a person who reads the
result, and code that it reads from data by mistake is hard to remove. So it
adds only the functions it is sure of, and a person adds the rest. A script
that reads the data words as pointers can close much of the gap. With an
ELF file and its symbols, Ghidra finds every function. This test reads one
kernel for one architecture, and it counts only where functions start, not
how well each tool pairs them.

## Functions in garbled Go

Go malware is obfuscated, mostly with `garble`, so every Go fixture is built
so too: `shfmt` for seven architectures. `garble` strips the symbols,
scrambles the names, and hides the function table of Go behind a magic number
of its own. Ghidra's Go analyzer thus reads nothing, and Ghidra reads the code
alone. `hereticus` knows the table by its layout and does not check the magic
number, so it reads the list of functions. A test counts the real function
starts that each tool finds. The answer is the same table, so the test shows
that `hereticus` reads it correctly, and not how well it reads code alone. The
functions that it misses are marks of the Go linker that hold no code.

| Build | hereticus finds | hereticus misses | Ghidra finds | Ghidra misses |
|---|---|---|---|---|
| x86-64 | 3633<!-- from go_garbled: amd64 hereticus / real --> | 2<!-- from go_garbled: amd64 hereticus / missed --> | 2429<!-- from go_garbled: amd64 ghidra / real --> | 1206<!-- from go_garbled: amd64 ghidra / missed --> |
| i386 | 3677<!-- from go_garbled: 386 hereticus / real --> | 2<!-- from go_garbled: 386 hereticus / missed --> | 2542<!-- from go_garbled: 386 ghidra / real --> | 1137<!-- from go_garbled: 386 ghidra / missed --> |
| AArch64 | 3592<!-- from go_garbled: arm64 hereticus / real --> | 2<!-- from go_garbled: arm64 hereticus / missed --> | 2373<!-- from go_garbled: arm64 ghidra / real --> | 1221<!-- from go_garbled: arm64 ghidra / missed --> |
| ARMv7 | 3670<!-- from go_garbled: arm-7 hereticus / real --> | 2<!-- from go_garbled: arm-7 hereticus / missed --> | 2509<!-- from go_garbled: arm-7 ghidra / real --> | 1163<!-- from go_garbled: arm-7 ghidra / missed --> |
| ARMv5 | 3701<!-- from go_garbled: arm-5 hereticus / real --> | 2<!-- from go_garbled: arm-5 hereticus / missed --> | 2523<!-- from go_garbled: arm-5 ghidra / real --> | 1180<!-- from go_garbled: arm-5 ghidra / missed --> |
| MIPS32 big-endian | 3578<!-- from go_garbled: mips-softfloat hereticus / real --> | 1<!-- from go_garbled: mips-softfloat hereticus / missed --> | 2380<!-- from go_garbled: mips-softfloat ghidra / real --> | 1199<!-- from go_garbled: mips-softfloat ghidra / missed --> |
| MIPS32 little-endian | 3578<!-- from go_garbled: mipsle-softfloat hereticus / real --> | 1<!-- from go_garbled: mipsle-softfloat hereticus / missed --> | 1517<!-- from go_garbled: mipsle-softfloat ghidra / real --> | 2062<!-- from go_garbled: mipsle-softfloat ghidra / missed --> |

The same test compares shfmt 3.11.0 with 3.12.0, both garbled, as two releases
of one piece of malware. `garble` names each function anew in each release, so
the pairs come from the code alone. `garble reverse` gives back the names that
judge them. radiff2 and Ghidra pair the same builds, and the same names judge
each of their pairs. A pair is unproven where `garble reverse` names one of
its functions in one release only.

| Tool | Pairs | Right | Unproven | Wrong |
|------|-------|-------|----------|-------|
| hereticus | 25431<!-- from truth_go_rivals: all hereticus / pairs --> | 25395<!-- from truth_go_rivals: all hereticus / right --> | 28<!-- from truth_go_rivals: all hereticus / unproven --> | 8<!-- from truth_go_rivals: all hereticus / wrong --> |
| radiff2 | 3815<!-- from truth_go_rivals: all radare2 / pairs --> | 3814<!-- from truth_go_rivals: all radare2 / right --> | 1<!-- from truth_go_rivals: all radare2 / unproven --> | 0<!-- from truth_go_rivals: all radare2 / wrong --> |
| Ghidra | 15560<!-- from truth_go_rivals: all ghidra / pairs --> | 15546<!-- from truth_go_rivals: all ghidra / right --> | 13<!-- from truth_go_rivals: all ghidra / unproven --> | 1<!-- from truth_go_rivals: all ghidra / wrong --> |

`hereticus` makes the most right pairs, and Ghidra the fewest wrong ones. The
wrong pairs of `hereticus` join functions with almost the same code, as
`unix.mmap` and `unix.mremap`, or two `deferwrap` closures of one method.
Ghidra leaves most of them unpaired. radiff2 reads these builds as it reads a
raw kernel. With `-A` alone it shows one row, so the test runs it with
`anal.hasnext=true`.

Ghidra loads the little-endian MIPS build as 64-bit MIPS32r6, which the ELF
header does not say, and so finds the fewest there. On a build that `garble`
did not touch, Ghidra 12 reads the function table of Go for x86-64 and
AArch64. It finds almost every function there.

## How accurate these numbers are

The entry "The other tools in more setups, and on kernels" of
[`RESEARCH.md`](https://github.com/wc0x2b/hereticus/blob/master/RESEARCH.md)
records how these comparisons were made, and what they found. The
numbers are correct for these pairs and these settings. They do not
show that one tool is better than another in general. Know these limits:

- **The sets are samples.** Each backport is a small library with one
  small fix. The Ubuntu updates are of the C libraries of one release of
  Ubuntu, and most of the published fixes are in OpenWrt and in iOS.
  Other binaries, or other compilers and settings, can give a different
  result.
- **The upgrades are of three boards.** Ghidra takes about a quarter of an
  hour for each pair of kernels. The tests thus compare the upgrades only on
  the first three boards of `tests/openwrt.rs`.
- **The other tools run with few settings.** The tests run each with its
  default settings and with its deepest analysis. Other options, or a
  person who reads the results, can make radiff2 or Ghidra do better.
- **BinDiff reads the exports of Ghidra.** Many users of BinDiff export
  from IDA, which finds other functions with another exporter. BinExport
  has no release for Ghidra 12.2, so the tests build it from the source of
  one commit.
- **The rules that score the other tools are ours.** Ghidra does not mark
  a pair as changed, so the tests use the rule of its own script. radiff2
  gives no clear label for a change, so the tests count a row below a
  similarity of 1 as changed. Other rules give other numbers.
- **The scores favour what `hereticus` is made for.** The tests count the rows
  that a reader must read to find a fix. Ghidra Version Tracking is made to
  carry names and comments from one version to the next. It is not made to
  rank changes, so this score is not its aim.
- **`hereticus` was developed with these pairs.** Its tests use the same
  backports, so its rules can fit these pairs better than other binaries.
- **The libraries with no names are made from libraries with names.**
  `unname.py` removes the symbols of a library after the link. A program
  built to export nothing can have other code, as the compiler can inline
  or remove a function that no other file can call.
- **Times depend on the machine.** The other tools ran alone, and
  `hereticus` ran while other tests ran.

## Run the tests

```
just rivals         # run radiff2 on the pairs, in each setup
just quick-test     # compare with radiff2, in rivals_radare2*.rs
just rivals-ghidra  # run Ghidra on the pairs, in each setup
just rivals-bindiff # run BinDiff on the pairs, on the exports of Ghidra
just test           # compare with Ghidra and BinDiff too, in truth_ghidra*.rs and truth_bindiff*.rs
just rivals-kernel  # let Ghidra find the functions of one raw kernel
just rivals-kernel-pairs  # let radiff2 and Ghidra pair the raw kernels
just rivals-ubuntu  # run radiff2, Ghidra and BinDiff on the Ubuntu updates
just rivals-cves    # run radiff2, Ghidra and BinDiff on the published fixes
just rival-views    # take the screenshots of the view of one fix in each tool
just rivals-go      # let Ghidra find the functions of the garbled Go builds
just rivals-go-pairs  # let radiff2 and Ghidra pair the garbled Go builds
just rival-times    # show how long each tool takes
```

The Ghidra image is large and a first run takes a long time, so only
`just test` compares with Ghidra and BinDiff. `fixtures/rivals/builds.txt` lists the
pairs. The snapshots of the two tests hold the score of each tool on each
pair.
