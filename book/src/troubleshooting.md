# Troubleshooting

## The fix is not on the first rows

- **Search the diffs.** An advisory often names a text, a format string or
  a function of the C library. Search the diff of each changed function
  for it:

  ```console
  $ hereticus --view hil --diff-all before.bin after.bin | grep -E '^sub_|[-+] .*PATH'
  ```

  See [CVE-2026-30874](./real-life-examples/cve-2026-30874.md) for this
  search on a real fix.
- **Show the hidden rows.** A fix that changes only a constant, as a
  limit from 1024 to 512, is `changed values`, and is hidden. Use
  `--show-retouched`.
- **Change the order.** `--sort rare` puts first the code that few other
  functions add. It helps where a new compiler or new flags changed many
  functions in the same way.
- **Look at the gone and new functions.** A fix can rewrite a function so
  much that no score pairs it. The list after the table names the closest
  candidate and the function in the same place.

## Almost every function changed

- **The two builds use different compilers or flags.** `hereticus` makes
  `-O1`, `-O2` and `-Os` builds alike, but not an `-O0` build and an
  optimized one. A release that changes the compiler changes much of the
  code, and the report shows that.
- **A raw image has the wrong `--arch`.** A Cortex-M image is Thumb-2, so
  give `--arch thumb2`, not `arm32`. A MIPS image is big-endian or
  little-endian: `mips32-be` or `mips32`. The 64-bit code of a
  router with a Cavium Octeon is `mips64-be`.
- **A raw image has the wrong `--base`.** A wrong base gives a report
  against the wrong addresses. See below.

## Error and warning messages

### `--raw needs --base, because a raw image does not say where it loads`

Give the load address with `--base`. Where the words of the image show
the base, the message ends with `The words that point into it show that it
loads at --base <address>, which --base auto takes`. Check that address
against the datasheet or the boot log of the device before you use it.

### `<file> may not load at <address>: ...`

The base that you gave looks wrong. The rest of the message tells why:

- `<count> words look like addresses, but none point into the image at
  this base`: the image holds a table of pointers, and no pointer fits
  this base.
- `words point at <count> strings and functions at this base, but at
  <count> at <address>`: the words of the image point at the starts of
  more texts and functions at another base.
- `<count> of <count> calls land on a function start at this base, but
  <count> do at <address>`: another base fits the calls better.

### `a raw image has no exception index, so function boundaries are recovered from the code and are approximate`

This is a note, not an error. A raw image has no symbols, so `hereticus`
finds its functions from the code. See
[Finding functions](./methods.md#finding-functions).

### `cannot read <file>: cannot parse object: ...`

The file is not an ELF, Mach-O or PE file. For a flash dump or a kernel
image, use `--raw`. For a firmware image, use `--unpack` too. See
[Raw images and firmware](./usage.md#raw-images-and-firmware).

### `<file> is a dyld shared cache. Give one of its libraries with --image. ...`

A cache holds many libraries, and `hereticus` compares one at a time. See
[Libraries in the dyld shared cache](./usage.md#libraries-in-the-dyld-shared-cache).

### `<file>.symbols is missing, so local functions have no name`

This is a note, not an error. Put the `.symbols` file of the cache beside
its main file to get the names.

### `cannot read <file>: unsupported architecture: ...`

The file is for an architecture that `hereticus` does not decode. See
[Limits](./usage.md#limits).

### `cannot read <file>: universal binary has no <slice> slice`

The file does not hold the slice that `--slice` names. Without `--slice`,
`hereticus` reads a slice that the file holds.

### `cannot read <file>: object has no executable code`

The file holds no code section or segment, as a file of data only.

### `cannot read <file>: object has code, but no function could be found in it`

The code holds nothing that starts a function. For a raw image, check
`--arch` and `--base`, and that the image holds code from its first byte.

## A function is missing

- `--functions` lists each function that `hereticus` finds in one binary.
  Check that the function is there.
- A region that looks like data, not code, is hidden. Use `--show-data`.
- In a stripped binary, a function that nothing calls and that starts with
  no prologue can join the function before it.

## Two functions are paired wrongly

The `MATCHED BY` column tells why the two paired. `tests/truth_kernels.rs`
judges the pairs of the OpenWrt kernels. There, `similar` was wrong in
1.13%<!-- from truth_kernels: Similar / wrong% --> of its pairs, and each
other reason that compares the code in fewer. `same callers` was wrong in
7.56%<!-- from truth_kernels: SameCallers / wrong% -->, `same references` in
3.14%<!-- from truth_kernels: SameReferences / wrong% --> and `same place` in
4.47%<!-- from truth_kernels: SameLayout / wrong% -->. These rest only on what
calls the two, what they point at, or where they sit. The last line of a
report counts the changed pairs that rest so, and their diffs are the ones to
read with care. A higher `--threshold` pairs fewer functions by similarity.

When a pair is wrong, please
[open an issue](https://github.com/wc0x2b/hereticus/issues) with
the two binaries, or with the commands to get them.
