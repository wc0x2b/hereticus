# hereticus
[<img alt="github" src="https://img.shields.io/badge/github-wc0x2b/hereticus-8da0cb?style=for-the-badge&labelColor=555555&logo=github" height="20">](https://github.com/wc0x2b/hereticus)
[<img alt="crates.io" src="https://img.shields.io/crates/v/hereticus-cli.svg?style=for-the-badge&color=fc8d62&logo=rust" height="20">](https://crates.io/crates/hereticus-cli)
[<img alt="build status" src="https://img.shields.io/github/actions/workflow/status/wc0x2b/hereticus/main.yml?branch=master&style=for-the-badge" height="20">](https://github.com/wc0x2b/hereticus/actions?query=branch%3Amaster)

> [!NOTE]
> Coding agents wrote much of this code.

**Binary and firmware analysis and diffing toolkit**

![hereticus reports the functions that changed between two builds of a firmware, then shows the diff of one in the terminal, as assembly, as IL and as high IL](https://raw.githubusercontent.com/wc0x2b/hereticus/master/book/src/images/demo.gif)

On one binary, `hereticus` can:

* list the functions, also when the file has no symbols or section headers
* show a function as assembly, or as an IL that is the same for each architecture
* list the calls, jumps and pointers to an address, and the calls that a function makes
* list the syscall handlers and ioctl commands of a Linux kernel that has no symbols
* unpack a firmware image, and [find the address](https://wc0x2b.github.io/hereticus/usage.html#find-the-base) that a flash dump loads at

On two versions of a binary, it lists the functions that changed and shows the
diff of each one. Functions that look like a security fix come first. The book
has [examples on published CVEs](https://wc0x2b.github.io/hereticus/real-life-examples.html).

It does not need IDA or Ghidra. There is also a [Ghidra
extension](https://wc0x2b.github.io/hereticus/ghidra.html), which adds the
functions that Ghidra missed.

## Installation
Either build from published source in crates.io.
```
$ cargo install hereticus-cli --locked
```

Or download from [github releases](https://github.com/wc0x2b/hereticus/releases).

Or run the container image:
```
$ docker run --rm -it -v "$PWD:/work" ghcr.io/wc0x2b/hereticus before.elf after.elf
```

## Example
One binary:

```console
$ hereticus --functions fw.elf                       # the functions of one binary
$ hereticus --at main --view hil fw.elf             # the code of one function, as high IL
$ hereticus --xrefs 0x1040 fw.elf                   # what refers to an address
$ hereticus --callees main fw.elf                   # the calls that a function makes
$ hereticus --find-base --raw --arch arm32 fw.bin   # where a flash dump loads
$ hereticus --syscalls vmlinux                      # the syscall handlers of a stripped kernel
$ hereticus --ioctls vmlinux                        # the ioctl commands that its drivers take
```

Two versions:

```console
$ hereticus before.elf after.elf                    # what changed
$ hereticus --all before.elf after.elf              # every function
$ hereticus --diff array_max before.elf after.elf   # the diff of one function
$ hereticus --diff-all before.elf after.elf         # the diff of every changed function
$ hereticus --view il --diff array_max a.elf b.elf  # the diff as IL statements
$ hereticus --view hil --diff array_max a.elf b.elf # the diff with each call on one line
$ hereticus --tui before.elf after.elf              # browse, sort and open diffs in the terminal
$ hereticus --save p.json before.elf after.elf      # keep the match, to open again at once
$ hereticus --tui --open p.json                     # go on where the last save stopped
$ hereticus --ignore-names before.elf after.elf     # match from the code alone
$ hereticus --format markdown before.elf after.elf  # a table to paste into a document
$ hereticus --format json before.elf after.elf      # for another tool to read
$ hereticus --format html before.elf after.elf > r.html  # a page with each diff, for a browser
$ hereticus --raw --base 0x08000000 v1.bin v2.bin   # a flash dump, no ELF header
$ hereticus --raw --base auto v1.bin v2.bin         # load each at the base it shows
$ hereticus --raw --arch mips32 --unpack stub a.bin b.bin  # the decompressor in two firmware images
```

See the [book](https://wc0x2b.github.io/hereticus/) for the output,
the limits, every option, and the crates.

## Crates
You can use the libraries to compare binaries in your own tool.

| Crate | Contents |
|---|---|
| [`hereticus-cli`](https://crates.io/crates/hereticus-cli) | The `hereticus` command and its TUI |
| [`hereticus`](https://crates.io/crates/hereticus) | Binary and firmware analysis and diffing; the crates below, as one library |
| [`hereticus-image`](https://crates.io/crates/hereticus-image) | Parse ELF, Mach-O and PE files, and raw images |
| [`hereticus-kernel`](https://crates.io/crates/hereticus-kernel) | Read the symbol and syscall tables of a Linux kernel image, and its ioctl commands |
| [`hereticus-unpack`](https://crates.io/crates/hereticus-unpack) | Unpack firmware containers and images |
| [`hereticus-recovery`](https://crates.io/crates/hereticus-recovery) | Find the functions of a stripped binary or a raw image |
| [`hereticus-il`](https://crates.io/crates/hereticus-il) | Decode and lift ARM, Thumb-2, AArch64, MIPS, MIPS16e, MIPS64, x86, PowerPC and RISC-V instructions to a small IL |
| [`hereticus-arch`](https://crates.io/crates/hereticus-arch) | The rules of each architecture that the matching and the IL read |
| [`hereticus-memory`](https://crates.io/crates/hereticus-memory) | The address space of a binary, which tells an address from a number |
| [`hereticus-callees`](https://crates.io/crates/hereticus-callees) | Name the function that each call reaches |
| [`hereticus-match`](https://crates.io/crates/hereticus-match) | Match the functions of two binaries and diff each pair |
| [`hereticus-hil`](https://crates.io/crates/hereticus-hil) | The IL and the high IL as trees of statements |
| [`hereticus-view`](https://crates.io/crates/hereticus-view) | How deep in the jumps of its function each line of the IL sits |
| [`hereticus-highlight`](https://crates.io/crates/hereticus-highlight) | Split a line of a diff into tokens to color |
| [`hereticus-project`](https://crates.io/crates/hereticus-project) | Save a comparison as a project, and open it again |

`mdbook-hereticus`, which colors the diffs of the book, is not published.

## Development
All patches/merge requests are welcome!

```
just quick-test     # about two minutes
just test           # the same, plus the slow and the `truth_*` tests
just test-research  # the measurements of RESEARCH.md, which no test runs
just fixtures       # rebuild the ELF, Mach-O, PE and garbled Go corpus
```

## License
MIT or Apache-2.0, at your option.

> "Innocence proves nothing" - Maxim of the Inquisition, Warhammer 40,000
