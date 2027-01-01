# Installation

## GitHub releases

Download a built binary from
[GitHub releases](https://github.com/wc0x2b/hereticus/releases).
Each release has these assets:

* `hereticus-<tag>-x86_64-unknown-linux-musl.tar.gz`: a static binary that
  runs on any x86-64 Linux system, with nothing else to install.
* `hereticus-<tag>-ghidra_<version>.zip`: the
  [Ghidra extension](./ghidra.md), for that Ghidra release only.

```console
$ tar xf hereticus-<tag>-x86_64-unknown-linux-musl.tar.gz
$ ./hereticus --version
```

## Container image

The image holds the static binary of the release, for x86-64 Linux. It starts
in `/work`, so mount the directory of your binaries there:

```console
$ docker run --rm -it -v "$PWD:/work" ghcr.io/wc0x2b/hereticus before.elf after.elf
```

The `latest` tag is the newest release. To stay on one release, use its
version as the tag, as `ghcr.io/wc0x2b/hereticus:0.14.0`.

The container runs as root, so a project that `--save` writes belongs to root.
To own the file yourself, add `--user "$(id -u):$(id -g)"` after `--rm`.

## From crates.io

On another system, as macOS or AArch64 Linux, build from the published
source. This needs Rust 1.90 or later, and a C compiler for the mimalloc
allocator. CI tests it only on x86-64 Linux:

```console
$ cargo install hereticus-cli --locked
```

## From the repository

To build the newest code:

```console
$ git clone https://github.com/wc0x2b/hereticus
$ cd hereticus
$ cargo install --path hereticus-cli --locked
```

The repository builds a static musl binary by default, and
`rust-toolchain.toml` installs the musl target. See
[Development](./development.md) to run the tests.

## As a library

The `hereticus` crate reads binaries and compares them, with no command
line. Each of its parts is also a crate of its own. See
[Crates](./development.md#crates).
