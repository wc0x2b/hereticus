# Terminal interface

`--tui` compares the two binaries once, then lets you browse the report in
the terminal. You can sort it, filter it, and open the diff of each
function, with no second run:

```console
$ hereticus --tui fw-v1.elf fw-v2.elf
```

## The functions

The first screen is the report, with the changed functions first. The
functions that are gone or new come after the pairs.

![The list of changed functions](./images/tui-functions.png)

The `#` column gives the rank of each function in the present order. The
rank counts the functions that `a`, `r` and `d` list, so `/`, `t`, `f` and
the marks do not change it. A filtered function keeps the rank it has in
the full list. A marked function that `a`, `r` or `d` hides has `-` as its
rank.

- `s` changes the order, and `S` reverses it.
- `t` lists only the pairs that touched one kind of code, as `call`.
- `f` lists only the pairs with one feature, as `added-call`. Each press
  goes to the next feature that `--only` takes, and after the last one,
  to every pair. `--only` sets the features that the browser starts with.

  ![Only the pairs that removed a branch](./images/tui-feature.png)

- `/` filters on the names. The letters must come in order, but need not
  be next to each other.
- `a` shows every function, `r` the pairs that changed only a constant,
  and `d` the data regions.
- `Enter`, or a second click, opens the diff of the selected function.

## The diff

The diff shows the two bodies side by side, with the address of each
instruction. Red lines were removed, green lines were added, and yellow lines
changed only a value. At the left of each address, a line goes from each jump,
marked `<`, to its target, marked `>`. The line of a jump that a change added
or removed takes the color of the change. Four lines can pass one row, or as
many as the jumps of a change need, up to eight. Where more jumps pass, the
jumps of a change are drawn first and then the shortest. A long jump across
the whole function is thus the one left out:

![The diff of one function, as assembly](./images/tui-diff.png)

`v` shows the same diff as IL statements, which read alike on each
architecture. Each statement is indented two spaces for each jump that
it is in. A forward jump indents the lines it steps over, up to the first
line that another path also comes into. Thus an error path that the
compiler moves after the return, and that jumps back into the middle,
indents only the lines before that point. A backward jump indents the
body of its loop, where the target of the jump can run again.

The IL view shows no line for padding that does nothing, as `nop`. A statement
that only names other registers is the same line. The registers must hold
values of one width, and each one must keep one new name. A gray line is in a
block of at least three statements that the other side holds in another place:
the compiler moved the code. A block with a branch, a call or a return in it
is gray only if it ends with a jump or a return. A jump or a return must also
come before it on each side. Then no code falls into it or out of it, and its
place does not change what runs. A fix can move a check before the use that it
guards, or a call of `free` after the last use. Such a move stays red and
green:

![The diff of one function, as IL](./images/tui-diff-il.png)

- `]` and `[` go to the next and the previous change.
- `v` changes from assembly to IL, from IL to high IL, and from high IL back
  to assembly. The high IL shows each call on one line with its arguments, and
  folds a value into the one statement that reads it. See [The high
  IL](./methods.md#the-high-il).

![The diff of one function, as high IL](./images/tui-diff-hil.png)
- `l` changes between two columns and one.
- `n` and `p` go to the next and the previous function.
- `Esc` goes back to the list.

## Marks and projects

A large comparison can take minutes, and a review can take days. Save it
as a project, and open it again later with no second match.

- `m` marks the selected function with no label, and `m` again removes
  the mark.
- `M` asks for a label of the selected function, as `auth bypass`, and
  marks it. The label can be empty. `M` again changes the label.

  ![The label of a mark, as you type it](./images/tui-label.png)

- A marked function goes to the top of the list, with `◆` before its name
  and its label after it. It stays in the list when `a`, `r`, `d`, `t` or
  `f` would hide it. `/` finds it by its label too.

  ![A marked function at the top of the list](./images/tui-marked.png)

- `w` saves the project. It asks for a path, and gives the last one.
- `q` warns when a mark is not saved.

A project holds the result of the match, the marks, and the state of the
browser. The state is the order, the filters, the view, the selected function
and the open diff. To go on where you stopped:

```console
$ hereticus --tui --open fw-v1.elf-fw-v2.elf.hereticus.json
```

`--save` makes a project with no browser, as for a match that runs at night.
It prints the report too:

```console
$ hereticus --save fw.hereticus.json fw-v1.elf fw-v2.elf
$ hereticus --tui --open fw.hereticus.json
```

With `--tui`, `w` then offers that path. With `--open`, `--save` copies the
project, with its marks.

Without `--tui`, `--open` prints the report as a new run on the two binaries
does. It takes the same flags: `--format`, `--sort`, `--diff`, `--diff-all`
and the others. It does not take the flags that read the binaries, as `--raw`
or `--threshold`, because the project keeps them.

Each report shows the marks as the browser does. The marked functions come
first, also when a filter would hide them, as `◆ handle [auth bypass]`:

- `--format compact` adds a last column to a marked line, as
  `◆ auth bypass`. The other lines keep their columns.
- `--format json` adds `"mark": "auth bypass"` to a marked function.
- `--diff` finds a function by its label too, as
  `--diff "auth bypass"`.

A project is JSON, and names each binary by its path, with a SHA-256
hash. The binaries stay where they are. A path that you give from the root,
as `/srv/fw/v1.bin`, is kept as it is. Any other path is kept from the
directory of the project. For example, `hereticus --tui --save
projects/fw.json fw/v1.bin fw/v2.bin` keeps `../fw/v1.bin` and
`../fw/v2.bin`. Thus you can move or copy the project and the binaries
together, and the project opens from any directory.

> [!IMPORTANT]
> A project does not open when a binary moved or changed, or when this
> version of `hereticus` finds other functions in it. Compare the binaries
> again in that case.

## All keys

`?` shows each key, on each screen.

| Key | In the list | In the diff |
|-----|-------------|-------------|
| `j` / `k` | down / up | down / up |
| `PgDn` / `PgUp` | a page down / up | a page down / up |
| `Space` | | a page down |
| `g` / `G` | first / last | top / bottom |
| `Enter` | open the diff | |
| `s` / `S` | next order / reverse the order | |
| `t` | next kind touched | |
| `f` | next feature | |
| `a` / `r` / `d` | every function / retouched pairs / data regions | |
| `/` | filter the names | |
| `]` / `[` | | next / previous change |
| `v` | | assembly, IL or high IL |
| `l` | | side by side or one column |
| `n` / `p` | | next / previous function |
| `Esc` or `Backspace` | | back to the list |
| `m` / `M` | mark or unmark / label | mark or unmark / label |
| `w` | save the project | save the project |
| `?` | this help | this help |
| `q` | quit, after a question | quit, after a question |
| `Ctrl-C` | quit at once | quit at once |

The mouse wheel scrolls, and a click selects a row.

The screenshots come from `book/tapes/tui.tape`. To make them again, run
`just book-media`. The tests of `hereticus-cli/src/tui/` lock the
text of each screen, and `hereticus-cli/tests/book_media.rs` fails when a
screen changes after the screenshots were made.
