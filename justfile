fixtures_image := "hereticus-fixtures"

# Compile the test fixtures for each architecture, as ELF, Mach-O and PE,
# and build the Go fixtures with garble. Tests that read them depend on this recipe. The build runs in a container, because the tests compare exact
# machine code and thus need the same compiler on every machine.
# `--pull` gets the Debian point release that CI builds from. Without it, an
# old local base image keeps an old compiler, and the tests pass here but
# fail in CI.
fixtures:
    docker build --pull --quiet --tag {{fixtures_image}} fixtures
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work \
        {{fixtures_image}} ./fixtures/build.sh

# Build real libraries before and after a real upstream fix, so a test can
# check the comparison against the functions the fix touched.
backports: fixtures
    python3 fixtures/backports.py
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work \
        {{fixtures_image}} ./fixtures/backports.sh

# Download the OpenWrt releases of six boards, and extract the code the
# tests compare. Each file is pinned by its SHA-256, and a second run reads the
# cached downloads instead of the network.
firmware:
    python3 fixtures/firmware.py

rivals_image := "hereticus-rivals"

# Give the stripped backports to radiff2, so a test can check the comparison
# against what radiff2 reports on the same pairs: with its default and its
# deepest analysis, and on copies with no symbols.
rivals: backports
    docker build --quiet --target radare2 --tag {{rivals_image}}-radare2 fixtures/rivals
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work \
        {{rivals_image}}-radare2 sh -c \
            'for setup in default deeper unnamed crossed; do ./fixtures/rivals.sh radare2 "$setup" || exit; done'

# The same with Ghidra Version Tracking. The image is about 2 GB and a first
# run of the three setups takes about half an hour, so only `test` runs it.
rivals-ghidra: backports
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work \
        {{rivals_image}}-ghidra sh -c \
            'for setup in default deeper unnamed crossed; do ./fixtures/rivals.sh ghidra "$setup" || exit; done'

# The same with BinDiff, on BinExport files that Ghidra writes. The image
# builds on the Ghidra image, so only `test` runs it.
rivals-bindiff: backports
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker build --quiet --tag {{rivals_image}}-ghidra-extension fixtures/ghidra-extension
    docker build --quiet --tag {{rivals_image}}-bindiff fixtures/bindiff
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work \
        {{rivals_image}}-bindiff sh -c \
            'for setup in default unnamed crossed; do ./fixtures/rivals_bindiff.sh "$setup" || exit; done'

# Take the screenshots of the views of three published fixes that
# book/src/comparison.md shows: the windows of Ghidra and BinDiff under Xvfb,
# and `hereticus` and radiff2 in a terminal. Needs the binaries of
# `rivals-cves`. Each fix is its name, the binaries under ~/.cache, and where
# Ghidra places the fixed function before and after.
rival-views: build
    #!/usr/bin/env bash
    set -euo pipefail
    docker build --quiet --target radare2 --tag {{rivals_image}}-radare2 fixtures/rivals
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker build --quiet --tag {{rivals_image}}-ghidra-extension fixtures/ghidra-extension
    docker build --quiet --tag {{rivals_image}}-bindiff fixtures/bindiff
    docker build --quiet --tag {{rivals_image}}-views fixtures/views
    while read -r name before after at_before at_after; do
        docker run --rm \
            --user "$(id -u):$(id -g)" \
            --env HOME=/tmp \
            --volume "{{justfile_directory()}}:/work" \
            --volume "$HOME/.cache:/cache:ro" \
            --workdir /work \
            {{rivals_image}}-views sh -c \
                "./fixtures/views/bindiff.sh /cache/$before /cache/$after $at_before book/src/images/rivals/$name-bindiff.png \
                && ./fixtures/views/ghidra.sh /cache/$before /cache/$after $at_before $at_after book/src/images/rivals/$name-ghidra.png"
    done <<'EOF'
    ubusd hereticus-openwrt-cve/24.10.3/armsr-armv8/sbin/ubusd hereticus-openwrt-cve/24.10.4/armsr-armv8/sbin/ubusd 104a3c 1049a0
    dropbear hereticus-openwrt-cve/24.10.4/armsr-armv8/usr/sbin/dropbear hereticus-openwrt-cve/24.10.5/armsr-armv8/usr/sbin/dropbear 115048 11513c
    btest hereticus-mikrotik/7.24.1/arm/nova/bin/btest hereticus-mikrotik/7.24.2/arm/nova/bin/btest 1dc28 1dc44
    EOF
    vhs book/tapes/rivals/views.tape

# Let Ghidra find the functions of one raw kernel, with its default and its
# aggressive analysis, so a test can count how many it finds.
rivals-kernel: firmware
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work \
        {{rivals_image}}-ghidra ./fixtures/rivals_kernel.sh

# Let radiff2 and Ghidra pair the functions of the raw kernels of the OpenWrt
# point release and of the two kernel upgrades, so a test can check their
# pairs against the symbols. Ghidra takes about two hours, so only `test`
# runs it.
rivals-kernel-pairs: firmware
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work \
        {{rivals_image}}-ghidra sh -c \
            'for tool in radare2 ghidra; do for releases in "22.03.2 22.03.5" "21.02.7 22.03.2" "22.03.5 23.05.5"; do ./fixtures/rivals_kernel_pairs.sh "$tool" $releases || exit; done; done'

# Give the pairs of the Ubuntu security updates to radiff2, Ghidra and
# BinDiff, so a test can compare their reports. Ghidra takes about an hour,
# so only `test` runs it.
rivals-ubuntu:
    python3 fixtures/ubuntu_cves.py
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker build --quiet --tag {{rivals_image}}-ghidra-extension fixtures/ghidra-extension
    docker build --quiet --tag {{rivals_image}}-bindiff fixtures/bindiff
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --volume "$HOME/.cache/hereticus-ubuntu-cve:/cache:ro" \
        --workdir /work \
        {{rivals_image}}-ghidra sh -c \
            './fixtures/rivals_ubuntu.sh radare2 && ./fixtures/rivals_ubuntu.sh ghidra'
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --volume "$HOME/.cache/hereticus-ubuntu-cve:/cache:ro" \
        --workdir /work \
        {{rivals_image}}-bindiff ./fixtures/rivals_bindiff_cases.sh ubuntu

# Let radiff2 and Ghidra pair the functions of the two garbled releases of
# the Go fixture, so a test can check their pairs against the names that
# `garble reverse` gives back. Ghidra takes about half an hour, so only
# `test` runs it.
rivals-go-pairs: fixtures
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work \
        {{rivals_image}}-ghidra sh -c \
            './fixtures/rivals_go_pairs.sh radare2 && ./fixtures/rivals_go_pairs.sh ghidra'

# Give the binaries of the published fixes to radiff2, Ghidra and BinDiff,
# so a test can compare where each tool shows the fixed function. Ghidra
# takes about half an hour, so only `test` runs it.
rivals-cves:
    python3 fixtures/cve_binaries.py
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker build --quiet --tag {{rivals_image}}-ghidra-extension fixtures/ghidra-extension
    docker build --quiet --tag {{rivals_image}}-bindiff fixtures/bindiff
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --volume "$HOME/.cache:/cache:ro" \
        --workdir /work \
        {{rivals_image}}-ghidra sh -c \
            './fixtures/rivals_cves.sh radare2 && ./fixtures/rivals_cves.sh ghidra'
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --volume "$HOME/.cache:/cache:ro" \
        --workdir /work \
        {{rivals_image}}-bindiff ./fixtures/rivals_bindiff_cases.sh cves

# Let Ghidra find the functions of each garbled Go fixture, so a test can
# count how many it finds.
rivals-go: fixtures
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work \
        {{rivals_image}}-ghidra ./fixtures/rivals_go.sh

# Build the Ghidra extension of ghidra/ with its unit tests, and run it in
# headless Ghidra on stripped backports, a raw stub and two backport pairs, so
# a test can check what it finds and pairs.
ghidra-extension: build backports firmware
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker build --quiet --tag {{rivals_image}}-ghidra-extension fixtures/ghidra-extension
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work \
        {{rivals_image}}-ghidra-extension ./fixtures/ghidra_extension.sh

# Show how long hereticus, radiff2, Ghidra and BinDiff take on each pair of
# the backports, the published fixes and the Ubuntu updates.
rival-times: build rivals rivals-ghidra rivals-bindiff rivals-cves rivals-ubuntu
    cargo nextest run --release --no-capture -E 'test(/time/)'

# Cargo publishes each crate after the crates it needs. Give `--dry-run` to
# check without upload.
# Publish every crate of the workspace to crates.io.
publish *args:
    cargo publish --workspace {{args}}

# Matches build-test-native
build:
    cargo build --release

# Build the static binary that a release attaches, in
# target/x86_64-unknown-linux-musl/dist/.
dist:
    cargo build --locked --profile dist --bin hereticus

# Build the Ghidra extension zip that a release attaches, in ghidra/dist/. The
# zip installs only in the Ghidra release that fixtures/rivals/Dockerfile pins.
ghidra-dist:
    # `gradle clean` keeps the zips of other Ghidra releases, and
    # `release-assets` takes the one zip left.
    rm -rf ghidra/dist
    docker build --quiet --target ghidra --tag {{rivals_image}}-ghidra fixtures/rivals
    docker build --quiet --tag {{rivals_image}}-ghidra-extension fixtures/ghidra-extension
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --env HOME=/tmp \
        --env GRADLE_USER_HOME=/work/fixtures/build/gradle \
        --volume "{{justfile_directory()}}:/work" \
        --workdir /work/ghidra \
        {{rivals_image}}-ghidra-extension gradle --quiet --no-daemon clean buildExtension

# Put the assets of a release in target/release-assets/: the binary with the
# README, the licenses and the agent skill, and the Ghidra extension, named
# for the Ghidra release it installs in. Give the tag of the release, as
# `v0.1.0`.
release-assets tag: dist ghidra-dist
    #!/usr/bin/env bash
    set -euo pipefail
    target=x86_64-unknown-linux-musl
    out=target/release-assets
    rm -rf "$out"
    mkdir -p "$out"
    tar -czf "$out/hereticus-{{tag}}-$target.tar.gz" \
        -C "target/$target/dist" hereticus \
        -C "{{justfile_directory()}}" README.md LICENSE-APACHE LICENSE-MIT skills/hereticus
    zip="$(echo ghidra/dist/ghidra_*_Hereticus.zip)"
    ghidra="$(basename "$zip" | sed -E 's/^(ghidra_[^_]+)_.*/\1/')"
    cp "$zip" "$out/hereticus-{{tag}}-$ghidra.zip"
    ls "$out"

# Build the container image of a release from its archive in
# target/release-assets/, which `release-assets` writes. Give the tag of the
# release, as `v0.1.0`.
image tag:
    #!/usr/bin/env bash
    set -euo pipefail
    tag={{quote(tag)}}
    context=target/image
    rm -rf "$context"
    mkdir -p "$context"
    tar -xzf "target/release-assets/hereticus-$tag-x86_64-unknown-linux-musl.tar.gz" -C "$context"
    image="ghcr.io/wc0x2b/hereticus:${tag#v}"
    docker build --platform linux/amd64 --file Dockerfile --tag "$image" "$context"
    docker run --rm "$image" --version

# The tests in `truth_*` files check the results against the truth: the pairs
# of the OpenWrt kernels and of 218 Ubuntu security updates against the symbols
# of their builds, and the rank of each published fix of `real-life-reports/`
# and of the Ubuntu updates. The names that a kernel holds of its functions are
# checked against the symbols of 40 kernels. They read about 3.8 GB that `truth`
# downloads to ~/.cache once, so `quick-test` skips them.
truth_tests := "binary(/^truth_/)"

# What the other tools reported, but for the quick runs of radiff2 in `rivals`.
# Ghidra takes hours, and does not pair a large kernel the same way on each run,
# so git keeps the one run that the snapshots lock.
rivals_results := "fixtures/rivals-results.tar.zst"

# A cache of CI can hold older results, and a working tree can hold newer ones.
rivals_keep := if env("CI", "") == "" { "--skip-old-files" } else { "--overwrite" }

# Unpack the saved results of the other tools, where no newer ones are
rivals-saved:
    mkdir -p fixtures/build/rivals
    tar --zstd {{rivals_keep}} -xf {{rivals_results}} -C fixtures/build/rivals

# Save the results of the other tools, after a recipe above wrote new ones
save-rivals:
    #!/usr/bin/env bash
    set -euo pipefail
    results="$PWD/{{rivals_results}}"
    cd fixtures/build/rivals
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -c \
        ghidra* bindiff* radare2-cves radare2-go-pairs radare2-kernels* radare2-ubuntu \
        | zstd -19 --quiet --force -o "$results"

# Fail if a saved result is not from the current scripts, tools and binaries.
# Each script keeps a result whose inputs did not change, and else deletes it to
# run the tool again. The folders are read-only here, so the delete fails.
rivals-current: rivals-saved
    #!/usr/bin/env bash
    set -euo pipefail
    saved=(fixtures/build/rivals/{ghidra,bindiff}* fixtures/build/rivals/radare2-{cves,go-pairs,kernels,ubuntu}*)
    trap 'chmod -R u+w "${saved[@]}"' EXIT
    chmod -R a-w "${saved[@]}"
    just rivals-ghidra rivals-bindiff rivals-kernel rivals-kernel-pairs rivals-ubuntu rivals-cves rivals-go rivals-go-pairs \
        || { echo "a saved result is old: run \`just truth save-rivals\`" >&2; exit 1; }

# Fetch and pin what the `truth_*` tests read
truth: rivals-saved firmware rivals-ghidra rivals-bindiff rivals-kernel rivals-kernel-pairs rivals-ubuntu rivals-cves rivals-go rivals-go-pairs
    python3 fixtures/openwrt_debug.py
    python3 fixtures/cve_binaries.py
    python3 fixtures/dyld_cache.py
    python3 fixtures/ubuntu_cves.py
    python3 fixtures/kernels.py

# `ghidra_extension` runs the Ghidra extension in headless Ghidra, from an
# image of about 2 GB, so `quick-test` skips it too.
ghidra_tests := "binary(ghidra_extension)"

# Run tests, and fail if one printed `skipped`, because it found no data or no
# tool and checked nothing. Only the outputs of a report can be left out, where its
# binaries are not in ~/.cache.
[positional-arguments]
run-tests *args:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo nextest run --release "$@"
    # nextest also writes `skipped="0"` as an attribute of each suite.
    if grep -E 'skipped([^=]|$)' target/nextest/default/junit.xml \
        | grep -vE 'skipped [^ ]+: ~/.* is missing'; then
        echo "a test found no data or no tool, so it checked nothing" >&2
        exit 1
    fi

test *args: build fixtures firmware backports truth ghidra-extension && docs-numbers
    just run-tests {{args}}

# Run `truthsayer`, as `just truthsayer update`. Without a network, the image that
# is here runs.
truthsayer *args:
    -docker pull --quiet ghcr.io/wc0x2b/truthsayer:latest
    docker run --rm \
        --user "$(id -u):$(id -g)" \
        --volume "{{justfile_directory()}}:/work" \
        ghcr.io/wc0x2b/truthsayer:latest {{args}}

# Compare each tagged number of the docs with the snapshot or the test that
# locks it. `just truthsayer update` writes the new numbers into the docs.
docs-numbers: (truthsayer "check")

kernel_part := "binary(truth_ioctls) + binary(truth_kernel_names) + binary(truth_kernel_xrefs) + binary(truth_syscall_tables)"
fix_part := "binary(book_reports) + binary(truth_cves) + binary(truth_cves_rivals) + binary(truth_dyld_cache) + binary(truth_kernelcache) + binary(truth_meaning) + test(slow_every_output_the_reports_show)"

# Run one part of the tests that `quick-test` leaves out, as `truth.yml` does
# each night: `kernels`, `fixes`, or `rivals` for all the rest.
truth-part part: build
    #!/usr/bin/env bash
    set -euo pipefail
    # A server can drop a download. Each script keeps the files that it has, so
    # another run gets only the rest.
    fetch() {
        local attempt
        for attempt in 1 2 3 4 5; do
            python3 "fixtures/$1.py" && return
            echo "$1: attempt $attempt failed" >&2
            sleep $((attempt * 15))
        done
        return 1
    }
    case {{quote(part)}} in
        kernels)
            fetch kernels
            tests='{{kernel_part}}'
            ;;
        fixes)
            just rivals-saved
            fetch cve_binaries
            fetch dyld_cache
            tests='{{fix_part}}'
            ;;
        rivals)
            fetch openwrt_debug
            fetch ubuntu_cves
            fetch cve_binaries
            just fixtures firmware backports rivals rivals-current ghidra-extension
            tests='({{truth_tests}} + {{ghidra_tests}}) - ({{kernel_part}} + {{fix_part}})'
            ;;
        *) echo "unknown part: {{part}}" >&2; exit 2 ;;
    esac
    just run-tests --no-fail-fast -E "$tests"
    just docs-numbers

# Skips tests marked slow, the `truth_*` tests and the Ghidra extension tests,
# for a fast inner loop
quick-test *args: build fixtures firmware backports rivals rivals-saved && docs-numbers
    just run-tests -E 'not test(/slow/) and not {{truth_tests}} and not {{ghidra_tests}}' {{args}}

# The slow tests that read only the fixtures, as CI runs them after
# `quick-test`: the kernels of OpenWrt, and the check of the high IL of the
# builds at -O1, -O3 and -Os. The outputs of the reports read
# ~/.cache, and a test of the time a key takes depends on the machine, so
# only `just test` runs those.
slow-test *args: build fixtures firmware backports
    just run-tests -E 'test(/slow/) and not binary(docs_output) and not test(slow_a_kernel_stays_responsive)' {{args}}

# Measure the research sets of RESEARCH.md, which no test runs: the pairs and
# the ranks of `examples/research_bench.rs` and the Patch2Vuln updates. Give
# the sets to run, as `just test-research ubuntu kernels`. `assemblage` needs
# the data that `fixtures/assemblage.py` tells how to get, about 680 GB, and
# is skipped without it. After `cases.json` is written, you can delete
# `deephistory.duckdb`.
test-research *sets="backports ubuntu cves kernels patch2vuln assemblage": build backports
    #!/usr/bin/env bash
    set -euo pipefail
    bench="cargo run --release --quiet --example research_bench -p hereticus --"
    assemblage="$HOME/.cache/hereticus-assemblage"
    for set in {{sets}}; do
        echo "== $set"
        case "$set" in
            backports) $bench ;;
            ubuntu) python3 fixtures/ubuntu_cves.py && $bench --ubuntu ;;
            cves) python3 fixtures/cve_binaries.py && $bench --cves ;;
            kernels) just firmware && python3 fixtures/openwrt_debug.py && $bench --kernels ;;
            patch2vuln) (cd fixtures && python3 patch2vuln.py) ;;
            assemblage)
                if [ ! -f "$assemblage/cases.json" ]; then
                    if [ ! -f "$assemblage/deephistory.duckdb" ]; then
                        echo "skipped: see fixtures/assemblage.py for the data"
                        continue
                    fi
                    "$assemblage/.venv/bin/python" fixtures/assemblage.py
                fi
                $bench --assemblage ;;
            *) echo "unknown set: $set" >&2; exit 1 ;;
        esac
    done

# Compare the two firmware fixtures, as a reader would compare two releases.
#
# Both sides build at the same optimization level, which is what a real pair of
# releases does: the difference on show is the source edit, not the compiler.
# Pass a level to see how much the optimizer changes the picture.
run level="O2" *args: fixtures
    cargo run --release --quiet -p hereticus-cli -- --show-retouched \
        fixtures/build/{{level}}/firmware.o \
        fixtures/build/{{level}}/firmware_v2.o {{args}}

# Time the read and the comparison of the backports. The gungraun bench needs
# `gungraun-runner` of the same version as `gungraun` in Cargo.lock.
bench *args: backports
    cargo bench -p hereticus {{args}}

# Build the book, and check each link and #anchor in it. Needs `lychee`.
book:
    mdbook build book
    lychee --offline --include-fragments --no-progress --root-dir "$PWD/book/book" 'book/book/**/*.html'

# Record the screenshots of the book and the demo of the README, then
# stamp them, so `book_media.rs` knows they are as new as the screens they
# show. Needs `vhs`.
book-media: build
    vhs book/tapes/tui.tape
    vhs book/tapes/demo.tape
    BOOK_MEDIA_UPDATE=1 cargo nextest run --release -p hereticus-cli --test book_media

# Write what the tool prints into each output that the docs and the reports
# show, where only the lines of the jumps, the indent or the spaces changed,
# and write the HTML reports of the book again.
docs-output: build
    DOCS_OUTPUT_UPDATE=1 cargo nextest run --release -p hereticus-cli --test docs_output --test book_reports

lint:
    cargo fmt
    cargo clippy --all-targets -- -D warnings

# Compare the IL of each form of instruction in the backports with the p-code
# of Ghidra, on random registers and memory, and print each form that
# differs. Ghidra is wrong on some of them: see `fixtures/pcode.py`.
pcode-check: backports
    cargo run --release --quiet --example pcode_check -p hereticus -- dump \
        | uv run --quiet --with pypcode==4.1.0 fixtures/pcode.py \
        | cargo run --release --quiet --example pcode_check -p hereticus -- compare

# Compare each instruction of the given binaries, or of the backports, with
# what `llvm-objdump` prints for the same bytes, and print each form that
# differs. Give `words` to compare random encodings, which reach instructions
# that no binary here holds.
objdump-check *binaries: backports
    cargo run --release --quiet --example objdump_check -p hereticus -- \
        {{ if binaries == "" { "fixtures/build/backports/*/*/lib.so" } else { binaries } }}

# Run one property test under a coverage-guided fuzzer. Needs nightly and
# `cargo install cargo-bolero`. The same tests run on stable under `just test`.
fuzz target:
    cargo bolero test {{target}} -p hereticus
