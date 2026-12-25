#!/usr/bin/env bash
# Compile the fixture C sources to ARM32, MIPS32, PowerPC and RISC-V ELF objects at
# several optimization levels. Run by `just fixtures`.
#
# The corpus is generated, not committed, so it stays readable as C source and
# regenerates on demand. Tests skip themselves if clang cannot target ARM.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$here/src"
build="$here/build"
target="arm-linux-gnueabi"
# MIPS ships in both byte orders, and both are read, so both are built.
mips_target="mipsel-linux-gnu"
mipsbe_target="mips-linux-gnu"

# Where the vector-table fixture is linked. Tests check the load-address
# check against this exact value, so the two must agree.
VECTOR_BASE="0x08000000"
# The same for the MIPS vector table: the start of KSEG0, where MIPS firmware
# loads.
MIPS_VECTOR_BASE="0x80000000"

# Each distribution patches its own defaults into clang: Arch turns on the
# stack protector and NEON, Debian turns off the FPU on armel. Every flag that
# changes the code is stated here, thus the fixtures do not depend on which
# clang builds them.
common_flags=(-fstack-protector-strong)
arm_flags=(-march=armv7-a -marm -mfloat-abi=softfp -mfpu=neon)

if ! command -v clang >/dev/null 2>&1; then
    echo "fixtures: clang not found, cannot build ARM32 fixtures" >&2
    exit 1
fi

mkdir -p "$build"

for opt in O0 O1 O2 Os; do
    mkdir -p "$build/$opt"
    for source in "$src"/*.c; do
        name="$(basename "$source" .c)"
        clang --target="$target" "${arm_flags[@]}" "${common_flags[@]}" \
            -c "-$opt" -g \
            "$source" -o "$build/$opt/$name.o"
    done
done

# MIPS objects, in their own tree so the ARM fixtures keep their paths. Only
# the levels the MIPS tests use, because nothing needs the full matrix yet.
# Both byte orders, because both are read and each has its own decoder.
for opt in O0 O2; do
    mkdir -p "$build/mips-$opt" "$build/mipsbe-$opt"
    for source in "$src"/*.c; do
        name="$(basename "$source" .c)"
        clang --target="$mips_target" "${common_flags[@]}" -c "-$opt" -g \
            "$source" -o "$build/mips-$opt/$name.o"
        clang --target="$mipsbe_target" "${common_flags[@]}" -c "-$opt" -g \
            "$source" -o "$build/mipsbe-$opt/$name.o"
    done
done

# MIPS ABI PIC, which is what a shared object and most firmware is built as.
# It opens every non-leaf function with the `_gp_disp` preamble and calls
# through the GOT, so it exercises code no non-PIC fixture reaches. The
# matching non-PIC build sits beside it, because the interesting measurement is
# the difference between the two.
for opt in O0 O2; do
    mkdir -p "$build/mips-pic-$opt" "$build/mips-nopic-$opt"
    for source in "$src"/*.c; do
        name="$(basename "$source" .c)"
        clang --target="$mips_target" "${common_flags[@]}" -fPIC -c "-$opt" -g \
            "$source" -o "$build/mips-pic-$opt/$name.o"
        clang --target="$mips_target" "${common_flags[@]}" \
            -fno-pic -mno-abicalls -c "-$opt" -g \
            "$source" -o "$build/mips-nopic-$opt/$name.o"
    done
done

# The same pair in big-endian, which is the order shipped firmware uses. The
# PIC rules read decoded text rather than bytes, so both orders must give one
# answer; this is what lets a test say so.
mkdir -p "$build/mipsbe-pic-O2" "$build/mipsbe-nopic-O2"
for source in "$src"/*.c; do
    name="$(basename "$source" .c)"
    clang --target="$mipsbe_target" "${common_flags[@]}" -fPIC -c -O2 -g \
        "$source" -o "$build/mipsbe-pic-O2/$name.o"
    clang --target="$mipsbe_target" "${common_flags[@]}" \
        -fno-pic -mno-abicalls -c -O2 -g \
        "$source" -o "$build/mipsbe-nopic-O2/$name.o"
done

# Code as a kernel module holds it: not position independent, so each
# address of data is a relocation at the instruction that forms it, and on
# ARM at a word of a literal pool, as `-mno-movt` gives it, which is what
# the kernel builds modules with. In a tree of its own, so the other trees
# keep their sources.
mkdir -p "$build/kmod"
for spec in aarch64:aarch64-linux-gnu x86_64:x86_64-linux-gnu i686:i686-linux-gnu \
    arm:armv7a-linux-gnueabihf thumb:armv7a-linux-gnueabihf powerpc:powerpc-linux-gnu \
    mips:mips-linux-gnu riscv64:riscv64-linux-gnu; do
    name="${spec%%:*}"
    triple="${spec#*:}"
    flags=(-O2 -fno-pic -ffreestanding -fno-asynchronous-unwind-tables -c)
    case "$name" in
        x86_64) flags+=(-mcmodel=kernel) ;;
        arm) flags+=(-marm -mno-movt) ;;
        thumb) flags+=(-mthumb -mno-movt) ;;
        mips) flags+=(-mno-abicalls) ;;
        riscv64) flags+=(-march=rv64gc -mcmodel=medany) ;;
    esac
    clang --target="$triple" "${flags[@]}" "$src/kmod/references.c" \
        -o "$build/kmod/$name.o"
done

# PowerPC: 32-bit big endian, as routers and automotive controllers run
# it, 32-bit little endian, and 64-bit in both orders, ELFv1 big endian and
# ELFv2 little endian.
for spec in powerpc:powerpc-linux-gnu powerpcle:powerpcle-linux-gnu \
    powerpc64:powerpc64-linux-gnu powerpc64le:powerpc64le-linux-gnu; do
    tree="${spec%%:*}"
    triple="${spec#*:}"
    # No C library ships for 32-bit little-endian PowerPC, so its objects
    # take <stdint.h> from clang alone.
    hosted=()
    [ "$tree" = powerpcle ] && hosted=(-ffreestanding)
    for opt in O0 O2; do
        mkdir -p "$build/$tree-$opt"
        for source in "$src"/*.c; do
            name="$(basename "$source" .c)"
            clang --target="$triple" "${common_flags[@]}" "${hosted[@]}" -c "-$opt" -g \
                "$source" -o "$build/$tree-$opt/$name.o"
        done
    done
done

# RISC-V in both widths. The headers are those of the 64-bit C library: see
# riscv32/gnu/stubs-ilp32d.h.
for spec in riscv64:rv64gc:lp64d riscv32:rv32gc:ilp32d; do
    IFS=: read -r tree march mabi <<< "$spec"
    for opt in O0 O2; do
        mkdir -p "$build/$tree-$opt"
        for source in "$src"/*.c; do
            name="$(basename "$source" .c)"
            clang --target="$tree-linux-gnu" "-march=$march" "-mabi=$mabi" \
                -isystem "$here/riscv32" -isystem /usr/riscv64-linux-gnu/include \
                "${common_flags[@]}" -c "-$opt" -g "$source" -o "$build/$tree-$opt/$name.o"
        done
    done
done

# MIPS64, with the n64 and the n32 ABI, in both byte orders. A module of a
# 64-bit kernel, in the `kmod` tree, forms each address in four parts.
for spec in mips64:mips64-linux-gnuabi64 mips64el:mips64el-linux-gnuabi64 \
    mipsn32:mips64-linux-gnuabin32 mipsn32el:mips64el-linux-gnuabin32; do
    tree="${spec%%:*}"
    triple="${spec#*:}"
    for opt in O0 O2; do
        mkdir -p "$build/$tree-$opt"
        for source in "$src"/*.c; do
            name="$(basename "$source" .c)"
            clang --target="$triple" "${common_flags[@]}" -c "-$opt" -g \
                "$source" -o "$build/$tree-$opt/$name.o"
        done
    done
    clang --target="$triple" -O2 -fno-pic -mno-abicalls -ffreestanding \
        -fno-asynchronous-unwind-tables -c "$src/kmod/references.c" \
        -o "$build/kmod/$tree.o"
done

# Stripped copies, for the tests that check recovery without symbols. The
# unstripped original stays, so a test can use its symbol table as the answer.
if command -v llvm-strip >/dev/null 2>&1; then
    strip_tool=llvm-strip
elif command -v strip >/dev/null 2>&1; then
    strip_tool=strip
else
    strip_tool=
fi

if [ -n "$strip_tool" ]; then
    for opt in O0 O1 O2 Os; do
        mkdir -p "$build/$opt-stripped"
        for object in "$build/$opt"/*.o; do
            name="$(basename "$object")"
            cp "$object" "$build/$opt-stripped/$name"
            "$strip_tool" "$build/$opt-stripped/$name"
        done
    done

    # A stripped PIC object, so a test can check that function recovery finds
    # the start of a function whose prologue sits behind the PIC preamble.
    mkdir -p "$build/mips-pic-O2-stripped"
    for object in "$build/mips-pic-O2"/*.o; do
        name="$(basename "$object")"
        cp "$object" "$build/mips-pic-O2-stripped/$name"
        "$strip_tool" "$build/mips-pic-O2-stripped/$name"
    done

    # One object with the exception index removed as well, so the tests cover
    # the path where nothing but the code itself is left.
    if command -v llvm-objcopy >/dev/null 2>&1; then
        mkdir -p "$build/bare"
        llvm-objcopy --remove-section=.ARM.exidx --remove-section=.ARM.extab \
            "$build/O2-stripped/basic.o" "$build/bare/basic.o"

        # Raw images: the code with no container at all, as a flash dump is.
        # The symbol table of the object they came from is the answer.
        mkdir -p "$build/raw"
        for opt in O1 O2 Os; do
            for source in "$src"/*.c; do
                name="$(basename "$source" .c)"
                llvm-objcopy -O binary --only-section=.text \
                    "$build/$opt/$name.o" "$build/raw/$opt-$name.bin"
            done
        done

        # MIPS raw images, named after the object tree they came from. Both
        # byte orders, and PIC beside non-PIC, because each reads differently.
        for tree in mips-O0 mips-O2 mipsbe-O0 mipsbe-O2 \
            mips-pic-O2 mipsbe-pic-O2 mips-nopic-O2 mipsbe-nopic-O2; do
            for source in "$src"/*.c; do
                name="$(basename "$source" .c)"
                llvm-objcopy -O binary --only-section=.text \
                    "$build/$tree/$name.o" "$build/raw/$tree-$name.bin"
            done
        done
    fi
else
    echo "fixtures: no strip tool found, skipping the stripped copies" >&2
fi

# The vector table is the only fixture holding absolute addresses, so it is
# the only one that can exercise the load-address check. It must be linked,
# not just assembled, for those addresses to be real.
if command -v ld.lld >/dev/null 2>&1 && command -v llvm-objcopy >/dev/null 2>&1; then
    mkdir -p "$build/raw"
    clang --target="$target" "${arm_flags[@]}" "${common_flags[@]}" \
        -c "$src/vectors.s" -o "$build/raw/vectors.o"
    ld.lld -Ttext="$VECTOR_BASE" -e _start --no-dynamic-linker \
        "$build/raw/vectors.o" -o "$build/raw/vectors.elf"
    llvm-objcopy -O binary "$build/raw/vectors.elf" "$build/raw/vectors.bin"
    rm -f "$build/raw/vectors.o"
    echo "fixtures: vector table linked at $VECTOR_BASE"

    for order in mipsel:mips mips:mipsbe; do
        triple="${order%%:*}-linux-gnu"
        stem="vectors-${order##*:}"
        clang --target="$triple" -c "$src/vectors_mips.s" \
            -o "$build/raw/$stem.o"
        ld.lld -Ttext="$MIPS_VECTOR_BASE" -e _start --no-dynamic-linker \
            "$build/raw/$stem.o" -o "$build/raw/$stem.elf"
        # Only .text: lld adds the MIPS ABI sections 64 KiB further on, and
        # the gap would fill the image with zeros.
        llvm-objcopy -O binary --only-section=.text \
            "$build/raw/$stem.elf" "$build/raw/$stem.bin"
        rm -f "$build/raw/$stem.o"
    done
    echo "fixtures: MIPS vector tables linked at $MIPS_VECTOR_BASE"
else
    echo "fixtures: no ld.lld, skipping the vector table" >&2
fi

# Static programs, linked with the C library, for the tests that find the
# base of a raw image. Each is linked at the default base of its target and
# at another, so that no test can pass on the default alone. A test reads
# the base from the ELF, and flattens its segments into the raw image.
# Debian's armhf compiler emits Thumb-2, and its armel one A32.
moved_base="0x12340000"
mkdir -p "$build/base"
for spec in x86-64:gcc-14 x86:i686-linux-gnu-gcc-14 aarch64:aarch64-linux-gnu-gcc-14 \
    thumb2:arm-linux-gnueabihf-gcc-14 arm32:arm-linux-gnueabi-gcc-14 \
    mips32:mipsel-linux-gnu-gcc-14 mips32-be:mips-linux-gnu-gcc-14 \
    powerpc:powerpc-linux-gnu-gcc-14 powerpc64:powerpc64-linux-gnu-gcc-14 \
    powerpc64-le:powerpc64le-linux-gnu-gcc-14 riscv64:riscv64-linux-gnu-gcc-14 \
    mips64:mips64el-linux-gnuabi64-gcc-14 mips64-be:mips64-linux-gnuabi64-gcc-14; do
    arch="${spec%%:*}"
    compiler="${spec#*:}"
    if ! command -v "$compiler" >/dev/null 2>&1; then
        echo "fixtures: no $compiler, skipping the $arch program" >&2
        continue
    fi
    "$compiler" -O2 -static -no-pie "$here/base/program.c" \
        -o "$build/base/$arch-default.elf"
    "$compiler" -O2 -static -no-pie "-Wl,-Ttext-segment=$moved_base" \
        "$here/base/program.c" -o "$build/base/$arch-moved.elf"
done
echo "fixtures: static programs linked for the base tests"

# Mach-O dylibs for AArch64, as macOS and iOS ship them. arm64e is the ABI
# Apple's own binaries use. Each dylib is also stripped of its local symbols,
# as a shipped one is, so `LC_FUNCTION_STARTS` and the exported names are
# all that is left. The imports stay undefined, so each call to one goes
# through a stub.
if command -v ld64.lld >/dev/null 2>&1 && command -v llvm-lipo >/dev/null 2>&1; then
    macho="$build/macho"
    mkdir -p "$macho"
    link_dylib() {
        local arch="$1"
        shift
        ld64.lld -dylib -arch "$arch" -platform_version macos 13.0 13.0 \
            -undefined dynamic_lookup "$@"
    }
    build_dylib() {
        local arch="$1" source="$2"
        local name="$arch-$(basename "$source" .c)"
        clang --target="$arch-apple-macos13" "${common_flags[@]}" \
            -ffreestanding -c -O2 "$source" -o "$macho/$name.o"
        link_dylib "$arch" "$macho/$name.o" -o "$macho/$name.dylib"
        llvm-strip -x "$macho/$name.dylib" -o "$macho/$name-stripped.dylib"
    }
    for arch in arm64 arm64e x86_64; do
        for source in "$src"/basic.c "$src"/basic_v2.c "$src"/firmware.c \
            "$src"/firmware_v2.c "$here"/macho/*.c; do
            build_dylib "$arch" "$source"
        done
    done

    # With no function starts, only the symbol table bounds the functions,
    # and a stripped copy has to be scanned.
    link_dylib arm64 -no_function_starts "$macho/arm64-callee.o" \
        -o "$macho/arm64-callee-nostarts.dylib"
    llvm-strip -x "$macho/arm64-callee-nostarts.dylib" \
        -o "$macho/arm64-callee-nostarts-stripped.dylib"

    # Universal binaries, as macOS ships most of its own: one with an
    # AArch64 slice, and one without.
    # The tests read every object they find, and need only the x86-64 dylibs.
    rm "$macho"/x86_64-*.o
    for name in firmware firmware_v2; do
        llvm-lipo -create "$macho/x86_64-$name.dylib" "$macho/arm64e-$name.dylib" \
            -output "$macho/universal-$name.dylib"
    done
    llvm-lipo -create "$macho/x86_64-firmware.dylib" \
        -output "$macho/universal-x86_64-firmware.dylib"
    echo "fixtures: Mach-O dylibs built in $macho"
else
    echo "fixtures: no ld64.lld or llvm-lipo, skipping the Mach-O dylibs" >&2
fi

"$here/pe.sh"
"$here/go.sh"

echo "fixtures: built $(find "$build" -name '*.o' -o -name '*.bin' | wc -l) files in $build"
