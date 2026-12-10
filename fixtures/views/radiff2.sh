#!/usr/bin/env bash
# Run radiff2 in the image of fixtures/rivals/Dockerfile on two binaries
# under ~/.cache, for book/tapes/rivals/views.tape. The ASCII graph starts
# with a carriage return, which `less` shows as ^M, thus this removes it.
#
# Usage: radiff2.sh ARGUMENT... BEFORE AFTER
set -euo pipefail

docker run --rm --volume "$HOME/.cache:$HOME/.cache:ro" hereticus-rivals-radare2 \
    radiff2 "$@" 2>/dev/null | tr -d '\r'
