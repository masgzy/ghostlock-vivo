#!/bin/sh
# Build the vendored CVE-2026-98937 perf callchain-leak probe with the
# Android NDK.
#
#   ./build.sh [OUT]
#
# OUT may name a .so (e.g. app/src/main/jniLibs/arm64-v8a/libperfprobe.so):
# the output stays a static PIE executable -- only the file name changes, so
# the APK packaging extracts it from jniLibs and the debug screen execs it
# (app user or shell via Shizuku). API 29 matches the TimerRoot core build
# (the arm64 bionic linker refuses a TLS segment aligned to 8).
set -eu
ROOT=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$ROOT/perfprobe}

if [ -z "${CC:-}" ]; then
    NDK=${ANDROID_NDK_HOME:-}
    if [ -z "$NDK" ]; then
        NDK=${LOCALAPPDATA:-$HOME/AppData/Local}/Android/Sdk/ndk/27.1.12297006
        if [ -n "${LOCALAPPDATA:-}" ] && command -v cygpath > /dev/null 2>&1; then
            NDK=$(cygpath -u "$NDK")
        fi
    fi
    case "$(uname -s)" in
        Linux*)  TAG=linux-x86_64 ;;
        Darwin*) TAG=darwin-$(uname -m) ;;
        *)       TAG=windows-x86_64 ;;
    esac
    CLANG=$NDK/toolchains/llvm/prebuilt/$TAG/bin/aarch64-linux-android29-clang
    if [ ! -x "$CLANG" ]; then
        echo "error: NDK clang not found under $NDK - set ANDROID_NDK_HOME or CC" >&2
        exit 1
    fi
    CC=$CLANG
fi

# -O2 keeps the sampling loop fast; the PoC needs no libc beyond static bionic.
"$CC" -O2 -Wall -Wextra -Wno-unused-parameter -static-pie -fPIE \
    -o "$OUT" "$ROOT/poc.c"
echo "built $OUT"
