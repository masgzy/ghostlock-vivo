#!/bin/sh
# Build the vendored CVE-2026-98499 wacom OOB-read probe with the Android NDK.
#
#   ./build.sh [OUT]
#
# OUT may name a .so (e.g. app/src/main/jniLibs/arm64-v8a/libwacomprobe.so):
# the output stays a static PIE executable -- only the file name changes, so
# the APK packaging extracts it from jniLibs and the debug screen execs it
# (app user or shell via Shizuku; the leak needs a writable /dev/uhid, which
# the shell user usually holds). API 29 matches the other vendored builds.
set -eu
ROOT=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$ROOT/wacomprobe}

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

"$CC" -O2 -Wall -Wextra -Wno-unused-parameter -static-pie -fPIE \
    -o "$OUT" "$ROOT/poc.c"
echo "built $OUT"
