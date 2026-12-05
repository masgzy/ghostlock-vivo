#!/bin/sh
# Build the vendored CVE-2026-64560 core (Prague-KSU) with the Android NDK.
#
#   ./build.sh [OUT]
#
# OUT may name a .so (e.g. app/src/main/jniLibs/arm64-v8a/libprague64560.so):
# the output stays a static executable -- only the file name changes, so the
# APK packaging extracts it from jniLibs and the Shizuku runner execs it from
# /data/local/tmp. The binary fingerprint-gates itself (frankel-qemu / blazer
# / dada / prague profiles); unknown fingerprints exit 2 before any write.
#
# The KSU module image is NOT bundled: the binary reads it at run time from
# KSU_MODULE (Ghostlock Vivo vendored patch, default
# /data/local/tmp/kernelsu-prague.ko).
set -eu
ROOT=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$ROOT/exploit-64560}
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
    CLANG=$NDK/toolchains/llvm/prebuilt/$TAG/bin/aarch64-linux-android34-clang
    if [ ! -x "$CLANG" ]; then
        echo "error: NDK clang not found under $NDK - set ANDROID_NDK_HOME or CC" >&2
        exit 1
    fi
    CC=$CLANG
fi
# Upstream needs pthreads; bionic ships it inside libc, so no -lpthread (the
# static NDK toolchain has no separate libpthread at all).
"$CC" -O2 -static -Wall "$ROOT/exploit-prague.c" -o "$OUT"
echo "built $OUT"
