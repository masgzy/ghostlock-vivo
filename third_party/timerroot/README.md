# third_party/timerroot — vendored CVE-2026-98260 (TimerRoot) core

Vendored from **xxTurborocketxx/TimerRoot** `core/` (GPL-3.0), which itself
carries the lineage of **kzktor/ic-timer-lpe** (GPL-3.0, by Coolapk
@散花神木) and **molanp/CVE-2026-98260-vivo-s60-poc** (MIT, adapted from
woshigenm/CVE-2026-98260, MIT). See `LICENSE.molanp` for the MIT notice of
the baseline core and the repository-wide `LICENSE` (GPL-3.0) that governs
this fork's copy.

## What changed here

The upstream core compiled **one kernel profile per binary** (`profiles.h`,
selected with `-DIC_PROFILE_<name>`): a binary built for one firmware
refused to run on any other (`kernel ... does not match profile ...`).

This copy keeps the compiled profile as a fallback default (PD2571,
6.1.145-android14) but makes every kernel-specific number loadable at
runtime from the **extended ic-syms table**:

- `ic_syms.{c,h}` gained `ic_geo_load()` and `struct ic_geo`: the table may
  now carry `off.<name>=0xVALUE` geometry lines (struct sizes and field
  offsets) next to the classic `name=0xADDR` symbol lines.
- `timer98260.c` routes every profile constant through `G_*` accessors that
  prefer the table value and fall back to the compiled constant.
- The kernel gate moved after the table load and now also accepts a
  **table-driven run**: build banner matches `uname` AND all 16 essential
  geometry keys present. `IC_ALLOW_ANY_KERNEL` still force-bypasses.
- When the compiled profile does not match `uname`, `g_static_ok` is
  cleared: the slide is derived from the observed timer call site (2 MiB
  low21 rule) and every link address comes from the table — never from the
  profile's `STATIC_*` addresses of a different image.
- `defeat_vr()` prefers the staged table's `__tracepoint_sys_exit` over the
  profile constant (mixed runs: version matches, image differs).
- `t98260 info` reports `geom=<essential>/<total>` and `tblbuild=` so an
  app can preflight a table-driven run.

The GhostLock extractor emits the geometry block automatically from the
image's BTF (`--format ic-syms`), so parsing a full OTA / boot.img in the
app produces a complete table. The format is documented in
`docs/timerroot-config.md` at the repository root.

## Utilization paths (`ksu` vs `physrw`)

`t98260 ksu` and `t98260 physrw` share every stage up to the credential
switch (discovery, slide, SELinux permissive, vr de-tag) and the same
PAYLOAD_CMD handoff; only the form of the credential switch differs:

- `ksu` (default, the historical path): a full-capability forged cred is
  planted on the reclaimed timer node and `task->cred` is pointed at it.
  The forged refcounted sub-objects (user_ns / ucounts / group_info) come
  from kallsyms, the anchor table or the profile fallbacks.
- `physrw` (pipe-physrw window): the exploit process opens a pipe, stages
  4095 magic bytes into it, and the trace (already running for the leak)
  yields the pipe_buffer array VA (the `kcalloc(bytes_req 0x280)` record
  for this pid), the fill page pfn (its order-0 alloc) and — with
  `g_base` from the calibration vote — a VA->PA translation. Two
  rb_erase word writes (mode 3: an arbitrary 8-byte value at an
  arbitrary address) re-point `pipe_buffer[0].page` at any struct page
  (vmemmap 0xfffffffc00000000: every targeted image links at the 39-bit
  base) and reset `{offset,len}`, so pipe reads copy the target page out
  and merged pipe writes (PIPE_BUF_FLAG_CAN_MERGE) append into it. The
  window is validated against the staged magic page before use, the
  child's real cred is read and every uid word verified against the
  shell uid, and only then is the cred patched in place (zeros over
  uid..securebits + full caps). No forged object, no `task->cred` pointer
  swap, no refcounted sub-objects: the real cred keeps its user_ns /
  ucounts / group_info / security pointers, so the child can exit
  normally. The buffer is never fully drained (release would put_page
  the re-pointed page), and the fill page pointer is restored before the
  pipe closes so the refcount stays balanced.

## Build

```sh
# static executable (same as upstream)
./build.sh /tmp/t98260 pd2571

# packaged as a jniLib for the APK: the file name is the only difference —
# Android extracts any lib*.so from jniLibs, and the Shizuku runner stages
# it to /data/local/tmp and execs it there.
./build.sh app/src/main/jniLibs/arm64-v8a/libtimerroot.so pd2571
```

The Gradle build invokes the second form (`buildTimerRootNative` /
`prepareTimerRootJniLibs` in the root `build.gradle.kts`); CI builds it
with the same NDK as the GhostLock core.

## Tests

```sh
cc -Wall -Wextra -I. -DIC_SYMS_HAVE_ZLIB tests/geo_test.c ic_syms.c -lz -o geo_test
./geo_test tests/ic-syms-geo.txt
```

CI runs this host test on every build.

## Upstream layout kept as-is

`timer98260.c` (single-TU exploit), `ic_syms.c` (boot.img/Image/vmlinux/
System.map symbol recovery), `profiles.h` (compile-time profiles),
`anchors.h` / `extra_syms.h` (per-build link tables), `tools/` (porting
scripts: `make_port.py`, `derive_offsets.py`, `disasm_kernel.py`,
`verify_tables.py`).
