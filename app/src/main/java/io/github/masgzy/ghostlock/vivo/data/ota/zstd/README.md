# Vendored zstd streaming decoder (from aircompressor 2.0.2)

These 22 files are the decode closure of `io.airlift:aircompressor` 2.0.2's
zstd package (Apache License 2.0; original headers kept in every file,
upstream at https://github.com/airlift/aircompressor, tag 2.0.2), vendored by
`/home/z/my-project/scripts/vendor_aircompressor_zstd.py`.

## Why vendor instead of depending on the artifact

`ZstdInputStream` and five of its dependencies statically import
`sun.misc.Unsafe.ARRAY_BYTE_BASE_OFFSET`. That is a `getstatic` link of a
public static final int: javac inlines it on desktop JVMs (so the artifact
works everywhere it is normally tested), but ART resolves it at runtime — and
newer ART builds (the vivo full-package target among them) no longer carry the
field. The first REPLACE_ZSTD operation of a remote OTA parse then died with

```
No field ARRAY_BYTE_BASE_OFFSET of type I in class Lsun/misc/Unsafe;
or its superclasses
```

which the parse funnel reported as a clean failure after the earlier OOM fix.
Up to and including aircompressor 2.0.3 (latest at vendoring time) the import
is unchanged, so a version bump cannot fix it.

## The patch

Exactly one semantic change: `ARRAY_BYTE_BASE_OFFSET` (the removed Unsafe
static field) is replaced by `UnsafeUtil.BYTE_ARRAY_BASE_OFFSET`, an int
assigned in UnsafeUtil's static block **after** `theUnsafe` is obtained:

```java
BYTE_ARRAY_BASE_OFFSET = UNSAFE.arrayBaseOffset(byte[].class);
```

`Unsafe.arrayBaseOffset(byte[].class)` is the accessor the field was a
constant for; it exists on every ART and JVM this app runs on and returns the
identical value. Everything else — including the `theUnsafe` / `Buffer.address`
reflection in UnsafeUtil, which still resolves fine on those ART builds — is
upstream code, unmodified. Package renamed to
`io.github.masgzy.ghostlock.vivo.data.ota.zstd` so it cannot collide with the
test-scoped aircompressor artifact that still provides the zstd *compressor*
used to build unit-test fixtures.

## Patch layer 2: no Unsafe at all (`Mem`)

The first layer fixed the `NoSuchFieldError`, but the decoder still drove
every load and store through `sun.misc.Unsafe` raw accessors — and the vivo
target's ART build carries no `copyMemory(Object, long, Object, long, long)`
either. The first REPLACE_ZSTD operation of a remote OTA parse then died
mid-download with

```
No virtual method copyMemory(Ljava/lang/Object;JLjava/lang/Object;JJ)V
in class Lsun/misc/Unsafe; or its super classes
```

Layer 2 removes the Unsafe dependency entirely:

- `UnsafeUtil.java` (and its `IncompatibleJvmException`) are deleted.
- A new `Mem.java` provides every primitive the decoder used —
  `getByte/putByte/getShort/putShort/getInt/putInt/getLong/putLong/
  copyMemory` — as plain `byte[]` indexing, with multi-byte values assembled
  little-endian explicitly (no alignment or platform-endianness
  assumption inherited).
- `Mem.BYTE_ARRAY_BASE_OFFSET` is pinned to **zero**, so every upstream
  address becomes a plain 0-based array index and all address arithmetic
  carries over unchanged; `ARRAY_BYTE_BASE_OFFSET` is aliased to it.
- Every `UNSAFE.xxx(...)` call site becomes `Mem.xxx(...)` via a mechanical
  `\bUNSAFE\.` -> `Mem.` rewrite; no call-site logic changed.

Out-of-bounds safety: the decoder only issues multi-byte accesses inside its
documented slack (the literals buffer is allocated with `MAX_BLOCK_SIZE + 8`,
and wild copies stop 8 bytes short of the window limit), which was verified
line by line for both patch layers — a well-formed or detected-corrupt
stream can never index past the array.

Coverage: `app/src/test/kotlin/.../data/ota/VendoredZstdTest.kt` cross-checks
the decoder against two oracles — reference frames produced by libzstd via
python-zstandard (levels 1–19, content-checksum frames, >64 KiB long-window
matches, RLE-heavy, multi-block, concatenated and empty frames, 8/31/32/33-byte
edge sizes), and frames compressed by the stock aircompressor compressor kept
on the test classpath.
