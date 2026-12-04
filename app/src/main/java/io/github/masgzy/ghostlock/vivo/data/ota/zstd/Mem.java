/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.github.masgzy.ghostlock.vivo.data.ota.zstd;

/**
 * Unsafe-free memory primitives for the vendored zstd decoder — the second
 * patch layer on top of upstream aircompressor 2.0.2.
 *
 * <p>The first patch (see README.md) replaced the removed
 * {@code sun.misc.Unsafe.ARRAY_BYTE_BASE_OFFSET} static field with
 * {@code UnsafeUtil.BYTE_ARRAY_BASE_OFFSET} computed via
 * {@code Unsafe.arrayBaseOffset(byte[].class)}. That fixed the
 * {@code NoSuchFieldError}, but the decoder still drove every load and store
 * through {@code sun.misc.Unsafe} raw accessors — and the vivo target's ART
 * build carries no {@code copyMemory(Object, long, Object, long, long)}
 * either, so the first REPLACE_ZSTD operation then died with
 *
 * <pre>No virtual method copyMemory(Ljava/lang/Object;JLjava/lang/Object;JJ)V
 * in class Lsun/misc/Unsafe;</pre>
 *
 * <p>This class removes the Unsafe dependency entirely. Every base is a
 * {@code byte[]} and every address a plain 0-based array index:
 * {@link #BYTE_ARRAY_BASE_OFFSET} is pinned to zero so the upstream address
 * arithmetic carries over unchanged, and the multi-byte accessors assemble
 * bytes little-endian explicitly, so no alignment or platform-endianness
 * assumption is inherited. Multi-byte reads can never be out of bounds: the
 * decoder only issues them inside its documented slack (the literals buffer
 * is allocated with {@code MAX_BLOCK_SIZE + 8}, and wild copies stop 8 bytes
 * short of the window limit), so an index past the array does not exist in a
 * well-formed — or detected-corrupt — stream.
 */
final class Mem
{
    /**
     * Zero: with every base a {@code byte[]}, all upstream address math is
     * plain 0-based indexing.
     */
    public static final int BYTE_ARRAY_BASE_OFFSET = 0;

    /** Former name of {@link #BYTE_ARRAY_BASE_OFFSET} in upstream code. */
    public static final int ARRAY_BYTE_BASE_OFFSET = 0;

    private Mem() {}

    static byte getByte(Object base, long address)
    {
        return ((byte[]) base)[(int) address];
    }

    static void putByte(Object base, long address, byte value)
    {
        ((byte[]) base)[(int) address] = value;
    }

    static short getShort(Object base, long address)
    {
        byte[] b = (byte[]) base;
        int i = (int) address;
        return (short) ((b[i] & 0xFF) | ((b[i + 1] & 0xFF) << 8));
    }

    static void putShort(Object base, long address, short value)
    {
        byte[] b = (byte[]) base;
        int i = (int) address;
        b[i] = (byte) value;
        b[i + 1] = (byte) (value >>> 8);
    }

    static int getInt(Object base, long address)
    {
        byte[] b = (byte[]) base;
        int i = (int) address;
        return (b[i] & 0xFF)
                | ((b[i + 1] & 0xFF) << 8)
                | ((b[i + 2] & 0xFF) << 16)
                | ((b[i + 3] & 0xFF) << 24);
    }

    static void putInt(Object base, long address, int value)
    {
        byte[] b = (byte[]) base;
        int i = (int) address;
        b[i] = (byte) value;
        b[i + 1] = (byte) (value >>> 8);
        b[i + 2] = (byte) (value >>> 16);
        b[i + 3] = (byte) (value >>> 24);
    }

    static long getLong(Object base, long address)
    {
        byte[] b = (byte[]) base;
        int i = (int) address;
        return (b[i] & 0xFFL)
                | ((b[i + 1] & 0xFFL) << 8)
                | ((b[i + 2] & 0xFFL) << 16)
                | ((b[i + 3] & 0xFFL) << 24)
                | ((b[i + 4] & 0xFFL) << 32)
                | ((b[i + 5] & 0xFFL) << 40)
                | ((b[i + 6] & 0xFFL) << 48)
                | ((b[i + 7] & 0xFFL) << 56);
    }

    static void putLong(Object base, long address, long value)
    {
        byte[] b = (byte[]) base;
        int i = (int) address;
        b[i] = (byte) value;
        b[i + 1] = (byte) (value >>> 8);
        b[i + 2] = (byte) (value >>> 16);
        b[i + 3] = (byte) (value >>> 24);
        b[i + 4] = (byte) (value >>> 32);
        b[i + 5] = (byte) (value >>> 40);
        b[i + 6] = (byte) (value >>> 48);
        b[i + 7] = (byte) (value >>> 56);
    }

    /**
     * {@code sun.misc.Unsafe.copyMemory} is a memcpy with undefined overlap
     * semantics; the decoder only ever copies between distinct buffers, but a
     * same-array overlapping range is routed through a byte-wise loop anyway
     * so the shim is safe for every call shape.
     */
    static void copyMemory(Object srcBase, long srcAddress, Object destBase, long destAddress, long length)
    {
        if (length <= 0) {
            return;
        }
        byte[] src = (byte[]) srcBase;
        byte[] dest = (byte[]) destBase;
        int from = (int) srcAddress;
        int to = (int) destAddress;
        int size = (int) length;
        if (src == dest && from < to + size && to < from + size) {
            for (int i = 0; i < size; i++) {
                dest[to + i] = src[from + i];
            }
        }
        else {
            System.arraycopy(src, from, dest, to, size);
        }
    }
}
