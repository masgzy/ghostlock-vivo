package io.github.masgzy.ghostlock.vivo.data.ota

import io.github.masgzy.ghostlock.vivo.data.ota.zstd.ZstdInputStream
import io.airlift.compress.zstd.ZstdCompressor
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.MessageDigest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Coverage for the vendored Unsafe-free zstd decoder
 * (io.github.masgzy.ghostlock.vivo.data.ota.zstd).
 *
 * Two independent oracles are used: (1) frames produced by the reference C
 * implementation — content-checksum frames, long-window matches, RLE-heavy
 * and multi-block payloads, sizes straddling the decoder's internal buffer
 * edges ([ZstdFixtures]) — and (2) a cross check against the stock aircompressor
 * compressor, which stays available on the test classpath only: it compresses,
 * the vendored code decodes. The read patterns force every state machine
 * path of the incremental decompressor (single byte, odd small buffers,
 * whole-buffer reads).
 */
class VendoredZstdTest {

    private fun sha256(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    private fun decodeAll(frame: ByteArray): ByteArray =
        ZstdInputStream(ByteArrayInputStream(frame)).use { it.readBytes() }

    private fun shaHex(data: ByteArray) = sha256(data)

    /* ---- oracle 1: reference frames, digest-verified ---- */

    @Test
    fun referenceFixturesDecode() {
        val cases = listOf(
            Triple(ZstdFixtures.checksumMixedFrame, ZstdFixtures.checksumMixedLen, ZstdFixtures.checksumMixedSha),
            Triple(ZstdFixtures.noChecksumFrame, ZstdFixtures.noChecksumLen, ZstdFixtures.noChecksumSha),
            Triple(ZstdFixtures.longWindowFrame, ZstdFixtures.longWindowLen, ZstdFixtures.longWindowSha),
            Triple(ZstdFixtures.rleHeavyFrame, ZstdFixtures.rleHeavyLen, ZstdFixtures.rleHeavySha),
            Triple(ZstdFixtures.multiblockFrame, ZstdFixtures.multiblockLen, ZstdFixtures.multiblockSha),
            Triple(ZstdFixtures.tiny8Frame, ZstdFixtures.tiny8Len, ZstdFixtures.tiny8Sha),
            Triple(ZstdFixtures.tiny31Frame, ZstdFixtures.tiny31Len, ZstdFixtures.tiny31Sha),
            Triple(ZstdFixtures.tiny32Frame, ZstdFixtures.tiny32Len, ZstdFixtures.tiny32Sha),
            Triple(ZstdFixtures.tiny33Frame, ZstdFixtures.tiny33Len, ZstdFixtures.tiny33Sha),
            Triple(ZstdFixtures.twoFramesFrame, ZstdFixtures.twoFramesLen, ZstdFixtures.twoFramesSha),
        )
        for ((frame, length, digest) in cases) {
            val decoded = decodeAll(frame)
            assertEquals("decoded length of frame ($length bytes expected)", length, decoded.size.toLong())
            assertEquals("decoded digest", digest, shaHex(decoded))
        }
    }

    @Test
    fun emptyFrameReadsEof() {
        ZstdInputStream(ByteArrayInputStream(ZstdFixtures.emptyFrame)).use { stream ->
            assertEquals(-1, stream.read())
            val buffer = ByteArray(16)
            assertEquals(-1, stream.read(buffer))
            assertEquals(0, stream.read(buffer, 0, 0))
        }
    }

    /* ---- oracle 2: stock airlift compressor vs vendored decoder ---- */

    /* ZstdCompressor is the public entry and compresses at its default
     * level; the reference-C fixtures already cover levels 1..19. */
    private fun airliftCompress(data: ByteArray, level: Int): ByteArray {
        val compressor = ZstdCompressor()
        val output = ByteArray(compressor.maxCompressedLength(data.size))
        val size = compressor.compress(data, 0, data.size, output, 0, output.size)
        return output.copyOf(size)
    }

    private fun airliftRoundTrip(name: String, level: Int, data: ByteArray) {
        val decoded = decodeAll(airliftCompress(data, level))
        assertEquals("$name (level $level) length", data.size, decoded.size)
        if (data.size <= 1 shl 20) {
            assertArrayEquals("$name (level $level) bytes", data, decoded)
        } else {
            assertEquals("$name (level $level) digest", sha256(data), sha256(decoded))
        }
    }

    @Test
    fun crossCheckAgainstAirliftCompressor() {
        val text = buildString {
            repeat(20_000) { i ->
                append("ghostlock-").append(i and 0xFF).append(' ')
                if (i % 7 == 0) append("payload.bin zstd tracefs kmem ")
            }
        }.toByteArray()
        val random = java.util.Random(0xC0FFEE).let { rng ->
            ByteArray(300_000).also { rng.nextBytes(it) }
        }
        val sparse = ByteArray(500_000).also {
            java.util.Random(98260).let { rng ->
                var i = 0
                while (i < it.size) {
                    if (rng.nextInt(4) == 0) {
                        System.arraycopy(random, 0, it, i, minOf(64, it.size - i))
                    }
                    i += 64
                }
            }
        }
        for (level in intArrayOf(1, 3, 9, 17)) {
            airliftRoundTrip("text", level, text)
            airliftRoundTrip("random", level, random)
            airliftRoundTrip("sparse", level, sparse)
        }
    }

    /* ---- read patterns through the incremental state machine ---- */

    @Test
    fun singleByteReadsMatchBulk() {
        val frame = ZstdFixtures.checksumMixedFrame
        val bulk = decodeAll(frame)
        ZstdInputStream(ByteArrayInputStream(frame)).use { stream ->
            for (i in bulk.indices) {
                assertEquals("byte $i", bulk[i].toInt() and 0xFF, stream.read())
            }
            assertEquals(-1, stream.read())
        }
    }

    @Test
    fun oddSmallBufferReadsMatchBulk() {
        val frame = ZstdFixtures.multiblockFrame
        val bulk = decodeAll(frame)
        ZstdInputStream(ByteArrayInputStream(frame)).use { stream ->
            var offset = 0
            val chunk = ByteArray(7)
            while (offset < bulk.size) {
                val read = stream.read(chunk, 0, minOf(7, bulk.size - offset))
                assertTrue("expected a positive read", read > 0)
                for (j in 0 until read) {
                    assertEquals("byte ${offset + j}", bulk[offset + j], chunk[j])
                }
                offset += read
            }
            assertEquals(-1, stream.read(chunk, 0, 7))
        }
    }

    @Test
    fun availableThenReadsWholeFrame() {
        ZstdInputStream(ByteArrayInputStream(ZstdFixtures.rleHeavyFrame)).use { stream ->
            /* available() is 0 until the first read has fed the decoder; after
             * a read it reports the pending output without going negative. */
            assertEquals(0, stream.available())
            val sink = ByteArray(64)
            assertTrue(stream.read(sink) > 0)
            while (true) {
                val read = stream.read(sink)
                if (read < 0) break
                assertTrue(stream.available() >= 0)
            }
        }
    }

    /* ---- corruption and truncation behavior ---- */

    @Test(expected = IOException::class)
    fun truncatedFrameFails() {
        val frame = ZstdFixtures.checksumMixedFrame
        val truncated = frame.copyOf(frame.size / 2)
        ZstdInputStream(ByteArrayInputStream(truncated)).use { stream ->
            stream.readBytes()
        }
    }

    @Test
    fun checksumMismatchFails() {
        val frame = ZstdFixtures.checksumMixedFrame.copyOf()
        // the checksum is the last 4 bytes of the frame; corrupt one of them
        frame[frame.size - 2] = (frame[frame.size - 2].toInt() xor 0x5A).toByte()
        try {
            ZstdInputStream(ByteArrayInputStream(frame)).use { it.readBytes() }
            throw AssertionError("expected a checksum failure")
        } catch (expected: io.github.masgzy.ghostlock.vivo.data.ota.zstd.MalformedInputException) {
            /* upstream surfaces decode failures as this unchecked exception
             * rather than wrapping them in an IOException */
            assertTrue(
                "unexpected message: ${expected.message}",
                expected.message!!.contains("checksum", ignoreCase = true),
            )
        }
    }
}
