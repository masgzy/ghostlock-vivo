package io.github.masgzy.ghostlock.vivo.data.ota

import io.github.masgzy.ghostlock.vivo.data.ota.zstd.ZstdInputStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.io.RandomAccessFile
import java.util.Locale
import kotlin.math.min

/**
 * High-performance streaming OTA partition extractor in pure Kotlin.
 * Downloads only the payload metadata and the blocks needed for boot and xbl_config.
 *
 * Memory model: every operation's data is streamed through [RangeChunkStream]
 * in fixed chunks, so the resident set stays flat no matter how large the
 * package or its partitions are. Only REPLACE_XZ still accumulates one
 * operation's compressed blob (bounded by [XZ_INPUT_LIMIT]) because the
 * pure-Kotlin [XzDecoder] consumes a whole buffer; the sizes that appear in
 * real packages stay well below the cap, and going over it is a clean
 * [IOException] instead of the heap-death the buffered path used to hit.
 */
object OtaPayloadExtractor {

    data class ExtractedPartitions(
        val bootFile: File,
        val xblConfigFile: File? = null,
        /**
         * `vendor_boot` when the payload carries it and the caller asked for
         * it. No offset is derived from this image on the Kotlin side: the
         * native runtime probes the vr.ko module out of its ramdisk, so this
         * is the image the app stages for that probe.
         */
        val vendorBootFile: File? = null,
        /**
         * `uefi` when it was the chosen physical-load source (no `xbl_config`
         * in the package). The runtime keeps this one to cross-check the
         * profile's physical base, so the caller stages it instead of deleting.
         */
        val uefiFile: File? = null,
    )

    private const val END_BYTES_SIZE = 65536
    private const val LOCAL_HEADER_PROBE_SIZE = 256

    /** One operation's compressed input ceiling on the buffered (XZ) path. */
    private const val XZ_INPUT_LIMIT = 768L shl 20

    /** Copy granularity between the range stream and the extent writer. */
    private const val COPY_BUFFER = 256 shl 10

    /** Chunk size of the buffered (XZ) drain loop. */
    private const val DRAIN_CHUNK = 2 shl 20

    /**
     * The physical-load sources are alternatives rather than complements: the
     * xbl_config FDT map is preferred and the uefi table is only pulled when
     * the package carries no xbl_config, so a parse never downloads both.
     */
    private val PhysSourceCandidates = listOf("xbl_config", "uefi")

    /** Everything a full-package parse may want, subject to the rules above. */
    val DefaultCandidates: Set<String> = setOf("boot", "vendor_boot", "xbl_config", "uefi")

    suspend fun extractPartitions(
        url: String,
        workDir: File,
        onLog: (String) -> Unit,
        wantVendorBoot: Boolean = true,
        candidates: Set<String> = DefaultCandidates,
        reader: HttpRangeReader = HttpRangeReader(),
    ): ExtractedPartitions {
        val fileLength = reader.fileLength(url) ?: throw IOException("Failed to connect or determine file length from URL")
        if (fileLength <= 0L) {
            throw IOException("Remote file length is zero or invalid")
        }

        onLog("locating payload metadata (file size: ${formatSize(fileLength)})...")

        /* Two full-package layouts exist. The A/B package (ota-type=AB)
         * centers on a stored payload.bin (CrAU) that update_engine consumes;
         * the legacy BLOCK package (ota-type=BLOCK) is a recovery zip whose
         * boot image is the direct `boot.img` entry and whose phys-load
         * sidecars live under firmware-update/ (xbl_config.elf,
         * uefi_sec.mbn). The central directory tells them apart before any
         * data is pulled: no payload.bin entry means the BLOCK path. */
        val zip = readZipDirectory(reader, url, fileLength, onLog)
        if (zip.directPayload) {
            return extractFromPayloadAt(reader, url, fileLength, 0L, workDir, onLog, wantVendorBoot, candidates)
        }
        val payloadEntry = zip.entries[PayloadBinUtils.PAYLOAD_ENTRY]
        if (payloadEntry == null) {
            return extractBlockPackage(reader, url, fileLength, zip, workDir, onLog, wantVendorBoot, candidates)
        }

        // 1. Determine payload.bin start offset within the file
        val payloadStart = entryDataOffset(reader, url, payloadEntry, PayloadBinUtils.PAYLOAD_ENTRY)
        onLog("located payload.bin in OTA zip at offset $payloadStart (${formatSize(payloadEntry.uncompressedSize)})")

        return extractFromPayloadAt(reader, url, fileLength, payloadStart, workDir, onLog, wantVendorBoot, candidates)
    }

    /** Shared A/B payload flow from one resolved payload.bin start offset. */
    private suspend fun extractFromPayloadAt(
        reader: HttpRangeReader,
        url: String,
        fileLength: Long,
        payloadStart: Long,
        workDir: File,
        onLog: (String) -> Unit,
        wantVendorBoot: Boolean,
        candidates: Set<String>,
    ): ExtractedPartitions {
        if (fileLength <= payloadStart) {
            throw IOException("payload start offset $payloadStart is outside the file")
        }

        val headerBytes =
            reader.read(url, payloadStart, PayloadBinUtils.HEADER_SIZE) ?: throw IOException("Failed to read payload.bin header at offset $payloadStart")
        val payloadHeader = PayloadBinUtils.parseHeader(headerBytes) ?: throw IOException("Invalid payload.bin header (missing CrAU magic)")

        // 3. Read manifest bytes
        val manifestStart = payloadStart + PayloadBinUtils.HEADER_SIZE
        if (payloadHeader.manifestSize > Int.MAX_VALUE) {
            throw IOException("Payload manifest size exceeds maximum supported memory (${payloadHeader.manifestSize} bytes)")
        }
        val manifest = reader.read(url, manifestStart, payloadHeader.manifestSize.toInt()) ?: throw IOException(
            "Failed to read payload manifest (${
                formatSize(payloadHeader.manifestSize)
            })"
        )

        // 4. Inspect available partitions
        val partitions = PayloadBinUtils.listPartitions(manifest)
        if ("boot" !in partitions) {
            throw IOException("Payload does not contain 'boot' partition (found: ${partitions.joinToString()})")
        }
        /* Decide from the manifest before any data is downloaded: only the
         * partitions this parse actually consumes are pulled, and the ones the
         * runtime does not keep are deleted by the caller afterwards. */
        val physSource = PhysSourceCandidates.firstOrNull { it in partitions && it in candidates }
        val want = buildList {
            add("boot")
            if (wantVendorBoot && "vendor_boot" in partitions && "vendor_boot" in candidates) {
                add("vendor_boot")
            }
            physSource?.let(::add)
        }
        onLog("analyzing partitions: ${want.joinToString(", ")}")
        if (wantVendorBoot && "vendor_boot" !in partitions) {
            onLog("vendor_boot: not present in this package")
        }

        val blockSize = PayloadBinUtils.blockSize(manifest)
        val dataBase = payloadStart + PayloadBinUtils.HEADER_SIZE + payloadHeader.manifestSize + payloadHeader.signatureSize

        // 5. Gather operations for the partitions
        val partitionOps = want.associateWith { name ->
            val ops = PayloadBinUtils.partitionOperations(manifest, name)
            if (ops.isEmpty()) throw IOException("Partition '$name' has no operations in payload")
            ops
        }

        val totalDownloadBytes = partitionOps.values.sumOf { ops -> ops.sumOf { it.dataLength } }
        var currentDownloadedBytes = 0L
        var lastLogTime = 0L

        fun reportProgress(force: Boolean = false) {
            val now = System.currentTimeMillis()
            if (force || now - lastLogTime >= 2000) {
                lastLogTime = now
                val percent = if (totalDownloadBytes > 0) {
                    currentDownloadedBytes.toDouble() / totalDownloadBytes * 100.0
                } else 0.0
                onLog(
                    "download: ${formatSize(currentDownloadedBytes)} / ${
                        formatSize(
                            totalDownloadBytes
                        )
                    } (" + String.format(Locale.US, "%.1f", percent) + "%)"
                )
            }
        }

        // 6. Extract partitions
        val timestamp = System.currentTimeMillis()
        var bootFile: File? = null
        var xblConfigFile: File? = null
        var vendorBootFile: File? = null
        var uefiFile: File? = null

        try {
            for ((name, ops) in partitionOps) {
                val outFile = File(workDir, "ghostlock_ota_${name}_$timestamp.img")
                when (name) {
                    "boot" -> bootFile = outFile
                    "vendor_boot" -> vendorBootFile = outFile
                    "uefi" -> uefiFile = outFile
                    else -> xblConfigFile = outFile
                }

                val totalSize = ops.flatMap { it.destExtents }.maxOfOrNull { (it.startBlock + it.numBlocks) * blockSize }
                    ?: throw IOException("Partition '$name' has zero length")

                withContext(Dispatchers.IO) {
                    /* Visible to the blocking fetch bridge so a cancelled parse
                     * stops at the next chunk instead of running the operation
                     * to its end. */
                    val job = coroutineContext[Job]
                    val fetchAt: (Long, Int) -> ByteArray? = { offset, size ->
                        if (job?.isActive == false) {
                            throw CancellationException("payload extraction cancelled")
                        }
                        runBlocking { reader.read(url, dataBase + offset, size) }
                    }

                    RandomAccessFile(outFile, "rw").use { raf ->
                        raf.setLength(totalSize)

                        for (op in ops) {
                            when (op.type) {
                                PayloadBinUtils.OP_ZERO, PayloadBinUtils.OP_DISCARD -> {
                                    // Already zero-filled by setLength
                                }

                                PayloadBinUtils.OP_REPLACE -> {
                                    /* Raw bytes straight from the wire into the
                                     * extents: no operation-sized buffer ever
                                     * exists. */
                                    val extents = ExtentOutputStream(raf, op.destExtents, blockSize)
                                    RangeChunkStream(op.dataLength) { position, size ->
                                        fetchAt(op.dataOffset + position, size)?.also { chunk ->
                                            currentDownloadedBytes += chunk.size
                                            reportProgress()
                                        }
                                    }.use { input ->
                                        extents.use { output ->
                                            input.copyTo(output, COPY_BUFFER)
                                        }
                                    }
                                }

                                PayloadBinUtils.OP_REPLACE_BZ -> {
                                    val extents = ExtentOutputStream(raf, op.destExtents, blockSize)
                                    RangeChunkStream(op.dataLength) { position, size ->
                                        fetchAt(op.dataOffset + position, size)?.also { chunk ->
                                            currentDownloadedBytes += chunk.size
                                            reportProgress()
                                        }
                                    }.use { input ->
                                        BZip2CompressorInputStream(input).use { decompressed ->
                                            extents.use { output ->
                                                decompressed.copyTo(output, COPY_BUFFER)
                                            }
                                        }
                                    }
                                }

                                PayloadBinUtils.OP_REPLACE_ZSTD -> {
                                    /* The op that killed the buffered path: a
                                     * vivo 8 GiB full package ships boot and
                                     * vendor_boot as single ZSTD blobs whose
                                     * decompressed size is hundreds of MiB.
                                     * The vendored decoder streams, so the
                                     * partition goes chunk-by-chunk onto disk
                                     * and nothing operation-sized is resident.
                                     * (Vendored from aircompressor with the
                                     * sun.misc.Unsafe.ARRAY_BYTE_BASE_OFFSET
                                     * static-field read replaced by
                                     * Unsafe.arrayBaseOffset(byte[].class) —
                                     * see data/ota/zstd/.) */
                                    val extents = ExtentOutputStream(raf, op.destExtents, blockSize)
                                    RangeChunkStream(op.dataLength) { position, size ->
                                        fetchAt(op.dataOffset + position, size)?.also { chunk ->
                                            currentDownloadedBytes += chunk.size
                                            reportProgress()
                                        }
                                    }.use { input ->
                                        ZstdInputStream(input).use { decompressed ->
                                            extents.use { output ->
                                                decompressed.copyTo(output, COPY_BUFFER)
                                            }
                                        }
                                    }
                                }

                                PayloadBinUtils.OP_REPLACE_XZ -> {
                                    if (op.dataLength > XZ_INPUT_LIMIT) {
                                        throw IOException(
                                            "REPLACE_XZ operation for $name is ${formatSize(op.dataLength)}; " +
                                                "the buffered XZ path supports up to ${formatSize(XZ_INPUT_LIMIT)}"
                                        )
                                    }
                                    val uncompressedSize = op.destExtents.sumOf { it.numBlocks } * blockSize
                                    if (uncompressedSize > Int.MAX_VALUE) {
                                        throw IOException(
                                            "REPLACE_XZ destination for $name (${formatSize(uncompressedSize)}) exceeds the decoder's buffer limit"
                                        )
                                    }
                                    val compressed = drainRange(fetchAt, op.dataOffset, op.dataLength, name)
                                    val decompressed = XzDecoder.decode(compressed, uncompressedSize.toInt())
                                    writeExtents(raf, decompressed, op.destExtents, blockSize)
                                    currentDownloadedBytes += op.dataLength
                                    reportProgress()
                                }

                                else -> {
                                    /* Differential operations (SOURCE_COPY,
                                     * PUFFDIFF, BROTLI_BSDIFF, ZUCCHINI,
                                     * LZ4DIFF_*) need the previous version's
                                     * partition data, which a package link
                                     * does not carry. Full OTA packages never
                                     * contain them; a delta/incremental
                                     * package must go through the full one. */
                                    throw IOException(
                                        "differential payload operation (type ${op.type}, ${PayloadBinUtils.opName(op.type)}) " +
                                            "in partition '$name'; remote parsing supports full OTA packages only — " +
                                            "use the full-package (全量包) link, or parse a local boot.img"
                                    )
                                }
                            }
                        }
                    }
                }
                onLog("extracted $name=${outFile.name} (${formatSize(outFile.length())}) from payload")
            }
            reportProgress(force = true)
            return ExtractedPartitions(bootFile!!, xblConfigFile, vendorBootFile, uefiFile)
        } catch (error: CancellationException) {
            cleanupPartial(bootFile, xblConfigFile, vendorBootFile, uefiFile)
            throw error
        } catch (error: Throwable) {
            /* Cleanup must also run for Errors (OOM and friends): the temp
             * images are half-written and useless, and leaving them behind is
             * what used to burn storage after a crash. */
            cleanupPartial(bootFile, xblConfigFile, vendorBootFile, uefiFile)
            throw error
        }
    }

    /** Deletes the partially written partition images of a failed extract. */
    private fun cleanupPartial(vararg files: File?) {
        files.forEach { it?.delete() }
    }

    /**
     * Reads one operation's whole compressed range into a single buffer (the
     * XZ decoder consumes complete streams). [length] is bounded by the
     * caller against [XZ_INPUT_LIMIT], so this is one allocation of exactly
     * the compressed size.
     */
    private fun drainRange(
        fetchAt: (Long, Int) -> ByteArray?,
        dataOffset: Long,
        length: Long,
        name: String,
    ): ByteArray {
        val out = ByteArray(length.toInt())
        var filled = 0L
        while (filled < length) {
            val want = min(DRAIN_CHUNK.toLong(), length - filled).toInt()
            val chunk = fetchAt(dataOffset + filled, want)
                ?: throw IOException("short read in REPLACE_XZ data for '$name' at +$filled")
            if (chunk.isEmpty()) {
                throw IOException("truncated REPLACE_XZ data for '$name' at +$filled")
            }
            System.arraycopy(chunk, 0, out, filled.toInt(), chunk.size)
            filled += chunk.size
        }
        return out
    }


    /**
     * Parses every central-directory entry (no name filter). The legacy BLOCK
     * package layout (recovery `.dat` + transfer lists, `ota-type=BLOCK`)
     * carries no payload.bin, so the package kind is decided by which entry
     * names exist: boot.img or the firmware-update sidecars vs payload.bin.
     * Mirrors ZipFileUtils.locateEntries minus the name filter.
     */
    private fun locateAllEntries(bytes: ByteArray): Map<String, ZipFileUtils.CdEntry> {
        val results = LinkedHashMap<String, ZipFileUtils.CdEntry>()
        var pos = 0
        while (pos + 46 <= bytes.size) {
            if ((bytes.getIntLe(pos).toLong() and 0xFFFFFFFFL) != 0x02014b50L) break

            val method = bytes.getShortLe(pos + 10).toInt() and 0xFFFF
            var compressedSize = bytes.getIntLe(pos + 20).toLong() and 0xFFFFFFFFL
            var uncompressedSize = bytes.getIntLe(pos + 24).toLong() and 0xFFFFFFFFL
            val fileNameLength = bytes.getShortLe(pos + 28).toInt() and 0xFFFF
            val extraFieldLength = bytes.getShortLe(pos + 30).toInt() and 0xFFFF
            val fileCommentLength = bytes.getShortLe(pos + 32).toInt() and 0xFFFF
            var localHeaderOffset = bytes.getIntLe(pos + 42).toLong() and 0xFFFFFFFFL

            val fileNameStartPos = pos + 46
            if (fileNameStartPos + fileNameLength > bytes.size) break

            val currentFileName = bytes.decodeToString(fileNameStartPos, fileNameStartPos + fileNameLength)
            val extraStart = fileNameStartPos + fileNameLength
            val extraEnd = minOf(extraStart + extraFieldLength, bytes.size)
            if (uncompressedSize == 0xFFFFFFFFL || compressedSize == 0xFFFFFFFFL || localHeaderOffset == 0xFFFFFFFFL) {
                var extraPos = extraStart
                while (extraPos + 4 <= extraEnd) {
                    val id = bytes.getShortLe(extraPos).toInt() and 0xFFFF
                    val size = bytes.getShortLe(extraPos + 2).toInt() and 0xFFFF
                    val dataStart = extraPos + 4
                    if (dataStart + size > extraEnd) break
                    if (id == 0x0001) {
                        var fieldPos = dataStart
                        if (uncompressedSize == 0xFFFFFFFFL && fieldPos + 8 <= dataStart + size) {
                            uncompressedSize = bytes.getLongLe(fieldPos); fieldPos += 8
                        }
                        if (compressedSize == 0xFFFFFFFFL && fieldPos + 8 <= dataStart + size) {
                            compressedSize = bytes.getLongLe(fieldPos); fieldPos += 8
                        }
                        if (localHeaderOffset == 0xFFFFFFFFL && fieldPos + 8 <= dataStart + size) {
                            localHeaderOffset = bytes.getLongLe(fieldPos)
                        }
                        break
                    }
                    extraPos = dataStart + size
                }
            }
            results[currentFileName] = ZipFileUtils.CdEntry(
                fileName = currentFileName,
                localHeaderOffset = localHeaderOffset,
                compressedSize = compressedSize,
                uncompressedSize = uncompressedSize,
                method = method,
            )
            pos = fileNameStartPos + fileNameLength + extraFieldLength + fileCommentLength
        }
        return results
    }

    private fun ByteArray.getIntLe(pos: Int): Int {
        return (this[pos].toInt() and 0xFF) or ((this[pos + 1].toInt() and 0xFF) shl 8) or
            ((this[pos + 2].toInt() and 0xFF) shl 16) or ((this[pos + 3].toInt() and 0xFF) shl 24)
    }

    private fun ByteArray.getShortLe(pos: Int): Int {
        return ((this[pos].toInt() and 0xFF) or ((this[pos + 1].toInt() and 0xFF) shl 8))
    }

    private fun ByteArray.getLongLe(pos: Int): Long {
        return (getIntLe(pos).toLong() and 0xFFFFFFFFL) or (getIntLe(pos + 4).toLong() shl 32)
    }

    /** Central-directory view of one package; `entries` keeps every name so
     * the caller can decide the layout (payload.bin vs boot.img) itself.
     * [directPayload] marks a bare payload.bin document (no zip wrapper). */
    data class ZipDirectory(
        val entries: Map<String, ZipFileUtils.CdEntry>,
        val directPayload: Boolean = false,
    )

    /** Reads the ZIP tail and central directory, returning every entry. The
     * caller decides whether the package is the A/B payload layout or the
     * legacy BLOCK layout; both need the same directory. */
    private suspend fun readZipDirectory(
        reader: HttpRangeReader, url: String, fileLength: Long, onLog: (String) -> Unit,
    ): ZipDirectory {
        // Probe head first: is it already a raw payload.bin?
        val headBytes = reader.read(url, 0L, 4)
        if (headBytes != null && headBytes.size >= 4 && headBytes.contentEquals(PayloadBinUtils.PAYLOAD_MAGIC)) {
            onLog("detected direct payload.bin")
            return ZipDirectory(emptyMap(), directPayload = true)
        }

        val tailSize = min(fileLength, END_BYTES_SIZE.toLong()).toInt()
        val tailBytes = reader.read(url, fileLength - tailSize, tailSize) ?: throw IOException("Failed to read ZIP tail from remote file")

        val cd = ZipFileUtils.locateCentralDirectory(tailBytes, fileLength)
        if (cd.offset < 0 || cd.size <= 0 || cd.offset + cd.size > fileLength) {
            throw IOException("Failed to locate ZIP Central Directory in remote file")
        }

        val cdBytes = reader.read(url, cd.offset, cd.size.toInt()) ?: throw IOException("Failed to read ZIP Central Directory (${cd.size} bytes)")
        val entries = locateAllEntries(cdBytes)
        if (entries.isEmpty()) {
            throw IOException("ZIP Central Directory carries no entries")
        }
        return ZipDirectory(entries)
    }

    /** Resolves one entry's data offset: its local file header plus the
     * header's own length (name + extra fields). */
    private suspend fun entryDataOffset(
        reader: HttpRangeReader, url: String, entry: ZipFileUtils.CdEntry, name: String,
    ): Long {
        val headerOffset = entry.localHeaderOffset
        val probeSize = LOCAL_HEADER_PROBE_SIZE
        val localHeaderBytes = reader.read(url, headerOffset, probeSize)
            ?: throw IOException("Failed to read local file header for $name")
        val internalOffset = ZipFileUtils.locateLocalFileOffset(localHeaderBytes)
        if (internalOffset <= 0) {
            throw IOException("Failed to parse local file header offset for $name")
        }
        return headerOffset + internalOffset
    }

    /**
     * Legacy BLOCK full package (ota-type=BLOCK, recovery `.dat` layout):
     * boot.img is a plain zip entry (usually Deflate), and the physical-load
     * sidecars are firmware-update/xbl_config.elf and firmware-update/
     * uefi_sec.mbn. There is no vendor_boot entry — GKI-era partitions live
     * inside the payload.bin layout only — and the vr.ko module a vivo
     * vendor_boot would carry is not extractable here without pulling the
     * multi-gigabyte vendor.new.dat splats, so the runtime vr probe keeps its
     * own on-device fallback. Entries stream through [RangeChunkStream]
     * exactly like the payload path: a Deflate entry inflates chunk-by-chunk
     * (ZIP entries carry raw deflate, so the inflater runs headerless), a
     * stored entry copies straight to disk.
     */
    private suspend fun extractBlockPackage(
        reader: HttpRangeReader,
        url: String,
        fileLength: Long,
        zip: ZipDirectory,
        workDir: File,
        onLog: (String) -> Unit,
        wantVendorBoot: Boolean,
        candidates: Set<String>,
    ): ExtractedPartitions {
        val bootEntry = zip.entries["boot.img"]
            ?: throw IOException(
                "Neither payload.bin nor boot.img found — not a full OTA package " +
                    "(a bare boot.img goes through the local-image parse instead)"
            )
        onLog("detected legacy BLOCK OTA package (recovery .dat layout, no payload.bin)")

        val xblEntry = zip.entries["firmware-update/xbl_config.elf"]
            ?.takeIf { "xbl_config" in candidates }
        val uefiEntry = zip.entries["firmware-update/uefi_sec.mbn"]
            ?.takeIf { "uefi" in candidates && xblEntry == null }
        if (wantVendorBoot) {
            onLog("vendor_boot: not present in this package layout (BLOCK packages predate GKI vendor_boot)")
        }

        val timestamp = System.currentTimeMillis()
        var bootFile: File? = null
        var xblConfigFile: File? = null
        var uefiFile: File? = null

        try {
            val jobs = buildList {
                add(Triple("boot", "boot.img", bootEntry))
                xblEntry?.let { add(Triple("xbl_config", "firmware-update/xbl_config.elf", it)) }
                uefiEntry?.let { add(Triple("uefi", "firmware-update/uefi_sec.mbn", it)) }
            }
            val totalBytes = jobs.sumOf { it.third.compressedSize }
            var doneBytes = 0L
            var lastLogTime = 0L
            fun reportProgress(force: Boolean = false) {
                val now = System.currentTimeMillis()
                if (force || now - lastLogTime >= 2000) {
                    lastLogTime = now
                    val percent = if (totalBytes > 0) doneBytes.toDouble() / totalBytes * 100.0 else 0.0
                    onLog(
                        "download: ${formatSize(doneBytes)} / ${formatSize(totalBytes)} (" +
                            String.format(Locale.US, "%.1f", percent) + "%)"
                    )
                }
            }

            for ((name, entryName, entry) in jobs) {
                val outFile = File(workDir, "ghostlock_ota_${name}_$timestamp.img")
                val dataStart = entryDataOffset(reader, url, entry, entryName)
                if (dataStart + entry.compressedSize > fileLength) {
                    throw IOException("entry $entryName overruns the package bounds")
                }
                withContext(Dispatchers.IO) {
                    val job = coroutineContext[Job]
                    val fetchAt: (Long, Int) -> ByteArray? = { offset, size ->
                        if (job?.isActive == false) {
                            throw CancellationException("block package extraction cancelled")
                        }
                        runBlocking { reader.read(url, dataStart + offset, size) }
                    }
                    val stream = RangeChunkStream(entry.compressedSize) { position, size ->
                        fetchAt(position, size)?.also { chunk ->
                            doneBytes += chunk.size
                            reportProgress()
                        }
                    }
                    val inflated = when (entry.method) {
                        0 -> stream
                        8 -> java.util.zip.InflaterInputStream(
                            stream,
                            java.util.zip.Inflater(true),
                            COPY_BUFFER.toInt(),
                        )

                        else -> throw IOException(
                            "entry $entryName uses unsupported compression method ${entry.method}"
                        )
                    }
                    inflated.use { input ->
                        java.io.FileOutputStream(outFile).use { output ->
                            input.copyTo(output, COPY_BUFFER)
                        }
                    }
                }
                if (outFile.length() != entry.uncompressedSize) {
                    onLog(
                        "warning: $name extracted ${outFile.length()} bytes, " +
                            "directory said ${entry.uncompressedSize}"
                    )
                }
                when (name) {
                    "boot" -> bootFile = outFile
                    "xbl_config" -> xblConfigFile = outFile
                    else -> uefiFile = outFile
                }
                onLog("extracted $name=${outFile.name} (${formatSize(outFile.length())}) from BLOCK package")
            }
            reportProgress(force = true)
            return ExtractedPartitions(
                bootFile = bootFile!!,
                xblConfigFile = xblConfigFile,
                vendorBootFile = null,
                uefiFile = uefiFile,
            )
        } catch (error: CancellationException) {
            cleanupPartial(bootFile, xblConfigFile, null, uefiFile)
            throw error
        } catch (error: Throwable) {
            cleanupPartial(bootFile, xblConfigFile, null, uefiFile)
            throw error
        }
    }

    private fun writeExtents(
        raf: RandomAccessFile, data: ByteArray, extents: List<PayloadBinUtils.Extent>, blockSize: Long
    ) {
        var dataOffset = 0
        for (extent in extents) {
            val extentBytes = (extent.numBlocks * blockSize).toInt()
            val end = min(dataOffset + extentBytes, data.size)
            if (dataOffset < end) {
                raf.seek(extent.startBlock * blockSize)
                raf.write(data, dataOffset, end - dataOffset)
                dataOffset = end
            }
        }
    }

    /**
     * Sequential writer over one operation's destination extents: bytes 0..n
     * land in extent 0, the next range in extent 1, and so on, with the file
     * position derived per extent. Producing more bytes than the extents hold
     * is a corrupt payload and throws; producing fewer leaves the tail
     * zero-filled (the file was pre-sized), matching the historic
     * [writeExtents] semantics.
     */
    private class ExtentOutputStream(
        private val raf: RandomAccessFile,
        private val extents: List<PayloadBinUtils.Extent>,
        private val blockSize: Long,
    ) : OutputStream() {

        /** Cumulative byte offset where each extent starts; last = capacity. */
        private val boundaries = LongArray(extents.size + 1)
        private var written = 0L

        /** Extent index of [written]; writes are sequential, so it only grows. */
        private var cursor = 0

        init {
            var acc = 0L
            extents.forEachIndexed { index, extent ->
                boundaries[index] = acc
                acc += extent.numBlocks * blockSize
            }
            boundaries[extents.size] = acc
        }

        override fun write(byte: Int) {
            write(byteArrayOf(byte.toByte()), 0, 1)
        }

        override fun write(buffer: ByteArray, offset: Int, length: Int) {
            if (length <= 0) return
            val capacity = boundaries[extents.size]
            if (written + length > capacity) {
                throw IOException(
                    "operation produced ${written + length} bytes but its destination extents hold only $capacity"
                )
            }
            var position = offset
            var remaining = length
            while (remaining > 0) {
                while (cursor < extents.size && written >= boundaries[cursor + 1]) cursor++
                val extentStart = boundaries[cursor]
                val take = min(remaining.toLong(), boundaries[cursor + 1] - written).toInt()
                raf.seek(extents[cursor].startBlock * blockSize + (written - extentStart))
                raf.write(buffer, position, take)
                written += take
                position += take
                remaining -= take
            }
        }
    }

    fun formatSize(bytes: Long): String {
        if (bytes < 0) return "0 B"
        val units = arrayOf("B", "KiB", "MiB", "GiB", "TiB")
        var value = bytes.toDouble()
        var unit = 0
        while (value >= 1024.0 && unit + 1 < units.size) {
            value /= 1024.0
            unit++
        }
        return String.format(Locale.US, "%.1f %s", value, units[unit])
    }
}
