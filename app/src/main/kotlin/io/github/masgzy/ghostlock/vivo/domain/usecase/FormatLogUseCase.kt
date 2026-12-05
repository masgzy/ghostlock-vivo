package io.github.masgzy.ghostlock.vivo.domain.usecase

import io.github.masgzy.ghostlock.vivo.domain.model.LogEntry
import io.github.masgzy.ghostlock.vivo.domain.model.LogTone

class FormatLogUseCase {
    operator fun invoke(line: String): LogEntry {
        val text = stripAnsi(if (line.endsWith('\n')) line else "$line\n")
        val body = text.replaceFirst(sourceTag, "")
        val marker = body.getOrNull(1).takeIf { body.startsWith('[') && body.getOrNull(2) == ']' }
        val message = body.replace(leadingTags, "").removePrefix("=== ")
        val tagged = text
            .removePrefix("<-> ")
            .removePrefix("<b> ")
            .removePrefix("<s> ")
            .removePrefix("<k> ")
            .removePrefix("<t> ")
            .removePrefix("<c> ")
        val tone = when {
            text.startsWith("<->") -> LogTone.Error
            text.startsWith("<b>") ->
                if (tagged.contains("connected") && !tagged.contains("disconnected")) {
                    LogTone.Success
                } else {
                    LogTone.Progress
                }

            text.startsWith("<s>") -> if (looksLikeError(tagged)) LogTone.Error else LogTone.Shizuku
            text.startsWith("<k>") ->
                if (tagged.startsWith("result:")) resultTone(tagged) else LogTone.Kotlin

            /* TimerRoot chain status lines (<t>) keep their own tone so the
             * two chains stay distinguishable in the shared log; relayed
             * t98260 output arrives raw and colors itself through the marker
             * rules below, exactly like the GhostLock native log. */
            text.startsWith("<t>") -> if (looksLikeError(tagged)) LogTone.Error else LogTone.TimerRoot
            /* Vendored ChaYeWuu backend chains (<c>): same color family as the
             * TimerRoot chain so the external-core runs stay distinguishable
             * from the Ghostlock native stages. */
            text.startsWith("<c>") -> if (looksLikeError(tagged)) LogTone.Error else LogTone.TimerRoot
            tagged.startsWith("result:") -> resultTone(tagged)
            isWriteRound(message) -> if (marker == '-' || marker == '!') LogTone.Error else LogTone.Progress
            marker == '+' -> LogTone.Success
            marker == '-' || marker == '!' -> LogTone.Error
            marker == '*' -> LogTone.Warning
            /* t98260 tmark stage lines: "[t] leak 1234 ms" — the sourceTag
             * regex already ate the [t] prefix, so match the raw text. */
            text.startsWith("[t] ") -> LogTone.Progress
            /* Tagged t98260 diagnostics whose payload says the attempt died
             * ("[cred] attempt=0 R=0 ... failed") read as errors, not info. */
            looksLikeError(message) -> LogTone.Error
            body.startsWith("error", ignoreCase = true) -> LogTone.Error
            body.startsWith("warning", ignoreCase = true) -> LogTone.Warning
            else -> LogTone.Default
        }
        return LogEntry(text, tone)
    }

    private fun isWriteRound(message: String): Boolean = listOf("W1", "W2", "W3", "Write 1").any(message::startsWith)

    private fun resultTone(text: String): LogTone =
        if (listOf("failed", "unsupported", "cancelled").any(text::contains)) LogTone.Error else LogTone.Success

    private fun looksLikeError(text: String): Boolean {
        val lower = text.lowercase()
        return lower.startsWith("error") ||
                listOf("fail", "cannot", "unable", "denied", "refus").any(lower::contains)
    }

    private fun stripAnsi(value: String): String = value.replace(ansi, "")

    private companion object {
        val ansi = Regex("\\u001B\\[[;\\d]*m")
        val sourceTag = Regex("^\\[[a-z]+]\\s+")
        val leadingTags = Regex("^(\\[[^]]+]\\s*)+")
    }
}
