package network.spare.agent.core

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** The peer broke the framing (line too long, invalid UTF-8) or sent a frame that cannot be answered. */
class ProtocolViolation(message: String) : Exception(message)

/**
 * Reads `\n`-terminated UTF-8 lines of at most [maxLineBytes] bytes (excluding the terminator).
 * A trailing `\r` is dropped, blank lines are skipped, and a partial line at end of stream is discarded.
 */
class LineReader(private val input: InputStream, private val maxLineBytes: Int = Protocol.MAX_LINE_BYTES) {
    private val buffer = ByteArray(64 * 1024)
    private var start = 0
    private var end = 0
    private val line = ByteArrayOutputStream()

    /** The next non-blank line, or null at end of stream. Throws [ProtocolViolation] on a framing error. */
    fun readLine(): String? {
        while (true) {
            val raw = readRawLine() ?: return null
            val text = decode(raw)
            if (text.isNotBlank()) return text
        }
    }

    private fun readRawLine(): ByteArray? {
        line.reset()
        while (true) {
            if (start == end) {
                val n = input.read(buffer)
                if (n < 0) return null
                start = 0
                end = n
            }
            var i = start
            while (i < end && buffer[i] != NEWLINE) i++
            if (line.size() + (i - start) > maxLineBytes) {
                throw ProtocolViolation("line longer than $maxLineBytes bytes")
            }
            line.write(buffer, start, i - start)
            if (i < end) {
                start = i + 1
                val bytes = line.toByteArray()
                return if (bytes.isNotEmpty() && bytes.last() == CARRIAGE_RETURN) bytes.copyOf(bytes.size - 1) else bytes
            }
            start = end
        }
    }

    private fun decode(bytes: ByteArray): String = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (e: CharacterCodingException) {
        throw ProtocolViolation("line is not valid UTF-8")
    }

    private companion object {
        const val NEWLINE = '\n'.code.toByte()
        const val CARRIAGE_RETURN = '\r'.code.toByte()
    }
}

/** Terminates one JSON text (which never contains a raw line feed) as a UTF-8 line. */
object LineWriter {
    fun encode(json: String): ByteArray {
        require('\n' !in json) { "a JSON line must not contain a raw line feed" }
        return (json + "\n").toByteArray(Charsets.UTF_8)
    }
}
