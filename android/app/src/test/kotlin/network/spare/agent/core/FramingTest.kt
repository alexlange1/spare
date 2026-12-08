package network.spare.agent.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.InputStream

class FramingTest {
    /** Returns at most [chunk] bytes per read, to exercise buffer boundaries. */
    private class Trickle(data: ByteArray, private val chunk: Int) : InputStream() {
        private val inner = ByteArrayInputStream(data)
        override fun read(): Int = inner.read()
        override fun read(b: ByteArray, off: Int, len: Int): Int = inner.read(b, off, minOf(len, chunk))
    }

    private fun lines(data: ByteArray, chunk: Int = Int.MAX_VALUE, max: Int = 1024): List<String> {
        val reader = LineReader(Trickle(data, chunk), max)
        return generateSequence { reader.readLine() }.toList()
    }

    @Test
    fun splitsLinesAcrossAnyChunking() {
        val data = "{\"id\":1}\n\n{\"id\":2,\"x\":\"é😀\"}\r\n   \n{\"id\":3}\n".toByteArray()
        val expected = listOf("{\"id\":1}", "{\"id\":2,\"x\":\"é😀\"}", "{\"id\":3}")
        for (chunk in listOf(1, 2, 3, 7, 64, Int.MAX_VALUE)) {
            assertEquals("chunk $chunk", expected, lines(data, chunk))
        }
    }

    @Test
    fun propertyRandomLinesSurviveRandomChunking() {
        val random = kotlin.random.Random(6)
        repeat(300) {
            val alphabet = listOf("a", "b", "{", "}", "\"", "é", "😀", " ", ":", ",")
            val expected = List(random.nextInt(0, 12)) {
                List(random.nextInt(1, 40)) { alphabet.random(random) }.joinToString("").trim().ifEmpty { "x" }
            }
            val data = expected.joinToString("") { line -> line + if (random.nextBoolean()) "\r\n" else "\n" }
            assertEquals(expected, lines(data.toByteArray(), chunk = random.nextInt(1, 17), max = 512))
        }
    }

    @Test
    fun partialLineAtEndOfStreamIsDropped() {
        assertEquals(listOf("a"), lines("a\nb".toByteArray()))
        assertEquals(emptyList<String>(), lines(ByteArray(0)))
    }

    @Test
    fun lineAtTheLimitIsAcceptedAndOneMoreByteIsNot() {
        val ok = "x".repeat(16)
        assertEquals(listOf(ok), lines("$ok\n".toByteArray(), chunk = 5, max = 16))
        assertThrows(ProtocolViolation::class.java) { lines("${ok}y\n".toByteArray(), chunk = 5, max = 16) }
        assertThrows(ProtocolViolation::class.java) { lines("${ok}yyyy".toByteArray(), chunk = 3, max = 16) }
    }

    @Test
    fun invalidUtf8IsAViolation() {
        val bad = byteArrayOf('['.code.toByte(), 0xC3.toByte(), ']'.code.toByte(), '\n'.code.toByte())
        assertThrows(ProtocolViolation::class.java) { lines(bad) }
    }

    @Test
    fun readerKeepsStateBetweenCalls() {
        val reader = LineReader(Trickle("one\ntwo\n".toByteArray(), 100), 64)
        assertEquals("one", reader.readLine())
        assertEquals("two", reader.readLine())
        assertNull(reader.readLine())
    }

    @Test
    fun lineWriterTerminatesWithExactlyOneNewline() {
        val bytes = LineWriter.encode(JsonWriter.plain(JsonValues.obj("text" to "a\nb")))
        val text = bytes.toString(Charsets.UTF_8)
        assertEquals("{\"text\":\"a\\nb\"}\n", text)
        assertEquals(1, text.count { it == '\n' })
        assertThrows(IllegalArgumentException::class.java) { LineWriter.encode("{\n}") }
    }
}
