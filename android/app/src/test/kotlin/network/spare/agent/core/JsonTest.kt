package network.spare.agent.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

class JsonTest {
    @Test
    fun parsesAllValueKinds() {
        val value = JsonParser.parse(""" { "a" : [1, -2, 0.5, 1e3, true, false, null, "x\u00e9\ud83d\ude00\n"] } """)
        val expected = JsonValues.obj(
            "a" to listOf(1L, -2L, 0.5, 1000.0, true, false, null, "x\u00e9\uD83D\uDE00\n"),
        )
        assertEquals(expected, value)
    }

    @Test
    fun rejectsMalformedInput() {
        val bad = listOf(
            "", "{", "[1,]", "{\"a\":1,}", "{\"a\" 1}", "01", "-", "1.", "1e", "+1", "\"\\x\"", "\"\\u12\"",
            "\"a\u0001\"", "tru", "nul", "{} {}", "{\"a\":1,\"a\":2}", "[9223372036854775808]", "[1e999]", "'a'",
        )
        for (text in bad) {
            assertThrows(text, JsonParseException::class.java) { JsonParser.parse(text) }
        }
    }

    @Test
    fun limitsNestingDepth() {
        val deep = "[".repeat(70) + "]".repeat(70)
        assertThrows(JsonParseException::class.java) { JsonParser.parse(deep) }
        val ok = "[".repeat(10) + "]".repeat(10)
        assertTrue(JsonParser.parse(ok) is JsonArray)
    }

    @Test
    fun longBoundariesParseExactly() {
        assertEquals(JsonInt(Long.MAX_VALUE), JsonParser.parse(Long.MAX_VALUE.toString()))
        assertEquals(JsonInt(Long.MIN_VALUE), JsonParser.parse(Long.MIN_VALUE.toString()))
    }

    @Test
    fun canonicalEscapesLikePython() {
        val value = JsonString("\"\\/\b\u000C\n\r\t\u0000\u001f\u007f\u2028é😀")
        assertEquals("\"\\\"\\\\/\\b\\f\\n\\r\\t\\u0000\\u001f\u007f\u2028é😀\"", JsonWriter.canonical(value))
    }

    @Test
    fun canonicalSortsKeysByCodePoint() {
        val value = JsonValues.obj("\uFFFF" to 1, "\uD83D\uDE00" to 2, "\uE000" to 3, "a" to 4, "" to 5, "aa" to 6)
        assertEquals("{\"\":5,\"a\":4,\"aa\":6,\"\uE000\":3,\"\uFFFF\":1,\"\uD83D\uDE00\":2}", JsonWriter.canonical(value))
    }

    @Test
    fun canonicalRefusesFloatsBigIntsAndLoneSurrogates() {
        val bad = listOf(
            JsonDouble(1.0),
            JsonInt(JsonWriter.MAX_SAFE_INT + 1),
            JsonInt(-JsonWriter.MAX_SAFE_INT - 1),
            JsonString("\uD83D"),
            JsonString("x\uDE00"),
            JsonValues.obj("\uD83D" to 1),
        )
        for (value in bad) {
            assertThrows(value.toString(), CanonicalJsonException::class.java) { JsonWriter.canonical(value) }
        }
        assertEquals("[9007199254740991,-9007199254740991]",
            JsonWriter.canonical(JsonValues.of(listOf(JsonWriter.MAX_SAFE_INT, -JsonWriter.MAX_SAFE_INT))))
    }

    @Test
    fun plainModeKeepsOrderAndAllowsDoubles() {
        val value = JsonValues.obj("z" to 36.5, "a" to null)
        assertEquals("{\"z\":36.5,\"a\":null}", JsonWriter.plain(value))
        assertThrows(CanonicalJsonException::class.java) { JsonWriter.plain(JsonDouble(Double.NaN)) }
    }

    @Test
    fun propertyPlainOutputParsesBackToTheSameValue() {
        val random = Random(1)
        repeat(2_000) {
            val value = randomValue(random, 0)
            assertEquals(value, JsonParser.parse(JsonWriter.plain(value)))
        }
    }

    @Test
    fun propertyCanonicalOutputIsIndependentOfKeyOrderAndIdempotent() {
        val random = Random(2)
        repeat(2_000) {
            val value = randomValue(random, 0, allowDoubles = false)
            val canonical = JsonWriter.canonical(value)
            assertEquals(canonical, JsonWriter.canonical(shuffleKeys(value, random)))
            assertEquals(canonical, JsonWriter.canonical(JsonParser.parse(canonical)))
            assertTrue(!canonical.contains('\n'))
        }
    }

    @Test
    fun propertyArbitraryTextEitherParsesOrRaisesJsonParseException() {
        val random = Random(4)
        val alphabet = "{}[]\",:.-+eE0123456789 \t\ntruefalsnul\\/ué"
        repeat(20_000) {
            val text = String(CharArray(random.nextInt(0, 24)) { alphabet[random.nextInt(alphabet.length)] })
            try {
                JsonParser.parse(text)
            } catch (e: JsonParseException) {
                // the only failure mode allowed for malformed input
            }
        }
    }

    private fun shuffleKeys(value: Json, random: Random): Json = when (value) {
        is JsonObject -> JsonObject(
            value.fields.entries.shuffled(random).associate { it.key to shuffleKeys(it.value, random) },
        )
        is JsonArray -> JsonArray(value.items.map { shuffleKeys(it, random) })
        else -> value
    }

    private fun randomValue(random: Random, depth: Int, allowDoubles: Boolean = true): Json {
        val kinds = if (depth < 3) 7 else 5
        return when (random.nextInt(kinds)) {
            0 -> JsonNull
            1 -> JsonBool(random.nextBoolean())
            2 -> JsonInt(random.nextLong(-JsonWriter.MAX_SAFE_INT, JsonWriter.MAX_SAFE_INT + 1))
            3 -> if (allowDoubles) JsonDouble(random.nextDouble(-1e6, 1e6)) else JsonInt(random.nextLong(-99, 99))
            4 -> JsonString(randomString(random))
            5 -> JsonArray(List(random.nextInt(4)) { randomValue(random, depth + 1, allowDoubles) })
            else -> JsonObject(
                (0 until random.nextInt(5)).associate {
                    randomString(random) to randomValue(random, depth + 1, allowDoubles)
                },
            )
        }
    }

    private fun randomString(random: Random): String = buildString {
        repeat(random.nextInt(8)) {
            val codePoint = when (random.nextInt(5)) {
                0 -> random.nextInt(0, 0x20)
                1 -> random.nextInt(0x20, 0x7F)
                2 -> random.nextInt(0x80, 0xD800)
                3 -> random.nextInt(0xE000, 0x10000)
                else -> random.nextInt(0x10000, 0x110000)
            }
            appendCodePoint(codePoint)
        }
    }
}
