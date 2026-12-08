package network.spare.agent.core

/**
 * A minimal JSON value model for the agent protocol (the app has no third-party dependencies, and
 * `org.json` is not usable in plain JVM unit tests).
 *
 * Integers are kept as [JsonInt] (exact `Long`); numbers with a fraction or exponent become [JsonDouble].
 * Objects keep insertion order; [JsonWriter] sorts keys where canonical output is required.
 */
sealed interface Json

/** A JSON object. Keys are unique; iteration follows insertion order. */
data class JsonObject(val fields: Map<String, Json>) : Json {
    operator fun get(key: String): Json? = fields[key]
}

/** A JSON array. */
data class JsonArray(val items: List<Json>) : Json

/** A JSON string. May hold any UTF-16 content; [JsonWriter] refuses lone surrogates. */
data class JsonString(val value: String) : Json

/** A JSON number without fraction or exponent, exactly representable as a `Long`. */
data class JsonInt(val value: Long) : Json

/** A JSON number with a fraction or exponent. Never allowed in canonical (signed) JSON. */
data class JsonDouble(val value: Double) : Json

/** `true` or `false`. */
data class JsonBool(val value: Boolean) : Json

/** `null`. */
data object JsonNull : Json

/** Raised when text is not valid JSON or uses a construct the agent refuses (duplicate keys, deep nesting). */
class JsonParseException(message: String) : IllegalArgumentException(message)

/** Builders that turn plain Kotlin values into [Json]. */
object JsonValues {
    /**
     * Convert `null`, [Json], [String], [Boolean], [Int], [Long], [Double], [List] and [Map] (string keys)
     * into a [Json] value. Anything else is a programming error.
     */
    fun of(value: Any?): Json = when (value) {
        null -> JsonNull
        is Json -> value
        is String -> JsonString(value)
        is Boolean -> JsonBool(value)
        is Int -> JsonInt(value.toLong())
        is Long -> JsonInt(value)
        is Double -> JsonDouble(value)
        is List<*> -> JsonArray(value.map { of(it) })
        is Map<*, *> -> JsonObject(
            value.entries.associate { (k, v) ->
                require(k is String) { "JSON object keys must be strings" }
                k to of(v)
            },
        )
        else -> throw IllegalArgumentException("cannot convert ${value::class.java.name} to JSON")
    }

    /** `jsonObject("a" to 1, "b" to listOf(true))`. */
    fun obj(vararg pairs: Pair<String, Any?>): JsonObject {
        val map = LinkedHashMap<String, Json>(pairs.size * 2)
        for ((key, value) in pairs) {
            require(map.put(key, of(value)) == null) { "duplicate key $key" }
        }
        return JsonObject(map)
    }
}

/**
 * Strict RFC 8259 parser. Rejects duplicate object keys, raw control characters in strings, integers
 * outside the `Long` range, non-finite numbers, trailing content and nesting deeper than [maxDepth].
 */
class JsonParser private constructor(private val text: String, private val maxDepth: Int) {
    private var pos = 0

    companion object {
        /** Default nesting limit; agent requests are at most three levels deep. */
        const val DEFAULT_MAX_DEPTH = 64

        /** Parse one complete JSON document. */
        fun parse(text: String, maxDepth: Int = DEFAULT_MAX_DEPTH): Json {
            val parser = JsonParser(text, maxDepth)
            parser.skipWhitespace()
            val value = parser.readValue(0)
            parser.skipWhitespace()
            if (parser.pos != text.length) parser.fail("trailing content")
            return value
        }
    }

    private fun fail(message: String): Nothing = throw JsonParseException("$message at offset $pos")

    private fun skipWhitespace() {
        while (pos < text.length) {
            when (text[pos]) {
                ' ', '\t', '\n', '\r' -> pos++
                else -> return
            }
        }
    }

    private fun readValue(depth: Int): Json {
        if (pos >= text.length) fail("unexpected end of input")
        return when (val c = text[pos]) {
            '{' -> readObject(depth + 1)
            '[' -> readArray(depth + 1)
            '"' -> JsonString(readString())
            't' -> readLiteral("true", JsonBool(true))
            'f' -> readLiteral("false", JsonBool(false))
            'n' -> readLiteral("null", JsonNull)
            else -> if (c == '-' || c in '0'..'9') readNumber() else fail("unexpected character '$c'")
        }
    }

    private fun readLiteral(word: String, value: Json): Json {
        if (!text.startsWith(word, pos)) fail("invalid literal")
        pos += word.length
        return value
    }

    private fun readObject(depth: Int): JsonObject {
        if (depth > maxDepth) fail("nesting deeper than $maxDepth")
        pos++ // '{'
        val fields = LinkedHashMap<String, Json>()
        skipWhitespace()
        if (peek() == '}') {
            pos++
            return JsonObject(fields)
        }
        while (true) {
            skipWhitespace()
            if (peek() != '"') fail("expected object key")
            val key = readString()
            skipWhitespace()
            expect(':')
            skipWhitespace()
            if (fields.put(key, readValue(depth)) != null) fail("duplicate key \"$key\"")
            skipWhitespace()
            when (peek()) {
                ',' -> pos++
                '}' -> {
                    pos++
                    return JsonObject(fields)
                }
                else -> fail("expected ',' or '}'")
            }
        }
    }

    private fun readArray(depth: Int): JsonArray {
        if (depth > maxDepth) fail("nesting deeper than $maxDepth")
        pos++ // '['
        val items = ArrayList<Json>()
        skipWhitespace()
        if (peek() == ']') {
            pos++
            return JsonArray(items)
        }
        while (true) {
            skipWhitespace()
            items.add(readValue(depth))
            skipWhitespace()
            when (peek()) {
                ',' -> pos++
                ']' -> {
                    pos++
                    return JsonArray(items)
                }
                else -> fail("expected ',' or ']'")
            }
        }
    }

    private fun peek(): Char? = if (pos < text.length) text[pos] else null

    private fun expect(c: Char) {
        if (peek() != c) fail("expected '$c'")
        pos++
    }

    private fun readString(): String {
        pos++ // opening quote
        val out = StringBuilder()
        while (true) {
            if (pos >= text.length) fail("unterminated string")
            val c = text[pos++]
            when {
                c == '"' -> return out.toString()
                c == '\\' -> out.append(readEscape())
                c < ' ' -> fail("raw control character in string")
                else -> out.append(c)
            }
        }
    }

    private fun readEscape(): Char {
        if (pos >= text.length) fail("unterminated escape")
        return when (val c = text[pos++]) {
            '"' -> '"'
            '\\' -> '\\'
            '/' -> '/'
            'b' -> '\b'
            'f' -> '\u000C'
            'n' -> '\n'
            'r' -> '\r'
            't' -> '\t'
            'u' -> readHex4()
            else -> fail("invalid escape '\\$c'")
        }
    }

    private fun readHex4(): Char {
        if (pos + 4 > text.length) fail("truncated \\u escape")
        var code = 0
        repeat(4) {
            val digit = Character.digit(text[pos++], 16)
            if (digit < 0) fail("invalid \\u escape")
            code = code * 16 + digit
        }
        return code.toChar()
    }

    private fun readNumber(): Json {
        val start = pos
        if (peek() == '-') pos++
        when (peek()) {
            '0' -> pos++
            in '1'..'9' -> while (peek()?.isAsciiDigit() == true) pos++
            else -> fail("invalid number")
        }
        var integral = true
        if (peek() == '.') {
            integral = false
            pos++
            readDigits()
        }
        if (peek() == 'e' || peek() == 'E') {
            integral = false
            pos++
            if (peek() == '+' || peek() == '-') pos++
            readDigits()
        }
        val literal = text.substring(start, pos)
        if (integral) {
            return JsonInt(literal.toLongOrNull() ?: fail("integer outside the 64-bit range"))
        }
        val value = literal.toDouble()
        if (!value.isFinite()) fail("number is not finite")
        return JsonDouble(value)
    }

    private fun readDigits() {
        if (peek()?.isAsciiDigit() != true) fail("expected digit")
        while (peek()?.isAsciiDigit() == true) pos++
    }

    private fun Char.isAsciiDigit(): Boolean = this in '0'..'9'
}
