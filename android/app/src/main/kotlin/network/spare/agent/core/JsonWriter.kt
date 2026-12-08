package network.spare.agent.core

/** Raised for values that cannot be written: floats or big integers in canonical mode, lone surrogates. */
class CanonicalJsonException(message: String) : IllegalArgumentException(message)

/**
 * JSON serialisation, byte-identical to the Python reference.
 *
 * Canonical mode reproduces `spare.crypto.canonical.dumps`, i.e. Python's
 * `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")` with the
 * Spare value rules: object keys sorted by Unicode code point (Python's `str` order, which differs from
 * UTF-16 order for characters above U+FFFF), no floats, integers within +/-(2^53 - 1), and Python's
 * string escaping (`\" \\ \b \f \n \r \t`, other C0 controls as lower-case `\u00xx`, everything else raw).
 *
 * Plain mode (protocol responses) keeps insertion order and also allows finite doubles.
 * Neither mode ever emits a raw line feed, so the output is safe for JSON-lines framing.
 */
object JsonWriter {
    /** Largest integer every JSON implementation round-trips exactly. */
    const val MAX_SAFE_INT: Long = (1L shl 53) - 1

    /** Canonical UTF-8 bytes of [value], for everything that is signed or hashed. */
    fun canonicalBytes(value: Json): ByteArray = canonical(value).toByteArray(Charsets.UTF_8)

    /** Canonical text of [value]. */
    fun canonical(value: Json): String = StringBuilder().also { write(it, value, canonical = true, "$") }.toString()

    /** Compact text of [value] in insertion order; doubles allowed. */
    fun plain(value: Json): String = StringBuilder().also { write(it, value, canonical = false, "$") }.toString()

    /** Orders strings by Unicode code point, as Python compares `str`. */
    val CODE_POINT_ORDER: Comparator<String> = Comparator { a, b -> compareCodePoints(a, b) }

    private fun write(out: StringBuilder, value: Json, canonical: Boolean, path: String) {
        when (value) {
            is JsonNull -> out.append("null")
            is JsonBool -> out.append(if (value.value) "true" else "false")
            is JsonInt -> {
                if (canonical && (value.value > MAX_SAFE_INT || value.value < -MAX_SAFE_INT)) {
                    throw CanonicalJsonException("$path: integer outside +/-(2^53 - 1)")
                }
                out.append(value.value)
            }
            is JsonDouble -> {
                if (canonical) throw CanonicalJsonException("$path: floats are not allowed in signed objects")
                if (!value.value.isFinite()) throw CanonicalJsonException("$path: non-finite number")
                out.append(value.value.toString())
            }
            is JsonString -> writeString(out, value.value, path)
            is JsonArray -> {
                out.append('[')
                value.items.forEachIndexed { i, item ->
                    if (i > 0) out.append(',')
                    write(out, item, canonical, "$path[$i]")
                }
                out.append(']')
            }
            is JsonObject -> {
                out.append('{')
                val keys = if (canonical) value.fields.keys.sortedWith(CODE_POINT_ORDER) else value.fields.keys
                keys.forEachIndexed { i, key ->
                    if (i > 0) out.append(',')
                    writeString(out, key, "$path.<key>")
                    out.append(':')
                    write(out, value.fields.getValue(key), canonical, "$path.$key")
                }
                out.append('}')
            }
        }
    }

    private fun writeString(out: StringBuilder, s: String, path: String) {
        out.append('"')
        var i = 0
        while (i < s.length) {
            val c = s[i]
            when {
                c == '"' -> out.append("\\\"")
                c == '\\' -> out.append("\\\\")
                c == '\n' -> out.append("\\n")
                c == '\r' -> out.append("\\r")
                c == '\t' -> out.append("\\t")
                c == '\b' -> out.append("\\b")
                c == '\u000C' -> out.append("\\f")
                c < ' ' -> out.append("\\u00").append(HEX[c.code shr 4]).append(HEX[c.code and 0xF])
                Character.isHighSurrogate(c) -> {
                    if (i + 1 >= s.length || !Character.isLowSurrogate(s[i + 1])) {
                        throw CanonicalJsonException("$path: lone surrogate in string")
                    }
                    out.append(c).append(s[i + 1])
                    i++
                }
                Character.isLowSurrogate(c) -> throw CanonicalJsonException("$path: lone surrogate in string")
                else -> out.append(c)
            }
            i++
        }
        out.append('"')
    }

    private fun compareCodePoints(a: String, b: String): Int {
        var i = 0
        var j = 0
        while (i < a.length && j < b.length) {
            val ca = a.codePointAt(i)
            val cb = b.codePointAt(j)
            if (ca != cb) return ca.compareTo(cb)
            i += Character.charCount(ca)
            j += Character.charCount(cb)
        }
        return (a.length - i).compareTo(b.length - j)
    }

    private val HEX = "0123456789abcdef".toCharArray()
}
