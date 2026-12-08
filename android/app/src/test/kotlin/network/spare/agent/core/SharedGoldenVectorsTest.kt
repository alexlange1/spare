package network.spare.agent.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Byte equality against the repository's shared vectors, `tests/protocol/golden_vectors.json` (format
 * `spare-golden/1`, written by `tests/protocol/golden.py`). Gradle passes the path in the system property
 * [PROPERTY]; otherwise the file is searched upwards from the working directory. Vectors for functions the
 * agent does not implement (ledger commitments, frames, device ids) are skipped by name.
 */
class SharedGoldenVectorsTest {
    private val vectors: List<JsonObject> = run {
        val file = locate() ?: throw AssertionError("tests/protocol/golden_vectors.json not found; set -D$PROPERTY")
        val root = JsonParser.parse(file.readText(Charsets.UTF_8)) as JsonObject
        assertEquals(JsonString("spare-golden/1"), root["format"])
        (root["vectors"] as JsonArray).items.map { it as JsonObject }
    }

    @Test
    fun everyAgentFunctionIsCoveredAndMatches() {
        val checked = HashSet<String>()
        for (vector in vectors) {
            val function = vector.str("function")
            val inputs = vector["inputs"] as JsonObject
            val name = vector.str("name")
            when (function) {
                "enroll_challenge" -> assertHex(vector, Preimages.enrollChallenge(inputs.str("miner_hotkey")))
                "serial_challenge" -> assertHex(
                    vector,
                    Preimages.serialChallenge(
                        inputs.str("anchor_block_hash_hex"), inputs.str("miner_hotkey"),
                        inputs.hex("identity_spki_der_hex"), (inputs["id_flags"] as JsonInt).value.toInt(),
                    ),
                )
                "bundle_preimage" -> assertHex(
                    vector,
                    Preimages.bundle(
                        inputs.str("anchor_block_hash_hex"), inputs.str("miner_hotkey"), inputs.hex("serial_spki_der_hex"),
                    ),
                )
                "nonce_preimage" -> assertHex(
                    vector,
                    Preimages.nonce(inputs.str("nonce_hex"), inputs.str("validator_hotkey"), inputs.str("device_pub")),
                )
                "device_pub_from_spki" ->
                    assertEquals(name, vector.str("output"), Preimages.devicePub(inputs.hex("spki_der_hex")))
                "receipt_preimage" -> assertHex(vector, Preimages.receipt(body(inputs["body"] as JsonObject)))
                "canonical_receipt_body" ->
                    assertCanonical(vector, JsonWriter.canonicalBytes(body(inputs["body"] as JsonObject).toJson()))
                "canonical_json" -> assertCanonical(vector, JsonWriter.canonicalBytes(inputs["value"]!!))
                "canonical_ledger_leaf" -> assertCanonical(vector, JsonWriter.canonicalBytes(inputs["leaf"]!!))
                "canonical_period_header" -> assertCanonical(vector, JsonWriter.canonicalBytes(inputs["header"]!!))
                else -> continue
            }
            checked.add(function)
        }
        assertTrue("missing vectors: ${AGENT_FUNCTIONS - checked}", checked.containsAll(AGENT_FUNCTIONS))
    }

    private fun assertHex(vector: JsonObject, actual: ByteArray) =
        assertArrayEquals(vector.str("name"), vector.hex("output_hex"), actual)

    private fun assertCanonical(vector: JsonObject, actual: ByteArray) {
        assertEquals(vector.str("name"), vector.str("output_utf8"), actual.toString(Charsets.UTF_8))
        assertEquals(vector.str("name"), vector.str("sha256_hex"), Codec.hex(Codec.sha256(actual)))
    }

    private fun body(json: JsonObject): ReceiptBody = ReceiptBody(
        kind = ReceiptKind.entries.single { it.wire == json.str("kind") },
        leaseId = json.str("lease_id"),
        devicePub = json.str("device_pub"),
        minerHotkey = json.str("miner_hotkey"),
        seq = (json["seq"] as JsonInt).value,
        tMs = (json["t_ms"] as JsonInt).value,
        servedMs = (json["served_ms"] as JsonInt).value,
        gatewayNonce = json.str("gateway_nonce"),
    ).also { assertEquals(JsonInt(ReceiptBody.VERSION.toLong()), json["v"]) }

    private fun JsonObject.str(key: String): String = (this[key] as JsonString).value
    private fun JsonObject.hex(key: String): ByteArray = Codec.unhex(str(key))

    private fun locate(): File? {
        System.getProperty(PROPERTY)?.let { return File(it).takeIf(File::isFile) }
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null) {
            val candidate = File(dir, RELATIVE_PATH)
            if (candidate.isFile) return candidate
            dir = dir.parentFile
        }
        return null
    }

    private companion object {
        const val PROPERTY = "spare.sharedGoldenVectors"
        const val RELATIVE_PATH = "tests/protocol/golden_vectors.json"
        val AGENT_FUNCTIONS = setOf(
            "enroll_challenge", "serial_challenge", "bundle_preimage", "nonce_preimage", "device_pub_from_spki",
            "receipt_preimage", "canonical_receipt_body", "canonical_json",
        )
    }
}
