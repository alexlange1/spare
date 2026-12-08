package network.spare.agent.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Byte equality against vectors produced by the normative Python code (`android/tools/gen_golden_vectors.py`
 * calls `spare.protocol.attest`, `spare.protocol.receipts` and `spare.crypto.canonical`).
 */
class GoldenVectorsTest {
    private val vectors: JsonObject = run {
        val stream = checkNotNull(javaClass.classLoader.getResourceAsStream("golden_vectors.json")) {
            "golden_vectors.json missing from the test resources"
        }
        JsonParser.parse(stream.use { it.readBytes().toString(Charsets.UTF_8) }) as JsonObject
    }

    private fun cases(name: String): List<JsonObject> {
        val list = (vectors[name] as JsonArray).items.map { it as JsonObject }
        assertTrue("no $name vectors", list.isNotEmpty())
        return list
    }

    private fun JsonObject.str(key: String): String = (this[key] as JsonString).value
    private fun JsonObject.hex(key: String): ByteArray = Codec.unhex(str(key))

    @Test
    fun serialIdFlagsMatch() {
        assertEquals(JsonInt(Preimages.SERIAL_ID_FLAGS.toLong()), vectors["serial_id_flags"])
    }

    @Test
    fun devicePubMatches() {
        for (case in cases("device_pub")) {
            assertEquals(case.str("device_pub"), Preimages.devicePub(case.hex("spki_hex")))
        }
    }

    @Test
    fun enrollChallengeMatches() {
        for (case in cases("enroll_challenge")) {
            assertArrayEquals(case.hex("challenge_hex"), Preimages.enrollChallenge(case.str("miner_hotkey")))
        }
    }

    @Test
    fun serialChallengeMatches() {
        for (case in cases("serial_challenge")) {
            val actual = Preimages.serialChallenge(
                case.str("anchor_block_hash_hex"), case.str("miner_hotkey"), case.hex("identity_spki_hex"),
            )
            assertArrayEquals(case.hex("challenge_hex"), actual)
        }
    }

    @Test
    fun bundlePreimageMatches() {
        for (case in cases("bundle_preimage")) {
            val actual = Preimages.bundle(
                case.str("anchor_block_hash_hex"), case.str("miner_hotkey"), case.hex("serial_spki_hex"),
            )
            assertArrayEquals(case.hex("preimage_hex"), actual)
        }
    }

    @Test
    fun noncePreimageMatches() {
        for (case in cases("nonce_preimage")) {
            val actual = Preimages.nonce(case.str("nonce_hex"), case.str("validator_hotkey"), case.str("device_pub"))
            assertArrayEquals(case.hex("preimage_hex"), actual)
        }
    }

    @Test
    fun receiptCanonicalFormAndPreimageMatch() {
        for (case in cases("receipts")) {
            val body = bodyFrom(case["body"] as JsonObject)
            assertArrayEquals(case.hex("canonical_hex"), JsonWriter.canonicalBytes(body.toJson()))
            assertArrayEquals(case.hex("preimage_hex"), Preimages.receipt(body))
        }
    }

    @Test
    fun pythonReceiptSignaturesVerifyOverKotlinPreimages() {
        for (case in cases("receipts")) {
            val body = bodyFrom(case["body"] as JsonObject)
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(case.hex("spki_hex")))
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(key)
            verifier.update(Preimages.receipt(body))
            assertTrue("signature over ${body.kind} does not verify", verifier.verify(case.hex("sig_hex")))
            assertEquals(body.devicePub, Preimages.devicePub(case.hex("spki_hex")))
        }
    }

    @Test
    fun canonicalJsonMatchesPythonForEveryCase() {
        val all = cases("canonical")
        assertTrue(all.size >= 300)
        all.forEachIndexed { i, case ->
            val parsed = JsonParser.parse(case.str("input"))
            val expected = case.hex("canonical_hex")
            val actual = JsonWriter.canonicalBytes(parsed)
            assertArrayEquals("case $i: ${case.str("input")}", expected, actual)
        }
    }

    @Test
    fun valuesPythonRefusesAreRefused() {
        val rejects = (vectors["canonical_rejects"] as JsonArray).items.map { (it as JsonString).value }
        assertTrue(rejects.isNotEmpty())
        for (text in rejects) {
            assertThrows(text, CanonicalJsonException::class.java) { JsonWriter.canonicalBytes(JsonParser.parse(text)) }
        }
    }

    private fun bodyFrom(json: JsonObject): ReceiptBody {
        assertEquals(JsonInt(1), json["v"])
        val kind = ReceiptKind.entries.single { it.wire == json.str("kind") }
        return ReceiptBody(
            kind = kind,
            leaseId = json.str("lease_id"),
            devicePub = json.str("device_pub"),
            minerHotkey = json.str("miner_hotkey"),
            seq = (json["seq"] as JsonInt).value,
            tMs = (json["t_ms"] as JsonInt).value,
            servedMs = (json["served_ms"] as JsonInt).value,
            gatewayNonce = json.str("gateway_nonce"),
        )
    }
}
