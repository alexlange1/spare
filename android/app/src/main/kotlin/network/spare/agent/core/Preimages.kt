package network.spare.agent.core

/**
 * Every byte string the phone signs or puts into an attestation challenge, built on the phone from typed
 * arguments. Byte-identical to `spare.protocol.attest` and `spare.protocol.receipts` (golden vectors in
 * the unit tests). There is deliberately no way to sign caller-supplied bytes.
 */
object Preimages {
    private fun tag(text: String): ByteArray = text.toByteArray(Charsets.US_ASCII)

    val TAG_BUNDLE = tag("spare/bundle/v1")
    val TAG_SERIAL = tag("spare/serial/v1")
    val TAG_ENROLL = tag("spare/enroll/v1")
    val TAG_NONCE = tag("spare/nonce/v1")
    val TAG_DEVICE_PUB = tag("spare/devpub/v1")
    val TAG_RECEIPT = tag("spare/receipt/v1")

    /** `DevicePolicyManager.ID_TYPE_BASE_INFO | ID_TYPE_SERIAL`, folded into the K_ser challenge. */
    const val ID_TYPE_BASE_INFO = 1
    const val ID_TYPE_SERIAL = 2
    const val SERIAL_ID_FLAGS = ID_TYPE_BASE_INFO or ID_TYPE_SERIAL

    /** Public pseudonym: `SHA256("spare/devpub/v1" || SPKI_DER(K_id))` as hex. */
    fun devicePub(identitySpkiDer: ByteArray): String = Codec.hex(Codec.sha256(TAG_DEVICE_PUB, identitySpkiDer))

    /** K_id attestation challenge: `SHA256("spare/enroll/v1" || miner_hotkey)`. */
    fun enrollChallenge(minerHotkey: String): ByteArray {
        requireSs58(minerHotkey, "miner_hotkey")
        return Codec.sha256(TAG_ENROLL, utf8(minerHotkey))
    }

    /** K_ser attestation challenge: `SHA256("spare/serial/v1" || flags || anchor || hotkey || SPKI(K_id))`. */
    fun serialChallenge(
        anchorBlockHashHex: String,
        minerHotkey: String,
        identitySpkiDer: ByteArray,
        idFlags: Int = SERIAL_ID_FLAGS,
    ): ByteArray {
        require(idFlags in 0..255) { "id flags must fit in one byte" }
        return Codec.sha256(
            TAG_SERIAL,
            byteArrayOf(idFlags.toByte()),
            hex32(anchorBlockHashHex, "anchor_block_hash_hex"),
            hotkey(minerHotkey, "miner_hotkey"),
            identitySpkiDer,
        )
    }

    /** What K_id signs to bind this period's K_ser: `"spare/bundle/v1" || anchor || hotkey || SPKI(K_ser)`. */
    fun bundle(anchorBlockHashHex: String, minerHotkey: String, serialSpkiDer: ByteArray): ByteArray =
        TAG_BUNDLE + hex32(anchorBlockHashHex, "anchor_block_hash_hex") +
            hotkey(minerHotkey, "miner_hotkey") + serialSpkiDer

    /** What K_id signs to answer a liveness nonce: `"spare/nonce/v1" || nonce || validator || device_pub`. */
    fun nonce(nonceHex: String, validatorHotkey: String, devicePub: String): ByteArray {
        require(Formats.isHex64(devicePub)) { "device_pub must be 64 lower-case hex characters" }
        return TAG_NONCE + hex32(nonceHex, "nonce_hex") + hotkey(validatorHotkey, "validator_hotkey") +
            devicePub.toByteArray(Charsets.US_ASCII)
    }

    /** What K_id signs for a receipt: `"spare/receipt/v1" || canonical(body)`. */
    fun receipt(body: ReceiptBody): ByteArray = TAG_RECEIPT + JsonWriter.canonicalBytes(body.toJson())

    private fun utf8(text: String): ByteArray = text.toByteArray(Charsets.UTF_8)

    private fun hotkey(value: String, name: String): ByteArray {
        requireSs58(value, name)
        return utf8(value)
    }

    private fun requireSs58(value: String, name: String) {
        require(Formats.isSs58(value)) { "$name is not an SS58 address" }
    }

    private fun hex32(value: String, name: String): ByteArray {
        require(Formats.isHex64(value)) { "$name must be 64 lower-case hex characters" }
        return Codec.unhex(value)
    }
}
