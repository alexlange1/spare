package network.spare.agent

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.os.Looper
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import network.spare.agent.core.AgentException
import network.spare.agent.core.ErrorCode
import network.spare.agent.core.Preimages
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec

/**
 * Per-period serial attestation (D5, op `serial_attest`). The device owner creates a throwaway key
 * `K_ser` through KeyChain with `ID_TYPE_BASE_INFO | ID_TYPE_SERIAL` and the phone-computed challenge
 * `serial_challenge(anchor, hotkey, SPKI(K_id))`, K_id signs `bundle_preimage(anchor, hotkey, SPKI(K_ser))`,
 * and K_ser is removed again. K_ser is TEE-backed: StrongBox adds nothing here and is slow.
 *
 * Not thread-safe (`generateKeyPair` is not); runs on the exclusive lane, never on the main thread.
 */
class SerialAttestor(
    private val dpm: DevicePolicyManager,
    private val admin: ComponentName,
    private val packageName: String,
    private val identity: IdentityKey,
) {
    /** The K_ser chain (DER, leaf first) and K_id's signature over the bundle preimage. */
    class Proof(val serialChain: List<ByteArray>, val identitySig: ByteArray)

    fun attest(anchorBlockHashHex: String, minerHotkey: String): Proof {
        check(Looper.myLooper() != Looper.getMainLooper()) { "generateKeyPair returns null on the main thread" }
        if (!dpm.isDeviceOwnerApp(packageName)) throw AgentException(ErrorCode.UNSUPPORTED, "not_device_owner")
        if (!dpm.isDeviceIdAttestationSupported) throw AgentException(ErrorCode.UNSUPPORTED, "id_attestation")
        val kid = identity.identity()
        val challenge = Preimages.serialChallenge(anchorBlockHashHex, minerHotkey, kid.spki)
        val chain = generate(challenge)
        if (chain.size !in 2..8) throw AgentException(ErrorCode.INTERNAL, "serial_chain_length_${chain.size}")
        val serialSpki = chain[0].publicKey.encoded
        val signature = identity.sign(Preimages.bundle(anchorBlockHashHex, minerHotkey, serialSpki))
        return Proof(chain.map { it.encoded }, signature)
    }

    private fun generate(challenge: ByteArray): List<Certificate> {
        val alias = ALIAS_PREFIX + SystemClock.elapsedRealtimeNanos()
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec(IdentityKey.CURVE))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .build()
        try {
            val pair = try {
                // The framework's own flags (lint checks them); the same value as Preimages.SERIAL_ID_FLAGS, which the
                // JVM core and the golden vectors use.
                val idFlags = DevicePolicyManager.ID_TYPE_BASE_INFO or DevicePolicyManager.ID_TYPE_SERIAL
                check(idFlags == Preimages.SERIAL_ID_FLAGS) { "serial ID flags differ from the core" }
                dpm.generateKeyPair(admin, KeyProperties.KEY_ALGORITHM_EC, spec, idFlags)
            } catch (e: UnsupportedOperationException) {
                throw AgentException(ErrorCode.UNSUPPORTED, "id_attestation", e)
            } catch (e: SecurityException) {
                throw AgentException(ErrorCode.UNSUPPORTED, "not_device_owner", e)
            }
            return pair?.attestationRecord ?: throw AgentException(ErrorCode.INTERNAL, "serial_keygen_failed")
        } finally {
            try {
                dpm.removeKeyPair(admin, alias)
            } catch (e: SecurityException) {
                Log.w(TAG, "could not remove K_ser", e)
            }
        }
    }

    private companion object {
        const val TAG = "SpareSerial"
        const val ALIAS_PREFIX = "spare-kser-"
    }
}
