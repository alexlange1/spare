package network.spare.agent

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import network.spare.agent.core.AgentException
import network.spare.agent.core.ErrorCode
import network.spare.agent.core.Preimages
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * The phone's persistent identity key `K_id` (D5): EC P-256 in AndroidKeyStore (StrongBox when
 * available, else TEE), attested with challenge `enroll_challenge(miner_hotkey)` and device properties.
 * It lives in user 0, survives sessions and signs only preimages built by [Preimages].
 *
 * Thread-safe: signing runs concurrently; enrollment excludes signing.
 */
class IdentityKey(private val strongBoxAvailable: Boolean) {
    /** The K_id attestation chain (DER, leaf first), the leaf's SPKI and the phone's `device_pub`. */
    class Identity(val chain: List<ByteArray>, val spki: ByteArray, val devicePub: String)

    private class Loaded(val identity: Identity, val privateKey: PrivateKey)

    private val lock = ReentrantReadWriteLock()

    @Volatile
    private var loaded: Loaded? = null

    /** Create K_id for [minerHotkey]; `already_enrolled` if it exists and [force] is false. */
    fun enroll(minerHotkey: String, force: Boolean): Identity = lock.write {
        val keyStore = openKeyStore()
        if (keyStore.containsAlias(ALIAS)) {
            if (!force) throw AgentException(ErrorCode.ALREADY_ENROLLED, "already_enrolled")
            keyStore.deleteEntry(ALIAS)
            loaded = null
            Log.i(TAG, "K_id deleted for re-enrollment")
        }
        generate(Preimages.enrollChallenge(minerHotkey))
        load(openKeyStore()).identity.also { Log.i(TAG, "K_id enrolled, device_pub ${it.devicePub}") }
    }

    /** The existing identity; `not_enrolled` before [enroll]. */
    fun identity(): Identity = current().identity

    /** ECDSA-P256-SHA256 DER signature by K_id. Callers pass only [Preimages] output. */
    fun sign(preimage: ByteArray): ByteArray {
        val key = current().privateKey
        return Signature.getInstance(SIGNATURE_ALGORITHM).run {
            initSign(key)
            update(preimage)
            sign()
        }
    }

    private fun current(): Loaded = loaded ?: lock.read { loaded ?: load(openKeyStore()) }

    private fun load(keyStore: KeyStore): Loaded {
        val key = keyStore.getKey(ALIAS, null) as? PrivateKey
            ?: throw AgentException(ErrorCode.NOT_ENROLLED, "not_enrolled")
        val certificates = keyStore.getCertificateChain(ALIAS)
        if (certificates == null || certificates.size !in 2..8) {
            throw AgentException(ErrorCode.INTERNAL, "identity_chain_missing")
        }
        val spki = certificates[0].publicKey.encoded
        val identity = Identity(certificates.map { it.encoded }, spki, Preimages.devicePub(spki))
        return Loaded(identity, key).also { loaded = it }
    }

    private fun generate(challenge: ByteArray) {
        if (strongBoxAvailable) {
            try {
                generate(challenge, strongBox = true)
                return
            } catch (e: ProviderException) {
                Log.i(TAG, "StrongBox K_id generation failed (${e.javaClass.simpleName}); using the TEE")
                openKeyStore().deleteEntry(ALIAS)
            }
        }
        try {
            generate(challenge, strongBox = false)
        } catch (e: ProviderException) {
            openKeyStore().deleteEntry(ALIAS)
            throw AgentException(ErrorCode.UNSUPPORTED, "device_properties_attestation", e)
        }
    }

    private fun generate(challenge: ByteArray, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec(CURVE))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .setDevicePropertiesAttestationIncluded(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
            initialize(spec)
            generateKeyPair()
        }
    }

    private fun openKeyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    companion object {
        private const val TAG = "SpareIdentity"
        private const val ALIAS = "spare-kid-v1"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val CURVE = "secp256r1"
        const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
    }
}
