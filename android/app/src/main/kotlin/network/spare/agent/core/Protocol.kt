package network.spare.agent.core

import java.security.MessageDigest
import java.util.Base64

/** Constants of the host <-> agent protocol `spare-agent/1` (normative: `src/spare/protocol/agent.py`). */
object Protocol {
    const val SOCKET_NAME = "spare-agent"
    const val PACKAGE = "network.spare.agent"
    const val VERSION = "spare-agent/1"
    const val MAX_LINE_BYTES = 4 * 1024 * 1024

    /** adbd (shell) and root: the only peers allowed on the agent socket. */
    const val ROOT_UID = 0
    const val SHELL_UID = 2000

    /** Android uid layout: `uid = userId * PER_USER_RANGE + appId`. */
    const val PER_USER_RANGE = 100_000

    const val OP_HELLO = "hello"
    const val OP_ENROLL = "enroll"
    const val OP_IDENTITY = "identity"
    const val OP_SERIAL_ATTEST = "serial_attest"
    const val OP_SIGN_NONCE = "sign_nonce"
    const val OP_SESSION_START = "session_start"
    const val OP_SESSION_TICK = "session_tick"
    const val OP_SESSION_END = "session_end"
    const val OP_STATUS = "status"
    const val OP_POLICY_APPLY = "policy_apply"

    val OPS = listOf(
        OP_HELLO, OP_ENROLL, OP_IDENTITY, OP_SERIAL_ATTEST, OP_SIGN_NONCE,
        OP_SESSION_START, OP_SESSION_TICK, OP_SESSION_END, OP_STATUS, OP_POLICY_APPLY,
    )

    /** True for the peers that may drive the agent (uid 0 or 2000). */
    fun isAllowedPeer(uid: Int): Boolean = uid == ROOT_UID || uid == SHELL_UID
}

/** Error codes the agent returns in `AgentResponse.error` (exact strings of the Python contract). */
object ErrorCode {
    const val ALREADY_ENROLLED = "already_enrolled"
    const val NOT_ENROLLED = "not_enrolled"
    const val SESSION_OPEN = "session_open"
    const val NO_SESSION = "no_session"
    const val UNSUPPORTED = "unsupported"
    const val BAD_ARGS = "bad_args"
    const val INTERNAL = "internal"
    const val BUSY = "busy"
}

/**
 * A failure that maps to an error response. [code] is one of [ErrorCode]; [detail] is a short,
 * non-secret, machine-readable hint returned as `result.detail` and logged.
 */
class AgentException(val code: String, val detail: String, cause: Throwable? = null) :
    Exception("$code: $detail", cause)

/** Wire formats of identifiers (mirror `spare.protocol.common`). */
object Formats {
    val HEX64 = Regex("^[0-9a-f]{64}$")
    val LEASE_ID = Regex("^ls_[0-9a-f]{24}$")
    val SS58 = Regex("^[1-9A-HJ-NP-Za-km-z]{46,50}$")

    fun isHex64(value: String): Boolean = HEX64.matches(value)
    fun isLeaseId(value: String): Boolean = LEASE_ID.matches(value)
    fun isSs58(value: String): Boolean = SS58.matches(value)
}

/** Hex, base64 and SHA-256 helpers. */
object Codec {
    private val HEX_DIGITS = "0123456789abcdef".toCharArray()

    /** Lower-case hex. */
    fun hex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        bytes.forEachIndexed { i, b ->
            out[2 * i] = HEX_DIGITS[(b.toInt() shr 4) and 0xF]
            out[2 * i + 1] = HEX_DIGITS[b.toInt() and 0xF]
        }
        return String(out)
    }

    /** Decode lower- or upper-case hex with an even number of digits. */
    fun unhex(text: String): ByteArray {
        require(text.length % 2 == 0) { "odd number of hex digits" }
        return ByteArray(text.length / 2) { i ->
            val hi = Character.digit(text[2 * i], 16)
            val lo = Character.digit(text[2 * i + 1], 16)
            require(hi >= 0 && lo >= 0) { "invalid hex digit" }
            ((hi shl 4) or lo).toByte()
        }
    }

    /** Standard base64 with padding (Python `base64.b64encode`). */
    fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    /** Strict standard base64 decoding. */
    fun unb64(text: String): ByteArray = Base64.getDecoder().decode(text)

    fun sha256(vararg parts: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        parts.forEach { digest.update(it) }
        return digest.digest()
    }
}
