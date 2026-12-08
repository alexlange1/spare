package network.spare.agent.core

/** Receipt kinds (`spare.protocol.receipts.ReceiptKind`). */
enum class ReceiptKind(val wire: String) {
    START("start"),
    TICK("tick"),
    END("end"),
}

/**
 * The signed part of a session receipt (`spare.protocol.receipts.ReceiptBody`, version 1).
 * The constructor enforces the wire formats, so an invalid body can never be signed.
 */
data class ReceiptBody(
    val kind: ReceiptKind,
    val leaseId: String,
    val devicePub: String,
    val minerHotkey: String,
    val seq: Long,
    val tMs: Long,
    val servedMs: Long,
    val gatewayNonce: String,
) {
    init {
        require(Formats.isLeaseId(leaseId)) { "lease_id has the wrong format" }
        require(Formats.isHex64(devicePub)) { "device_pub must be 64 lower-case hex characters" }
        require(Formats.isSs58(minerHotkey)) { "miner_hotkey is not an SS58 address" }
        require(Formats.isHex64(gatewayNonce)) { "gateway_nonce must be 64 lower-case hex characters" }
        require(seq in 0..JsonWriter.MAX_SAFE_INT) { "seq out of range" }
        require(tMs in 0..JsonWriter.MAX_SAFE_INT) { "t_ms out of range" }
        require(servedMs in 0..JsonWriter.MAX_SAFE_INT) { "served_ms out of range" }
    }

    /** JSON form; its canonical encoding is what gets signed. */
    fun toJson(): JsonObject = JsonValues.obj(
        "v" to VERSION,
        "kind" to kind.wire,
        "lease_id" to leaseId,
        "device_pub" to devicePub,
        "miner_hotkey" to minerHotkey,
        "seq" to seq,
        "t_ms" to tMs,
        "served_ms" to servedMs,
        "gateway_nonce" to gatewayNonce,
    )

    companion object {
        const val VERSION = 1
    }
}

/** A receipt with K_id's ECDSA-P256-SHA256 DER signature over [Preimages.receipt]. */
class SignedReceipt(val body: ReceiptBody, signature: ByteArray) {
    private val sig = signature.copyOf()

    /** The signature bytes (a copy). */
    val signature: ByteArray get() = sig.copyOf()

    /** `{"body": {...}, "sig": "<base64>"}`, the `Receipt` wire model. */
    fun toJson(): JsonObject = JsonValues.obj("body" to body.toJson(), "sig" to Codec.b64(sig))
}

/**
 * Builds the receipt bodies of one session in order: one START (seq 0), any number of TICKs, one END.
 *
 * Guarantees the validator's per-leaf checks by construction: seq is contiguous, `served_ms` never
 * decreases, `t_ms` never decreases and is never smaller than `start.t_ms + served_ms` (a wall clock
 * stepped backwards is clamped forward), and nothing follows END. TICKs are asked for by number, so a host
 * that lost a TICK's answer gets the same TICK again instead of a gap. Not thread-safe; the session owner
 * serializes calls.
 */
class ReceiptSequencer(
    private val leaseId: String,
    private val devicePub: String,
    private val minerHotkey: String,
    private val gatewayNonce: String,
) {
    private var nextSeq = 0L
    private var startT = 0L
    private var lastT = 0L
    private var lastServed = 0L
    private var ended = false
    private var lastTick: ReceiptBody? = null

    /** Sequence number of the next receipt. */
    val nextSequence: Long get() = nextSeq

    /** True once END was issued. */
    val isEnded: Boolean get() = ended

    /** The START receipt (seq 0, served 0). */
    fun start(wallMs: Long): ReceiptBody {
        check(nextSeq == 0L) { "START was already issued" }
        require(wallMs >= 0) { "wall clock before the epoch" }
        startT = wallMs
        lastT = wallMs
        return issue(ReceiptKind.START, wallMs, 0)
    }

    /**
     * The TICK receipt numbered [seq]: a new one when [seq] is the next sequence number, the last TICK again
     * when [seq] is its number (the host lost the answer and asks again). Any other [seq] is `bad_args`.
     */
    fun tick(seq: Long, wallMs: Long, servedMs: Long): ReceiptBody {
        lastTick?.let { if (it.seq == seq) return it }
        if (seq != nextSeq) throw AgentException(ErrorCode.BAD_ARGS, "seq")
        return next(ReceiptKind.TICK, wallMs, servedMs).also { lastTick = it }
    }

    /** The END receipt; no receipt can follow it. */
    fun end(wallMs: Long, servedMs: Long): ReceiptBody = next(ReceiptKind.END, wallMs, servedMs).also { ended = true }

    private fun next(kind: ReceiptKind, wallMs: Long, servedMs: Long): ReceiptBody {
        check(nextSeq > 0) { "START has not been issued" }
        check(!ended) { "the session already ended" }
        require(servedMs >= 0) { "served_ms must not be negative" }
        val served = maxOf(servedMs, lastServed)
        val t = maxOf(wallMs, lastT, startT + served)
        return issue(kind, t, served)
    }

    private fun issue(kind: ReceiptKind, tMs: Long, servedMs: Long): ReceiptBody {
        val body = ReceiptBody(kind, leaseId, devicePub, minerHotkey, nextSeq, tMs, servedMs, gatewayNonce)
        nextSeq++
        lastT = tMs
        lastServed = servedMs
        return body
    }
}

/**
 * Accumulates the time the session user spends in the foreground, from a monotonic clock in ms
 * (`SystemClock.elapsedRealtime()` on the phone). The result never decreases, even if a caller passes
 * an older timestamp. Not thread-safe; the session owner serializes calls.
 */
class ServedClock {
    private var accumulated = 0L
    private var foregroundSince: Long? = null
    private var latest = Long.MIN_VALUE

    /** Whether the session user is currently counted as in the foreground. */
    val isForeground: Boolean get() = foregroundSince != null

    /** Record a foreground change at monotonic time [nowMs]. Repeating the current state is a no-op. */
    fun setForeground(foreground: Boolean, nowMs: Long) {
        val now = advance(nowMs)
        val since = foregroundSince
        if (foreground && since == null) {
            foregroundSince = now
        } else if (!foreground && since != null) {
            accumulated += now - since
            foregroundSince = null
        }
    }

    /** Foreground time in ms up to monotonic time [nowMs]. */
    fun servedMs(nowMs: Long): Long {
        val now = advance(nowMs)
        return accumulated + (foregroundSince?.let { now - it } ?: 0L)
    }

    private fun advance(nowMs: Long): Long {
        if (nowMs > latest) latest = nowMs
        return latest
    }
}
