package network.spare.agent

import network.spare.agent.core.AgentException
import network.spare.agent.core.Codec
import network.spare.agent.core.Formats
import network.spare.agent.core.JsonObject
import network.spare.agent.core.JsonValues
import network.spare.agent.core.JsonWriter
import network.spare.agent.core.Lane
import network.spare.agent.core.OpSpec
import network.spare.agent.core.PolicyReport
import network.spare.agent.core.Preimages
import network.spare.agent.core.Protocol

/**
 * The op table of `spare-agent/1` (normative: `src/spare/protocol/agent.py`). Slow or state-changing ops
 * run on the exclusive lane; reads and ticks run on the shared lane so they never wait behind a user switch
 * or a key generation; nonce signatures have their own bounded lane, so a flood of them cannot delay ticks.
 */
class AgentOps(private val runtime: AgentRuntime) {
    fun table(): Map<String, OpSpec> = mapOf(
        Protocol.OP_HELLO to OpSpec(Lane.SHARED, emptySet()) { runtime.device.hello() },
        Protocol.OP_ENROLL to OpSpec(Lane.EXCLUSIVE, setOf(MINER_HOTKEY, FORCE)) { args ->
            identityResult(runtime.identity.enroll(args.string(MINER_HOTKEY, Formats.SS58), args.bool(FORCE, false)))
        },
        Protocol.OP_IDENTITY to OpSpec(Lane.SHARED, emptySet()) { identityResult(runtime.identity.identity()) },
        Protocol.OP_SERIAL_ATTEST to OpSpec(Lane.EXCLUSIVE, setOf(ANCHOR, MINER_HOTKEY)) { args ->
            val proof = runtime.serial.attest(args.string(ANCHOR, Formats.HEX64), args.string(MINER_HOTKEY, Formats.SS58))
            JsonValues.obj(
                "serial_chain_b64" to proof.serialChain.map(Codec::b64),
                "identity_sig_b64" to Codec.b64(proof.identitySig),
            )
        },
        Protocol.OP_SIGN_NONCE to OpSpec(Lane.NONCE, setOf(NONCE, VALIDATOR_HOTKEY)) { args ->
            val nonce = args.string(NONCE, Formats.HEX64)
            val validator = args.string(VALIDATOR_HOTKEY, Formats.SS58)
            val devicePub = runtime.identity.identity().devicePub
            JsonValues.obj("sig_b64" to Codec.b64(runtime.identity.sign(Preimages.nonce(nonce, validator, devicePub))))
        },
        Protocol.OP_SESSION_START to OpSpec(Lane.EXCLUSIVE, setOf(LEASE_ID, GATEWAY_NONCE, MINER_HOTKEY)) { args ->
            val started = runtime.sessions.start(
                args.string(LEASE_ID, Formats.LEASE_ID),
                args.string(GATEWAY_NONCE, Formats.HEX64),
                args.string(MINER_HOTKEY, Formats.SS58),
            )
            JsonValues.obj("user_id" to started.userId, "receipt" to started.receipt.toJson())
        },
        Protocol.OP_SESSION_TICK to OpSpec(Lane.SHARED, setOf(LEASE_ID, SEQ)) { args ->
            val receipt = runtime.sessions.tick(args.string(LEASE_ID, Formats.LEASE_ID), args.long(SEQ, TICK_SEQS))
            JsonValues.obj("receipt" to receipt.toJson())
        },
        Protocol.OP_SESSION_END to OpSpec(Lane.EXCLUSIVE, setOf(LEASE_ID)) { args ->
            JsonValues.obj("receipt" to runtime.sessions.end(args.string(LEASE_ID, Formats.LEASE_ID)).toJson())
        },
        Protocol.OP_STATUS to OpSpec(Lane.SHARED, emptySet()) { runtime.device.status() },
        Protocol.OP_POLICY_APPLY to OpSpec(Lane.EXCLUSIVE, emptySet()) { policyApply() },
    ).also { table -> check(table.keys.toList() == Protocol.OPS) { "op table out of sync with the protocol" } }

    private fun identityResult(identity: IdentityKey.Identity): JsonObject = JsonValues.obj(
        "identity_chain_b64" to identity.chain.map(Codec::b64),
        "device_pub" to identity.devicePub,
    )

    private fun policyApply(): JsonObject {
        val global = runtime.policy.applyDeviceOwner()
        val renter = try {
            runtime.sessions.reapplyRenterPolicy()
        } catch (e: AgentException) {
            PolicyReport(emptyList(), listOf(e.detail))
        }
        return (renter?.let { global + it.prefixed(RENTER_PREFIX) } ?: global).toJson()
    }

    private companion object {
        const val MINER_HOTKEY = "miner_hotkey"
        const val VALIDATOR_HOTKEY = "validator_hotkey"
        const val FORCE = "force"
        const val ANCHOR = "anchor_block_hash_hex"
        const val NONCE = "nonce_hex"
        const val LEASE_ID = "lease_id"
        const val GATEWAY_NONCE = "gateway_nonce"
        const val SEQ = "seq"
        const val RENTER_PREFIX = "renter:"
        val TICK_SEQS = 1L..JsonWriter.MAX_SAFE_INT
    }
}
