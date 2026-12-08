package network.spare.agent.core

import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException

/** Which executor runs an op. */
enum class Lane {
    /** One at a time, in arrival order: key generation, user creation and switching, policy changes. */
    EXCLUSIVE,

    /** Concurrent: quick reads and signatures that must not wait behind a slow exclusive op. */
    SHARED,

    /**
     * Validators' nonce signatures, one at a time behind a short queue: a flood of them is refused (`busy`)
     * instead of queueing in front of ticks, status reads and other validators' nonces on the shared lane.
     */
    NONCE,
}

/** Validated access to a request's `args` object. Violations become `bad_args`. */
class Args(private val fields: JsonObject) {
    /** A required string matching [format]. */
    fun string(name: String, format: Regex): String {
        val value = fields[name] as? JsonString ?: badArgs("$name must be a string")
        if (!format.matches(value.value)) badArgs("$name has the wrong format")
        return value.value
    }

    /** An optional boolean, [default] when absent. */
    fun bool(name: String, default: Boolean): Boolean = when (val value = fields[name]) {
        null -> default
        is JsonBool -> value.value
        else -> badArgs("$name must be a boolean")
    }

    /** A required integer in [range]. */
    fun long(name: String, range: LongRange): Long {
        val value = fields[name] as? JsonInt ?: badArgs("$name must be an integer")
        if (value.value !in range) badArgs("$name is out of range")
        return value.value
    }

    private fun badArgs(detail: String): Nothing = throw AgentException(ErrorCode.BAD_ARGS, detail)
}

/** Handles one op; returns the `result` object or throws [AgentException]. */
fun interface OpHandler {
    fun handle(args: Args): JsonObject
}

/** An op: its lane, the argument names it accepts and its handler. */
class OpSpec(val lane: Lane, val argNames: Set<String>, val handler: OpHandler)

/**
 * Parses request lines and runs them on the op's lane, so requests are pipelined: every response carries
 * the request id and responses may be delivered out of order. Replies are compact JSON text without the
 * line terminator, always encodable; reply callbacks run on executor threads.
 *
 * A line that is not a JSON object with a usable `id` throws [ProtocolViolation]: there is no id to answer,
 * so the connection is closed. Everything else gets a response.
 */
class Dispatcher(
    private val ops: Map<String, OpSpec>,
    private val exclusive: Executor,
    private val shared: Executor,
    private val nonce: Executor,
    private val onFailure: (op: String, error: Throwable) -> Unit = { _, _ -> },
) {
    /** Parse [line] and schedule it; [reply] receives exactly one response for it. */
    fun dispatch(line: String, reply: (String) -> Unit) {
        val request = try {
            JsonParser.parse(line)
        } catch (e: JsonParseException) {
            throw ProtocolViolation("request is not JSON: ${e.message}")
        } as? JsonObject ?: throw ProtocolViolation("request is not a JSON object")
        val id = (request["id"] as? JsonInt)?.value
        if (id == null || id < 0 || id > JsonWriter.MAX_SAFE_INT) throw ProtocolViolation("request has no valid id")

        val op = (request["op"] as? JsonString)?.value
        val spec = op?.let { ops[it] }
        val args = request["args"] ?: JsonObject(emptyMap())
        val unknownTop = request.fields.keys - TOP_LEVEL_KEYS
        when {
            unknownTop.isNotEmpty() -> reject(id, ErrorCode.BAD_ARGS, "unknown request field ${unknownTop.first()}", reply)
            op == null -> reject(id, ErrorCode.BAD_ARGS, "op must be a string", reply)
            spec == null -> reject(id, ErrorCode.UNSUPPORTED, "unknown op", reply)
            args !is JsonObject -> reject(id, ErrorCode.BAD_ARGS, "args must be an object", reply)
            else -> {
                val unknownArg = (args.fields.keys - spec.argNames).firstOrNull()
                if (unknownArg != null) {
                    reject(id, ErrorCode.BAD_ARGS, "unknown arg $unknownArg", reply)
                } else {
                    schedule(id, op, spec, args, reply)
                }
            }
        }
    }

    private fun reject(id: Long, code: String, detail: String, reply: (String) -> Unit) =
        reply(encode(id, "request", errorResponse(id, AgentException(code, detail))))

    private fun schedule(id: Long, op: String, spec: OpSpec, args: JsonObject, reply: (String) -> Unit) {
        val executor = when (spec.lane) {
            Lane.EXCLUSIVE -> exclusive
            Lane.SHARED -> shared
            Lane.NONCE -> nonce
        }
        try {
            executor.execute { reply(encode(id, op, run(id, op, spec, args))) }
        } catch (e: RejectedExecutionException) {
            val error = if (spec.lane == Lane.NONCE) {
                AgentException(ErrorCode.BUSY, "nonce_queue_full", e)
            } else {
                AgentException(ErrorCode.INTERNAL, "shutting_down", e)
            }
            reply(encode(id, op, errorResponse(id, error)))
        }
    }

    private fun run(id: Long, op: String, spec: OpSpec, args: JsonObject): JsonObject = try {
        val result = spec.handler.handle(Args(args))
        JsonValues.obj("id" to id, "ok" to true, "result" to result, "error" to null)
    } catch (e: AgentException) {
        if (e.code == ErrorCode.INTERNAL) onFailure(op, e)
        errorResponse(id, e)
    } catch (e: Exception) {
        onFailure(op, e)
        errorResponse(id, AgentException(ErrorCode.INTERNAL, e.javaClass.simpleName, e))
    }

    /** Encode [response]; a result that cannot be encoded (e.g. a lone surrogate) becomes an internal error. */
    private fun encode(id: Long, op: String, response: JsonObject): String = try {
        JsonWriter.plain(response)
    } catch (e: CanonicalJsonException) {
        onFailure(op, e)
        JsonWriter.plain(errorResponse(id, AgentException(ErrorCode.INTERNAL, "unencodable_response", e)))
    }

    private fun errorResponse(id: Long, error: AgentException): JsonObject = JsonValues.obj(
        "id" to id,
        "ok" to false,
        "result" to JsonValues.obj("detail" to error.detail),
        "error" to error.code,
    )

    private companion object {
        val TOP_LEVEL_KEYS = setOf("id", "op", "args")
    }
}
