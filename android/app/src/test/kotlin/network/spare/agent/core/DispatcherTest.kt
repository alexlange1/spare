package network.spare.agent.core

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class DispatcherTest {
    private val direct = Executor { it.run() }
    private val pools = ArrayList<java.util.concurrent.ExecutorService>()

    @After
    fun shutdown() = pools.forEach { it.shutdownNow() }

    private val echo = OpSpec(Lane.SHARED, setOf("text")) { args ->
        JsonValues.obj("text" to args.string("text", Regex(".*")))
    }

    private fun dispatcher(ops: Map<String, OpSpec>, exclusive: Executor = direct, shared: Executor = direct,
                           failures: MutableList<String> = ArrayList(), nonce: Executor = direct) =
        Dispatcher(ops, exclusive, shared, nonce) { op, e -> failures.add("$op:${e.javaClass.simpleName}") }

    private fun single(d: Dispatcher, line: String): JsonObject {
        val replies = ArrayList<String>()
        d.dispatch(line) { replies.add(it) }
        assertEquals(1, replies.size)
        return JsonParser.parse(replies.single()) as JsonObject
    }

    private fun idOf(reply: String): Long = ((JsonParser.parse(reply) as JsonObject)["id"] as JsonInt).value

    @Test
    fun successResponseHasTheContractShape() {
        val response = single(dispatcher(mapOf("echo" to echo)), """{"id":7,"op":"echo","args":{"text":"hi"}}""")
        assertEquals(
            JsonValues.obj("id" to 7L, "ok" to true, "result" to JsonValues.obj("text" to "hi"), "error" to null),
            response,
        )
        val raw = ArrayList<String>()
        dispatcher(mapOf("echo" to echo)).dispatch("""{"id":7,"op":"echo","args":{"text":"hi"}}""") { raw.add(it) }
        assertEquals(listOf("""{"id":7,"ok":true,"result":{"text":"hi"},"error":null}"""), raw)
    }

    @Test
    fun argsDefaultToEmptyObject() {
        val ping = OpSpec(Lane.SHARED, emptySet()) { JsonValues.obj("pong" to true) }
        val response = single(dispatcher(mapOf("ping" to ping)), """{"id":0,"op":"ping"}""")
        assertEquals(JsonBool(true), response["ok"])
    }

    @Test
    fun errorsBecomeErrorResponsesWithDetail() {
        val failures = ArrayList<String>()
        val ops = mapOf(
            "echo" to echo,
            "busy" to OpSpec(Lane.SHARED, emptySet()) { throw AgentException(ErrorCode.SESSION_OPEN, "session_open") },
            "boom" to OpSpec(Lane.SHARED, emptySet()) { throw IllegalStateException("secret detail") },
        )
        val d = dispatcher(ops, failures = failures)
        fun error(line: String) = single(d, line).let { (it["error"] as JsonString).value to it }

        assertEquals(ErrorCode.UNSUPPORTED, error("""{"id":1,"op":"nope"}""").first)
        assertEquals(ErrorCode.BAD_ARGS, error("""{"id":1,"op":5}""").first)
        assertEquals(ErrorCode.BAD_ARGS, error("""{"id":1}""").first)
        assertEquals(ErrorCode.BAD_ARGS, error("""{"id":1,"op":"echo","args":[]}""").first)
        assertEquals(ErrorCode.BAD_ARGS, error("""{"id":1,"op":"echo","args":{"text":1}}""").first)
        assertEquals(ErrorCode.BAD_ARGS, error("""{"id":1,"op":"echo","args":{"text":"a","more":1}}""").first)
        assertEquals(ErrorCode.BAD_ARGS, error("""{"id":1,"op":"echo","args":{"text":"a"},"x":1}""").first)
        assertEquals(ErrorCode.SESSION_OPEN, error("""{"id":1,"op":"busy"}""").first)
        val (code, response) = error("""{"id":9,"op":"boom"}""")
        assertEquals(ErrorCode.INTERNAL, code)
        assertEquals(JsonBool(false), response["ok"])
        assertEquals(JsonInt(9), response["id"])
        assertEquals(JsonValues.obj("detail" to "IllegalStateException"), response["result"])
        assertEquals(listOf("boom:IllegalStateException"), failures)
    }

    @Test
    fun unanswerableFramesAreProtocolViolations() {
        val d = dispatcher(mapOf("echo" to echo))
        for (line in listOf("not json", "[1]", "{\"op\":\"echo\"}", "{\"id\":-1,\"op\":\"echo\"}",
                            "{\"id\":\"1\",\"op\":\"echo\"}", "{\"id\":1.5,\"op\":\"echo\"}",
                            "{\"id\":9007199254740992,\"op\":\"echo\"}")) {
            assertThrows(line, ProtocolViolation::class.java) { d.dispatch(line) { } }
        }
    }

    @Test
    fun argsValidationHelpers() {
        val args = Args(JsonValues.obj("hex" to "ab", "flag" to true, "notbool" to "x", "seq" to 3L))
        assertEquals("ab", args.string("hex", Regex("^[a-f]+$")))
        assertEquals(true, args.bool("flag", false))
        assertEquals(false, args.bool("missing", false))
        assertEquals(3L, args.long("seq", 1L..10L))
        assertEquals(ErrorCode.BAD_ARGS, assertThrows(AgentException::class.java) { args.bool("notbool", false) }.code)
        assertEquals(ErrorCode.BAD_ARGS, assertThrows(AgentException::class.java) { args.string("hex", Regex("^z$")) }.code)
        assertEquals(ErrorCode.BAD_ARGS, assertThrows(AgentException::class.java) { args.string("missing", Regex(".*")) }.code)
        assertEquals(ErrorCode.BAD_ARGS, assertThrows(AgentException::class.java) { args.long("seq", 4L..10L) }.code)
        assertEquals(ErrorCode.BAD_ARGS, assertThrows(AgentException::class.java) { args.long("hex", 1L..10L) }.code)
        assertEquals(ErrorCode.BAD_ARGS, assertThrows(AgentException::class.java) { args.long("missing", 1L..10L) }.code)
    }

    @Test
    fun aNonceFloodIsRefusedBusyAndTicksStayPrompt() {
        val shared = Executors.newFixedThreadPool(4).also { pools.add(it) }
        val nonces = java.util.concurrent.ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS, java.util.concurrent.ArrayBlockingQueue(4),
        ).also { pools.add(it) }
        val release = CountDownLatch(1)
        val ops = mapOf(
            "sign_nonce" to OpSpec(Lane.NONCE, emptySet()) {
                assertTrue(release.await(5, TimeUnit.SECONDS)) // a slow signer (StrongBox)
                JsonValues.obj()
            },
            "session_tick" to OpSpec(Lane.SHARED, emptySet()) { JsonValues.obj("tick" to true) },
        )
        val d = dispatcher(ops, shared = shared, nonce = nonces)
        val replies = LinkedBlockingQueue<JsonObject>()
        for (i in 1..100) d.dispatch("""{"id":$i,"op":"sign_nonce"}""") { replies.add(JsonParser.parse(it) as JsonObject) }
        val busy = generateSequence { replies.poll() }.toList()
        assertEquals(95, busy.size) // one signing, four queued, the rest refused at once
        assertTrue(busy.all { it["error"] == JsonString(ErrorCode.BUSY) })
        val tick = LinkedBlockingQueue<JsonObject>()
        d.dispatch("""{"id":101,"op":"session_tick"}""") { tick.add(JsonParser.parse(it) as JsonObject) }
        assertEquals(JsonBool(true), tick.poll(1, TimeUnit.SECONDS)?.get("ok"))
        release.countDown()
        repeat(5) { assertEquals(JsonBool(true), replies.poll(5, TimeUnit.SECONDS)?.get("ok")) }
    }

    @Test
    fun pipelinedRequestsAnswerOutOfOrderByLane() {
        val exclusive = Executors.newSingleThreadExecutor().also { pools.add(it) }
        val shared = Executors.newFixedThreadPool(4).also { pools.add(it) }
        val release = CountDownLatch(1)
        val ops = mapOf(
            "slow" to OpSpec(Lane.EXCLUSIVE, emptySet()) {
                assertTrue(release.await(5, TimeUnit.SECONDS))
                JsonValues.obj()
            },
            "fast" to OpSpec(Lane.SHARED, emptySet()) { JsonValues.obj() },
        )
        val d = dispatcher(ops, exclusive, shared)
        val replies = LinkedBlockingQueue<Long>()
        d.dispatch("""{"id":1,"op":"slow"}""") { replies.add(idOf(it)) }
        d.dispatch("""{"id":2,"op":"fast"}""") { replies.add(idOf(it)) }
        assertEquals(2L, replies.poll(5, TimeUnit.SECONDS))
        release.countDown()
        assertEquals(1L, replies.poll(5, TimeUnit.SECONDS))
    }

    @Test
    fun exclusiveLaneRunsInArrivalOrderOneAtATime() {
        val exclusive = Executors.newSingleThreadExecutor().also { pools.add(it) }
        val shared = Executors.newFixedThreadPool(4).also { pools.add(it) }
        val running = java.util.concurrent.atomic.AtomicInteger()
        val order = Collections.synchronizedList(ArrayList<Long>())
        val done = CountDownLatch(20)
        val ops = mapOf(
            "x" to OpSpec(Lane.EXCLUSIVE, setOf("n")) { args ->
                assertEquals(1, running.incrementAndGet())
                Thread.sleep(1)
                running.decrementAndGet()
                JsonValues.obj("n" to args.string("n", Regex("\\d+")))
            },
        )
        val d = dispatcher(ops, exclusive, shared)
        for (i in 1..20) {
            d.dispatch("""{"id":$i,"op":"x","args":{"n":"$i"}}""") {
                order.add(idOf(it))
                done.countDown()
            }
        }
        assertTrue(done.await(5, TimeUnit.SECONDS))
        assertEquals((1L..20L).toList(), order)
    }

    @Test
    fun unencodableResultsAndDetailsStillProduceAValidResponse() {
        val ops = mapOf(
            "echo" to echo,
            "bad" to OpSpec(Lane.SHARED, emptySet()) { JsonValues.obj("x" to "\uD800") },
        )
        val failures = ArrayList<String>()
        val d = dispatcher(ops, failures = failures)
        assertEquals(JsonString(ErrorCode.INTERNAL), single(d, """{"id":1,"op":"bad"}""")["error"])
        assertEquals(listOf("bad:CanonicalJsonException"), failures)
        // An unknown arg named by a lone surrogate escape: the detail itself cannot be encoded.
        val response = single(d, """{"id":2,"op":"echo","args":{"\ud800":1}}""")
        assertEquals(JsonInt(2), response["id"])
        assertEquals(JsonString(ErrorCode.INTERNAL), response["error"])
    }

    @Test
    fun rejectedExecutionStillAnswers() {
        val closed = Executors.newSingleThreadExecutor().also { it.shutdown() }
        val d = dispatcher(mapOf("echo" to echo), shared = closed)
        val response = single(d, """{"id":3,"op":"echo","args":{"text":"a"}}""")
        assertEquals(JsonString(ErrorCode.INTERNAL), response["error"])
    }
}
