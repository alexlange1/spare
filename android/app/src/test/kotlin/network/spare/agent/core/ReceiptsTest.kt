package network.spare.agent.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

class ReceiptsTest {
    private val lease = "ls_" + "ab".repeat(12)
    private val devicePub = "d".repeat(64)
    private val hotkey = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
    private val nonce = "0".repeat(63) + "1"

    private fun sequencer() = ReceiptSequencer(lease, devicePub, hotkey, nonce)

    @Test
    fun startTickEndHaveContiguousSeqAndKinds() {
        val s = sequencer()
        val start = s.start(1_000)
        val tick = s.tick(1, 61_000, 59_000)
        val end = s.end(70_000, 68_000)
        assertEquals(listOf(0L, 1L, 2L), listOf(start.seq, tick.seq, end.seq))
        assertEquals(listOf(ReceiptKind.START, ReceiptKind.TICK, ReceiptKind.END), listOf(start.kind, tick.kind, end.kind))
        assertEquals(0L, start.servedMs)
        assertTrue(s.isEnded)
        assertEquals(3L, s.nextSequence)
    }

    @Test
    fun receiptBodyJsonHasExactlyTheContractFields() {
        val body = sequencer().start(5)
        assertEquals(
            setOf("v", "kind", "lease_id", "device_pub", "miner_hotkey", "seq", "t_ms", "served_ms", "gateway_nonce"),
            body.toJson().fields.keys,
        )
        assertEquals(
            "{\"device_pub\":\"$devicePub\",\"gateway_nonce\":\"$nonce\",\"kind\":\"start\",\"lease_id\":\"$lease\"," +
                "\"miner_hotkey\":\"$hotkey\",\"seq\":0,\"served_ms\":0,\"t_ms\":5,\"v\":1}",
            JsonWriter.canonical(body.toJson()),
        )
    }

    @Test
    fun signedReceiptJsonCarriesBase64Signature() {
        val receipt = SignedReceipt(sequencer().start(5), byteArrayOf(1, 2, 3))
        val json = receipt.toJson()
        assertEquals(JsonString("AQID"), json["sig"])
        assertEquals(receipt.body.toJson(), json["body"])
    }

    @Test
    fun orderingIsEnforced() {
        assertThrows(IllegalStateException::class.java) { sequencer().tick(0, 1, 0) }
        assertThrows(IllegalStateException::class.java) { sequencer().end(1, 0) }
        val s = sequencer()
        s.start(1)
        assertThrows(IllegalStateException::class.java) { s.start(2) }
        s.end(3, 1)
        assertThrows(IllegalStateException::class.java) { s.tick(2, 4, 2) }
        assertThrows(IllegalStateException::class.java) { s.end(4, 2) }
    }

    @Test
    fun invalidBodiesCannotBeBuilt() {
        assertThrows(IllegalArgumentException::class.java) { ReceiptSequencer("ls_x", devicePub, hotkey, nonce).start(1) }
        assertThrows(IllegalArgumentException::class.java) { ReceiptSequencer(lease, "D".repeat(64), hotkey, nonce).start(1) }
        assertThrows(IllegalArgumentException::class.java) { ReceiptSequencer(lease, devicePub, "0xabc", nonce).start(1) }
        assertThrows(IllegalArgumentException::class.java) { sequencer().start(-1) }
        val s = sequencer().also { it.start(1) }
        assertThrows(IllegalArgumentException::class.java) { s.tick(1, 2, -1) }
    }

    @Test
    fun aTickAskedForAgainIsTheSameAndOnlyTheNextOrLastNumberIsServed() {
        val s = sequencer()
        s.start(1_000)
        val first = s.tick(1, 61_000, 60_000)
        assertEquals(first, s.tick(1, 99_000, 98_000)) // the host lost the answer: the same receipt again
        assertEquals(2L, s.nextSequence)
        val second = s.tick(2, 121_000, 120_000)
        assertEquals(2L, second.seq)
        assertEquals(second, s.tick(2, 130_000, 129_000))
        for (bad in listOf(0L, 1L, 4L)) {
            val error = assertThrows(AgentException::class.java) { s.tick(bad, 140_000, 139_000) }
            assertEquals(ErrorCode.BAD_ARGS, error.code)
        }
        assertEquals(3L, s.nextSequence)
        assertEquals(3L, s.end(150_000, 149_000).seq)
    }

    @Test
    fun wallClockSteppedBackIsClampedForward() {
        val s = sequencer()
        s.start(100_000)
        val tick = s.tick(1, 50_000, 10_000)
        assertEquals(110_000L, tick.tMs)
        val tick2 = s.tick(2, 105_000, 12_000)
        assertEquals(112_000L, tick2.tMs)
    }

    @Test
    fun propertyRandomSchedulesSatisfyValidatorChecks() {
        val random = Random(7)
        repeat(500) {
            val s = sequencer()
            val bodies = ArrayList<ReceiptBody>()
            var wall = random.nextLong(0, 1L shl 41)
            var served = 0L
            bodies.add(s.start(wall))
            val n = random.nextInt(0, 30)
            for (i in 0..n) {
                wall += random.nextLong(-5_000, 90_000) // the wall clock may step backwards
                served += random.nextLong(-2_000, 70_000) // and a caller may report a smaller value
                val reported = served.coerceAtLeast(0)
                bodies.add(if (i == n) s.end(wall, reported) else s.tick(s.nextSequence, wall, reported))
            }
            val start = bodies.first()
            bodies.forEachIndexed { i, b ->
                assertEquals(i.toLong(), b.seq)
                if (i > 0) {
                    assertTrue(b.tMs >= bodies[i - 1].tMs)
                    assertTrue(b.servedMs >= bodies[i - 1].servedMs)
                }
                assertTrue(b.servedMs <= b.tMs - start.tMs)
            }
            assertEquals(ReceiptKind.START, start.kind)
            assertEquals(ReceiptKind.END, bodies.last().kind)
            assertTrue(bodies.subList(1, bodies.size - 1).all { it.kind == ReceiptKind.TICK })
        }
    }
}

class ServedClockTest {
    @Test
    fun countsOnlyForegroundIntervals() {
        val clock = ServedClock()
        assertEquals(0L, clock.servedMs(100))
        clock.setForeground(true, 100)
        assertEquals(50L, clock.servedMs(150))
        clock.setForeground(false, 200)
        assertEquals(100L, clock.servedMs(1_000))
        clock.setForeground(true, 1_000)
        clock.setForeground(true, 1_500) // repeated state: no reset
        assertEquals(600L, clock.servedMs(1_500))
        assertTrue(clock.isForeground)
    }

    @Test
    fun neverDecreasesWhenTimeGoesBackwards() {
        val clock = ServedClock()
        clock.setForeground(true, 1_000)
        assertEquals(500L, clock.servedMs(1_500))
        assertEquals(500L, clock.servedMs(1_200))
        clock.setForeground(false, 900)
        assertFalse(clock.isForeground)
        assertEquals(500L, clock.servedMs(2_000))
    }

    @Test
    fun propertyEqualsSumOfForegroundIntervals() {
        val random = Random(3)
        repeat(500) {
            val clock = ServedClock()
            var now = random.nextLong(0, 1_000_000)
            var foreground = false
            var expected = 0L
            var previous = 0L
            repeat(random.nextInt(1, 40)) {
                val step = random.nextLong(0, 10_000)
                if (foreground) expected += step
                now += step
                foreground = random.nextBoolean()
                clock.setForeground(foreground, now)
                val served = clock.servedMs(now)
                assertEquals(expected, served)
                assertTrue(served >= previous)
                previous = served
            }
        }
    }
}

class SessionSlotTest {
    @Test
    fun oneSessionAtATime() {
        val slot = SessionSlot<String>()
        slot.reserve("ls_a")
        assertEquals("ls_a", slot.leaseId())
        assertEquals(ErrorCode.SESSION_OPEN, assertThrows(AgentException::class.java) { slot.reserve("ls_b") }.code)
        assertEquals(ErrorCode.NO_SESSION, assertThrows(AgentException::class.java) { slot.withOpen("ls_a") { } }.code)
        slot.activate("ls_a", "state")
        assertEquals(ErrorCode.SESSION_OPEN, assertThrows(AgentException::class.java) { slot.reserve("ls_b") }.code)
        assertEquals("state", slot.withOpen("ls_a") { it })
        assertEquals("state", slot.withCurrent { it })
        assertEquals(ErrorCode.NO_SESSION, assertThrows(AgentException::class.java) { slot.withOpen("ls_b") { } }.code)
        assertEquals("state!", slot.close("ls_a") { "$it!" })
        assertEquals(null, slot.leaseId())
        assertEquals(null, slot.withCurrent { it })
        assertEquals(ErrorCode.NO_SESSION, assertThrows(AgentException::class.java) { slot.close("ls_a") { } }.code)
    }

    @Test
    fun abandonFreesOnlyTheMatchingReservation() {
        val slot = SessionSlot<String>()
        slot.reserve("ls_a")
        slot.abandon("ls_b")
        assertEquals("ls_a", slot.leaseId())
        slot.abandon("ls_a")
        assertEquals(null, slot.leaseId())
        slot.reserve("ls_b")
        assertThrows(IllegalStateException::class.java) { slot.activate("ls_a", "x") }
    }

    @Test
    fun concurrentReservationsAdmitExactlyOne() {
        val slot = SessionSlot<String>()
        val winners = java.util.concurrent.atomic.AtomicInteger()
        val threads = List(16) { i ->
            Thread {
                try {
                    slot.reserve("ls_$i")
                    winners.incrementAndGet()
                } catch (e: AgentException) {
                    assertEquals(ErrorCode.SESSION_OPEN, e.code)
                }
            }
        }
        threads.forEach(Thread::start)
        threads.forEach(Thread::join)
        assertEquals(1, winners.get())
    }
}
