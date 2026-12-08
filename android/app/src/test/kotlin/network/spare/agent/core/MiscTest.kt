package network.spare.agent.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import kotlin.random.Random

class PreimagesTest {
    private val hotkey = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
    private val hex = "a".repeat(64)

    @Test
    fun tagsAreTheContractStrings() {
        assertEquals("spare/bundle/v1", Preimages.TAG_BUNDLE.toString(Charsets.US_ASCII))
        assertEquals("spare/serial/v1", Preimages.TAG_SERIAL.toString(Charsets.US_ASCII))
        assertEquals("spare/enroll/v1", Preimages.TAG_ENROLL.toString(Charsets.US_ASCII))
        assertEquals("spare/nonce/v1", Preimages.TAG_NONCE.toString(Charsets.US_ASCII))
        assertEquals("spare/devpub/v1", Preimages.TAG_DEVICE_PUB.toString(Charsets.US_ASCII))
        assertEquals("spare/receipt/v1", Preimages.TAG_RECEIPT.toString(Charsets.US_ASCII))
        assertEquals(3, Preimages.SERIAL_ID_FLAGS)
    }

    @Test
    fun challengesAre32BytesAndBoundToEveryInput() {
        val spki = byteArrayOf(1, 2, 3)
        val base = Preimages.serialChallenge(hex, hotkey, spki)
        assertEquals(32, base.size)
        assertEquals(32, Preimages.enrollChallenge(hotkey).size)
        assertFalse(base.contentEquals(Preimages.serialChallenge("b".repeat(64), hotkey, spki)))
        assertFalse(base.contentEquals(Preimages.serialChallenge(hex, hotkey, byteArrayOf(1, 2, 4))))
        assertFalse(base.contentEquals(Preimages.serialChallenge(hex, hotkey, spki, idFlags = 1)))
    }

    @Test
    fun malformedInputsAreRefused() {
        val spki = byteArrayOf(1)
        assertThrows(IllegalArgumentException::class.java) { Preimages.enrollChallenge("not-ss58") }
        assertThrows(IllegalArgumentException::class.java) { Preimages.serialChallenge("A".repeat(64), hotkey, spki) }
        assertThrows(IllegalArgumentException::class.java) { Preimages.serialChallenge("ab", hotkey, spki) }
        assertThrows(IllegalArgumentException::class.java) { Preimages.serialChallenge(hex, hotkey, spki, 256) }
        assertThrows(IllegalArgumentException::class.java) { Preimages.bundle("0x" + hex.drop(2), hotkey, spki) }
        assertThrows(IllegalArgumentException::class.java) { Preimages.nonce(hex, hotkey, "z".repeat(64)) }
        assertThrows(IllegalArgumentException::class.java) { Preimages.nonce(hex, "0".repeat(48), hex) }
    }

    @Test
    fun noncePreimageLayout() {
        val pre = Preimages.nonce(hex, hotkey, hex)
        assertEquals(14 + 32 + 48 + 64, pre.size)
        assertArrayEquals(Preimages.TAG_NONCE, pre.copyOf(14))
    }
}

class CodecTest {
    @Test
    fun hexRoundTripsRandomBytes() {
        val random = Random(5)
        repeat(200) {
            val bytes = random.nextBytes(random.nextInt(0, 64))
            assertArrayEquals(bytes, Codec.unhex(Codec.hex(bytes)))
            assertEquals(Codec.hex(bytes), Codec.hex(bytes).lowercase())
            assertArrayEquals(bytes, Codec.unb64(Codec.b64(bytes)))
        }
        assertThrows(IllegalArgumentException::class.java) { Codec.unhex("abc") }
        assertThrows(IllegalArgumentException::class.java) { Codec.unhex("zz") }
    }

    @Test
    fun sha256OfEmptyInput() {
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Codec.hex(Codec.sha256()))
    }

    @Test
    fun formatsMatchTheWireModels() {
        assertTrue(Formats.isLeaseId("ls_" + "0123456789abcdef01234567"))
        assertFalse(Formats.isLeaseId("ls_" + "0123456789ABCDEF01234567"))
        assertTrue(Formats.isSs58("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"))
        assertFalse(Formats.isSs58("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKut0Y")) // '0' not in base58
        assertFalse(Formats.isHex64("a".repeat(63)))
    }
}

class ProtocolTest {
    @Test
    fun onlyShellAndRootMayConnect() {
        assertTrue(Protocol.isAllowedPeer(0))
        assertTrue(Protocol.isAllowedPeer(2000))
        for (uid in listOf(1000, 1999, 2001, 10_123, 1_010_123, 1_002_000, -1)) assertFalse(Protocol.isAllowedPeer(uid))
    }

    @Test
    fun opsMatchTheContract() {
        assertEquals(
            listOf("hello", "enroll", "identity", "serial_attest", "sign_nonce", "session_start", "session_tick",
                "session_end", "status", "policy_apply"),
            Protocol.OPS,
        )
        assertEquals("spare-agent", Protocol.SOCKET_NAME)
        assertEquals(4 * 1024 * 1024, Protocol.MAX_LINE_BYTES)
    }
}

class PolicyPlanTest {
    @Test
    fun debuggingFeaturesAreNeverRestricted() {
        for (sdk in 31..40) {
            assertFalse(PolicyPlan.NEVER_SET in PolicyPlan.deviceOwnerRestrictions(sdk))
            assertFalse(PolicyPlan.NEVER_SET in PolicyPlan.renterRestrictions(sdk))
        }
    }

    @Test
    fun restrictionsAreFilteredByApiLevel() {
        val at31 = PolicyPlan.deviceOwnerRestrictions(31)
        val at35 = PolicyPlan.deviceOwnerRestrictions(35)
        assertFalse("no_change_wifi_state" in at31)
        assertTrue("no_change_wifi_state" in at35)
        assertTrue("no_user_switch" in at31)
        assertTrue(at31.toSet().size == at31.size)
        assertEquals(PolicyPlan.DEVICE_OWNER_RESTRICTIONS.size, at35.size)
        assertTrue(PolicyPlan.renterRestrictions(31).containsAll(listOf("no_config_vpn", "no_share_location")))
    }

    @Test
    fun privateDnsCountsOnlyWhenTheValuesReadBackShowIt() {
        val host = PolicyPlan.PRIVATE_DNS_HOST
        assertTrue(PolicyPlan.privateDnsApplied(PolicyPlan.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME, host, host))
        // DevicePolicyManager.PRIVATE_DNS_MODE_UNKNOWN, _OFF and _OPPORTUNISTIC: the write was dropped
        for (mode in 0..2) assertFalse(PolicyPlan.privateDnsApplied(mode, host, host))
        assertFalse(PolicyPlan.privateDnsApplied(PolicyPlan.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME, null, host))
        assertFalse(PolicyPlan.privateDnsApplied(PolicyPlan.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME, "dns.example", host))
        val recorder = PolicyRecorder { _, _ -> }
        recorder.step(PolicyPlan.STEP_PRIVATE_DNS) { PolicyPlan.privateDnsApplied(2, null, host) }
        assertEquals(listOf(PolicyPlan.STEP_PRIVATE_DNS), recorder.report().failed)
    }

    @Test
    fun recorderKeepsGoingAfterFailures() {
        val failures = ArrayList<String>()
        val recorder = PolicyRecorder { step, _ -> failures.add(step) }
        recorder.step("a") { true }
        recorder.step("b") { throw SecurityException("no") }
        recorder.step("c") { false }
        recorder.step("d") { true }
        val report = recorder.report()
        assertEquals(listOf("a", "d"), report.applied)
        assertEquals(listOf("b", "c"), report.failed)
        assertEquals(listOf("b"), failures)
        assertTrue(report.hasAll(setOf("a", "d")))
        assertFalse(report.hasAll(setOf("a", "b")))
        assertEquals(JsonValues.obj("applied" to listOf("a", "d"), "failed" to listOf("b", "c")), report.toJson())
        assertEquals(listOf("a", "d", "x"), (report + PolicyReport(listOf("x"), emptyList())).applied)
        assertEquals(PolicyReport(listOf("r:a", "r:d"), listOf("r:b", "r:c")), report.prefixed("r:"))
    }
}

class LanRangesTest {
    @Test
    fun everyRangeIsAValidNetworkAddress() {
        val all = LanRanges.IPV4 + LanRanges.IPV6_REQUIRED + LanRanges.IPV6_OPTIONAL
        for (cidr in all) {
            val bytes = InetAddress.getByName(cidr.address).address
            assertTrue(cidr.prefixLength in 1..bytes.size * 8)
            for (bit in cidr.prefixLength until bytes.size * 8) {
                val set = (bytes[bit / 8].toInt() shr (7 - bit % 8)) and 1
                assertEquals("host bits set in $cidr", 0, set)
            }
        }
    }

    @Test
    fun interfaceAddressesSitInsideBlackholedRanges() {
        assertTrue(InetAddress.getByName(LanRanges.INTERFACE_V4.address).address[0].toInt() == 10)
        assertEquals(0xfd, InetAddress.getByName(LanRanges.INTERFACE_V6.address).address[0].toInt() and 0xff)
        assertTrue(LanRanges.IPV4.any { it.address == "192.168.0.0" && it.prefixLength == 16 })
    }
}

class DeviceFactsTest {
    @Test
    fun patchLevels() {
        assertEquals(202611, DeviceFacts.patchLevelYyyymm("2026-11-05"))
        assertEquals(202101, DeviceFacts.patchLevelYyyymm(" 2021-01 "))
        assertNull(DeviceFacts.patchLevelYyyymm("2026-13-01"))
        assertNull(DeviceFacts.patchLevelYyyymm("20261105"))
        assertNull(DeviceFacts.patchLevelYyyymm(""))
    }

    @Test
    fun bootIds() {
        assertEquals("0f8d4e7a-1b2c-4d3e-8f90-123456789abc",
            DeviceFacts.parseBootId("0f8d4e7a-1b2c-4d3e-8f90-123456789abc\n"))
        assertThrows(IllegalArgumentException::class.java) { DeviceFacts.parseBootId("") }
        assertThrows(IllegalArgumentException::class.java) { DeviceFacts.parseBootId("not-a-uuid") }
    }

    @Test
    fun batteryAndTemperature() {
        assertEquals(50, DeviceFacts.batteryPct(50, 100))
        assertEquals(100, DeviceFacts.batteryPct(255, 255))
        assertEquals(67, DeviceFacts.batteryPct(2, 3))
        assertNull(DeviceFacts.batteryPct(-1, 100))
        assertNull(DeviceFacts.batteryPct(5, 0))
        assertEquals(36.5, DeviceFacts.temperatureC(365)!!, 0.0)
        assertNull(DeviceFacts.temperatureC(Int.MIN_VALUE))
    }

    @Test
    fun uidArithmetic() {
        assertEquals(0, DeviceFacts.userIdOfUid(10_123))
        assertEquals(11, DeviceFacts.userIdOfUid(1_110_123))
        assertTrue(DeviceFacts.sameApp(10_123, 1_110_123))
        assertFalse(DeviceFacts.sameApp(10_123, 1_110_124))
    }
}
