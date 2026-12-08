package network.spare.agent.core

/** Pure conversions of raw device facts into protocol values. */
object DeviceFacts {
    private val PATCH_LEVEL = Regex("^(\\d{4})-(\\d{2})(?:-(\\d{2}))?$")
    private val BOOT_ID = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

    /** `Build.VERSION.SECURITY_PATCH` (`"2026-11-05"`) as YYYYMM (`202611`), or null if malformed. */
    fun patchLevelYyyymm(securityPatch: String): Int? {
        val match = PATCH_LEVEL.matchEntire(securityPatch.trim()) ?: return null
        val year = match.groupValues[1].toInt()
        val month = match.groupValues[2].toInt()
        return if (month in 1..12) year * 100 + month else null
    }

    /** Content of `/proc/sys/kernel/random/boot_id`, validated (a lower-case UUID that changes per boot). */
    fun parseBootId(text: String): String {
        val id = text.trim()
        require(BOOT_ID.matches(id)) { "boot_id is not a UUID" }
        return id
    }

    /** Battery percentage from `EXTRA_LEVEL` / `EXTRA_SCALE`, or null when unknown. */
    fun batteryPct(level: Int, scale: Int): Int? =
        if (level < 0 || scale <= 0) null else ((level * 100L + scale / 2) / scale).toInt().coerceIn(0, 100)

    /** Battery temperature from `EXTRA_TEMPERATURE` (tenths of a degree Celsius), or null when unknown. */
    fun temperatureC(tenths: Int): Double? = if (tenths == Int.MIN_VALUE) null else tenths / 10.0

    /** Android user id of a uid (`uid / 100000`). */
    fun userIdOfUid(uid: Int): Int = uid / Protocol.PER_USER_RANGE

    /** True if two uids belong to the same app (same app id) in any users. */
    fun sameApp(uidA: Int, uidB: Int): Boolean =
        uidA % Protocol.PER_USER_RANGE == uidB % Protocol.PER_USER_RANGE
}
