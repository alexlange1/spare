package network.spare.agent.core

/** An address prefix routed into the renter VPN and dropped there. */
data class Cidr(val address: String, val prefixLength: Int)

/**
 * The private, link-local, CGNAT and multicast ranges the v1 split-tunnel VPN blackholes inside renter
 * users (research brief 03 section 5), so a renter cannot reach the miner's router, NAS or printers.
 * Everything else keeps the normal Wi-Fi route.
 */
object LanRanges {
    /** The VPN interface's own addresses (inside blackholed ranges, so they never leak). */
    val INTERFACE_V4 = Cidr("10.111.0.1", 32)
    val INTERFACE_V6 = Cidr("fd00:5a7e::1", 128)

    val IPV4 = listOf(
        Cidr("10.0.0.0", 8),
        Cidr("172.16.0.0", 12),
        Cidr("192.168.0.0", 16),
        Cidr("169.254.0.0", 16),
        Cidr("100.64.0.0", 10),
        Cidr("224.0.0.0", 4),
    )

    /** ULA is required; link-local and multicast are attempted and may be refused by some Android builds. */
    val IPV6_REQUIRED = listOf(Cidr("fc00::", 7))
    val IPV6_OPTIONAL = listOf(Cidr("fe80::", 10), Cidr("ff00::", 8))
}
