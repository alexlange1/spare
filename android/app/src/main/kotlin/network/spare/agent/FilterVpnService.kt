package network.spare.agent

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import network.spare.agent.core.LanRanges

/**
 * v1 network filter inside renter users (research brief 03 section 5): a split-tunnel VPN that routes only
 * private, link-local, CGNAT and multicast ranges into its TUN and drops whatever arrives there, so renter
 * apps cannot reach the miner's LAN while all other traffic keeps the normal Wi-Fi route. The renter
 * profile owner makes it the user's always-on VPN (consent is implied for admin-set always-on VPNs).
 */
class FilterVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var drain: Thread? = null

    @Volatile
    private var running = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        establish()
        return START_STICKY
    }

    override fun onRevoke() {
        shutdown()
        super.onRevoke()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    @Synchronized
    private fun establish() {
        if (tun != null) return
        val builder = Builder().setSession(SESSION_NAME).setMtu(MTU).setBlocking(false)
        builder.addAddress(LanRanges.INTERFACE_V4.address, LanRanges.INTERFACE_V4.prefixLength)
        builder.addAddress(LanRanges.INTERFACE_V6.address, LanRanges.INTERFACE_V6.prefixLength)
        (LanRanges.IPV4 + LanRanges.IPV6_REQUIRED).forEach { builder.addRoute(it.address, it.prefixLength) }
        for (route in LanRanges.IPV6_OPTIONAL) {
            try {
                builder.addRoute(route.address, route.prefixLength)
            } catch (e: IllegalArgumentException) {
                Log.i(TAG, "route ${route.address}/${route.prefixLength} refused: ${e.message}")
            }
        }
        val pfd = builder.establish()
        if (pfd == null) {
            Log.w(TAG, "VPN not prepared; the always-on policy grants consent, so this is a setup error")
            stopSelf()
            return
        }
        tun = pfd
        running = true
        drain = Thread({ drain(pfd) }, "spare-vpn-drain").also { it.start() }
        Log.i(TAG, "LAN blackhole established")
    }

    /** Read and discard every packet routed into the TUN: that is the blackhole. */
    private fun drain(pfd: ParcelFileDescriptor) {
        val buffer = ByteArray(MTU)
        val poll = arrayOf(StructPollfd().apply {
            fd = pfd.fileDescriptor
            events = OsConstants.POLLIN.toShort()
        })
        var dropped = 0L
        while (running) {
            try {
                if (Os.poll(poll, POLL_MS) > 0 && Os.read(pfd.fileDescriptor, buffer, 0, buffer.size) > 0) dropped++
            } catch (e: ErrnoException) {
                if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR) {
                    Log.w(TAG, "TUN read failed", e)
                    break
                }
            }
        }
        Log.i(TAG, "drain stopped after dropping $dropped packets")
    }

    @Synchronized
    private fun shutdown() {
        running = false
        drain?.join(POLL_MS * 2L)
        drain = null
        tun?.close()
        tun = null
    }

    private companion object {
        const val TAG = "SpareVpn"
        const val SESSION_NAME = "Spare network filter"
        const val MTU = 1500
        const val POLL_MS = 500
    }
}
