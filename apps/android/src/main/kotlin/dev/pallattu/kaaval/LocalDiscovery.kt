package dev.pallattu.kaaval

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo

/**
 * Zero-dependency platform mDNS/NSD browser for `_kaaval._tcp.` hosts on home Wi-Fi (`NK-1033`).
 *
 * Discovered hosts are strictly read-only hints; pairing always requires an explicit
 * QR/deep-link `kaaval://pair` URI carrying the pinned SHA-256 TLS certificate fingerprint.
 */
class LocalDiscovery(
    context: Context,
    private val onChanged: (List<String>) -> Unit
) {
    private val nsdManager = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private val found = linkedSetOf<String>()
    private var listener: NsdManager.DiscoveryListener? = null

    fun start() {
        stop()
        val mgr = nsdManager ?: return
        val l = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}

            override fun onServiceFound(service: NsdServiceInfo) {
                if (service.serviceType.startsWith("_kaaval._tcp")) {
                    synchronized(found) {
                        found.add(service.serviceName)
                        onChanged(found.toList().sorted())
                    }
                }
            }

            override fun onServiceLost(service: NsdServiceInfo) {
                synchronized(found) {
                    found.remove(service.serviceName)
                    onChanged(found.toList().sorted())
                }
            }

            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                stop()
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        listener = l
        try {
            mgr.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, l)
        } catch (_: Exception) {
            listener = null
        }
    }

    fun stop() {
        val mgr = nsdManager ?: return
        val l = listener ?: return
        listener = null
        try {
            mgr.stopServiceDiscovery(l)
        } catch (_: Exception) {
            // Already stopped or not registered.
        }
    }

    companion object {
        const val SERVICE_TYPE = "_kaaval._tcp."
    }
}
