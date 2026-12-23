package dev.pallattu.kaaval

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.text.InputType
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import java.util.UUID
import java.util.concurrent.Executors

/**
 * Zero-dependency Android companion activity (`NK-1032`, partial `NK-1033`).
 *
 * Uses platform Views, Android Keystore, BiometricPrompt, HttpsURLConnection, and
 * `kaaval://pair` deep links opened by the phone's built-in Camera app (no CAMERA
 * permission and no third-party QR library required).
 */
class MainActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var store: KeystoreStore
    private lateinit var root: LinearLayout
    private lateinit var statusView: TextView
    private var hosts: MutableList<PairedHost> = mutableListOf()
    private var activeHostId: String? = null
    private var unlocked = false
    private var lastSummary: MobileSummary? = null
    private var lastError: String? = null
    private var pendingDeepLink: PairingUri? = null
    private var discovery: LocalDiscovery? = null
    private var discoveredHosts: List<String> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = KeystoreStore(this)
        hosts = store.loadHosts().toMutableList()
        activeHostId = hosts.firstOrNull()?.id

        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (20 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad, pad, pad)
        }
        statusView = TextView(this)
        setContentView(ScrollView(this).apply { addView(root) })

        discovery = LocalDiscovery(this) { names ->
            runOnUiThread {
                if (names != discoveredHosts) {
                    discoveredHosts = names
                    if (unlocked && hosts.isEmpty()) {
                        render()
                    }
                }
            }
        }
        discovery?.start()

        handleIncomingIntent(intent)
        if (hosts.isEmpty()) {
            unlocked = true
            render()
            maybePromptPendingLink()
        } else {
            promptUnlock()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
        if (unlocked) {
            maybePromptPendingLink()
        }
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val data = intent?.data ?: return
        if (data.scheme == "kaaval" && data.host == "pair") {
            val parsed = PairingUri.parse(data.toString())
            if (parsed != null) {
                pendingDeepLink = parsed
            } else {
                Toast.makeText(this, "Invalid Kaaval pairing link.", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun activeHost(): PairedHost? {
        return hosts.firstOrNull { it.id == activeHostId } ?: hosts.firstOrNull()
    }

    private fun promptUnlock() {
        root.removeAllViews()
        root.addView(TextView(this).apply {
            text = "Kaaval"
            textSize = 24f
        })
        root.addView(TextView(this).apply {
            text = "Unlock with biometrics or device credentials to manage your home network."
        })
        root.addView(Button(this).apply {
            text = "Unlock"
            setOnClickListener { promptUnlock() }
        })

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            unlocked = true
            render()
            refreshSummary()
            maybePromptPendingLink()
            return
        }

        val builder = BiometricPrompt.Builder(this)
            .setTitle("Unlock Kaaval")
            .setSubtitle("Access paired household controls")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setDeviceCredentialAllowed(true)
        }
        builder.build().authenticate(
            CancellationSignal(),
            mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    unlocked = true
                    render()
                    refreshSummary()
                    maybePromptPendingLink()
                }
            }
        )
    }

    private fun maybePromptPendingLink() {
        val uri = pendingDeepLink ?: return
        pendingDeepLink = null
        val labelInput = EditText(this).apply {
            setText(Build.MODEL ?: "Android phone")
        }
        AlertDialog.Builder(this)
            .setTitle("Pair with ${uri.host}?")
            .setMessage("Pin certificate fingerprint:\n${uri.fingerprint.take(24)}...\n\nPhone label:")
            .setView(labelInput)
            .setPositiveButton("Pair") { _, _ ->
                val label = labelInput.text.toString().trim().ifEmpty { "Android phone" }
                pairWith(uri, label)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun showManualPairDialog() {
        val labelInput = EditText(this).apply {
            hint = "Phone label (e.g. Parent Pixel)"
            setText(Build.MODEL ?: "Android phone")
        }
        val uriInput = EditText(this).apply {
            hint = "kaaval://pair?h=...&f=...&c=..."
            inputType = InputType.TYPE_TEXT_VARIATION_URI
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(labelInput)
            addView(uriInput)
        }
        AlertDialog.Builder(this)
            .setTitle("Manual Pairing")
            .setMessage("Tip: You can also point your phone's Camera app at the QR code on /status#mobile-pairing to open Kaaval automatically.")
            .setView(box)
            .setPositiveButton("Pair") { _, _ ->
                val parsed = PairingUri.parse(uriInput.text.toString())
                if (parsed == null) {
                    Toast.makeText(this, "Invalid pairing URI format.", Toast.LENGTH_LONG).show()
                } else {
                    val label = labelInput.text.toString().trim().ifEmpty { "Android phone" }
                    pairWith(parsed, label)
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun pairWith(uri: PairingUri, label: String) {
        val deviceId = "android-" + UUID.randomUUID().toString().take(8)
        executor.execute {
            try {
                val res = KaavalApiClient(uri.host, uri.fingerprint).pair(uri.code, deviceId, label)
                val record = PairedHost(
                    id = UUID.randomUUID().toString(),
                    label = res.label,
                    host = uri.host,
                    fingerprint = uri.fingerprint,
                    deviceId = res.deviceId
                )
                store.saveToken(record.id, res.token)
                runOnUiThread {
                    hosts.add(record)
                    store.saveHosts(hosts)
                    activeHostId = record.id
                    lastError = null
                    render()
                    refreshSummary()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    lastError = e.message ?: "Pairing failed"
                    render()
                }
            }
        }
    }

    private fun refreshSummary() {
        val host = activeHost() ?: return
        val token = store.loadToken(host.id) ?: return
        executor.execute {
            try {
                val summary = KaavalApiClient(host.host, host.fingerprint).fetchSummary(token)
                runOnUiThread {
                    lastSummary = summary
                    lastError = null
                    render()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    lastSummary = null
                    lastError = e.message ?: "Host unreachable"
                    render()
                }
            }
        }
    }

    private fun setPause(minutes: Int) {
        val host = activeHost() ?: return
        val token = store.loadToken(host.id) ?: return
        executor.execute {
            try {
                KaavalApiClient(host.host, host.fingerprint).setPause(token, minutes)
                refreshSummary()
            } catch (e: Exception) {
                runOnUiThread {
                    lastError = e.message ?: "Unable to update pause state"
                    render()
                }
            }
        }
    }

    private fun openDashboard() {
        val host = activeHost() ?: return
        val token = store.loadToken(host.id) ?: return
        executor.execute {
            try {
                val session = KaavalApiClient(host.host, host.fingerprint).exchangeSession(token)
                runOnUiThread {
                    startActivity(
                        Intent(this, DashboardWebViewActivity::class.java).apply {
                            putExtra(DashboardWebViewActivity.EXTRA_HOST, host.host)
                            putExtra(DashboardWebViewActivity.EXTRA_FINGERPRINT, host.fingerprint)
                            putStringArrayListExtra(
                                DashboardWebViewActivity.EXTRA_COOKIES,
                                ArrayList(session.cookies)
                            )
                        }
                    )
                }
            } catch (e: Exception) {
                runOnUiThread {
                    lastError = e.message ?: "Unable to open dashboard"
                    render()
                }
            }
        }
    }

    private fun render() {
        root.removeAllViews()
        root.addView(TextView(this).apply {
            text = "Kaaval"
            textSize = 24f
        })

        if (hosts.isEmpty()) {
            root.addView(TextView(this).apply {
                text = "Point your phone's Camera app at the QR code on your desktop dashboard (/status#mobile-pairing), or enter the pairing URI manually."
            })
            root.addView(Button(this).apply {
                text = "Enter Pairing URI Manually"
                setOnClickListener { showManualPairDialog() }
            })
            if (discoveredHosts.isNotEmpty()) {
                root.addView(TextView(this).apply {
                    text = "Discovered on home Wi-Fi (hint only): " + discoveredHosts.joinToString(", ") +
                        "\nDiscovery never pairs automatically. Scan the desktop QR code to pin its TLS certificate."
                })
            }
            lastError?.let { err ->
                root.addView(TextView(this).apply { text = err })
            }
            return
        }

        if (hosts.size > 1) {
            val spinner = Spinner(this)
            spinner.adapter = ArrayAdapter(
                this,
                android.R.layout.simple_spinner_dropdown_item,
                hosts.map { "${it.label} (${it.host})" }
            )
            val idx = hosts.indexOfFirst { it.id == activeHostId }.coerceAtLeast(0)
            spinner.setSelection(idx)
            spinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(parent: AdapterView<*>?, view: View?, pos: Int, id: Long) {
                    val picked = hosts[pos].id
                    if (picked != activeHostId) {
                        activeHostId = picked
                        refreshSummary()
                    }
                }
                override fun onNothingSelected(parent: AdapterView<*>?) {}
            }
            root.addView(spinner)
        }

        val host = activeHost() ?: return
        statusView = TextView(this).apply {
            text = buildString {
                appendLine("Host: ${host.label} (${host.host})")
                val s = lastSummary
                if (s != null) {
                    if (s.paused) {
                        appendLine("State: Family restrictions paused (security active)")
                        if (s.pausedUntilUnix > 0) {
                            val fmt = java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT)
                            appendLine("Resumes: ${fmt.format(java.util.Date(s.pausedUntilUnix * 1000L))}")
                        }
                    } else {
                        appendLine("State: Protecting")
                    }
                    appendLine("Policy revision: ${s.revision}")
                    appendLine("Security blocks: ${s.securityBlocks}")
                    appendLine("Blocked / Allowed: ${s.blockedQueries} / ${s.allowedQueries}")
                } else if (lastError != null) {
                    appendLine(lastError)
                } else {
                    appendLine("Checking reachability on home Wi-Fi...")
                }
            }
        }
        root.addView(statusView)

        root.addView(Button(this).apply {
            text = "Refresh Status"
            setOnClickListener { refreshSummary() }
        })

        val pauseRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        for ((label, mins) in listOf("5m" to 5, "15m" to 15, "1h" to 60, "Resume" to 0)) {
            pauseRow.addView(Button(this).apply {
                text = label
                setOnClickListener { setPause(mins) }
            })
        }
        root.addView(pauseRow)

        root.addView(Button(this).apply {
            text = "Open Full Dashboard"
            setOnClickListener { openDashboard() }
        })
        root.addView(Button(this).apply {
            text = "Pair Another Home (Manual URI)"
            setOnClickListener { showManualPairDialog() }
        })
        root.addView(Button(this).apply {
            text = "Unpair This Host"
            setOnClickListener {
                store.deleteToken(host.id)
                hosts.removeAll { it.id == host.id }
                store.saveHosts(hosts)
                activeHostId = hosts.firstOrNull()?.id
                lastSummary = null
                lastError = null
                render()
            }
        })
    }

    override fun onDestroy() {
        discovery?.stop()
        executor.shutdownNow()
        super.onDestroy()
    }
}
