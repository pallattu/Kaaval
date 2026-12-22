package dev.pallattu.kaaval

import org.json.JSONObject
import java.io.BufferedReader
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.X509TrustManager

sealed class ApiException(message: String) : Exception(message) {
    class Unauthorized : ApiException("This phone is no longer paired or was revoked on the desktop.")
    class CertificateMismatch : ApiException("Host TLS certificate fingerprint did not match. Connection refused.")
    class ServerError(val code: Int, detail: String) : ApiException("Host returned HTTP $code: $detail")
    class Offline(detail: String) : ApiException("Not reachable on this network: $detail")
}

/**
 * Constant-time SHA-256 leaf X.509 DER certificate pinning verifier (`NK-926`, `NK-1032`).
 * Never accepts arbitrary self-signed certificates; only exact pinned digest matches pass.
 */
object CertificatePinning {
    fun sha256Hex(cert: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun matches(cert: X509Certificate, expectedHex: String): Boolean {
        val actual = sha256Hex(cert).lowercase().toByteArray(Charsets.US_ASCII)
        val expected = expectedHex.trim().lowercase().toByteArray(Charsets.US_ASCII)
        if (expected.isEmpty() || actual.size != expected.size) return false
        var diff = 0
        for (i in actual.indices) {
            diff = diff or (actual[i].toInt() xor expected[i].toInt())
        }
        return diff == 0
    }
}

private class PinnedTrustManager(private val expectedFingerprint: String) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        throw CertificateException("Client auth not supported")
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        val leaf = chain?.firstOrNull() ?: throw CertificateException("Empty certificate chain")
        if (!CertificatePinning.matches(leaf, expectedFingerprint)) {
            throw CertificateException("Pinned TLS certificate fingerprint mismatch")
        }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

data class SessionResult(
    val csrfToken: String,
    val cookies: List<String>
)

/**
 * Minimal stdlib `HttpsURLConnection` client matching `crates/web/src/mobile_api.rs` (`NK-1030`).
 */
class KaavalApiClient(
    private val host: String,
    private val expectedFingerprint: String
) {
    private val sslContext: SSLContext = SSLContext.getInstance("TLS").apply {
        init(null, arrayOf(PinnedTrustManager(expectedFingerprint)), SecureRandom())
    }

    private fun openConnection(path: String, method: String, token: String? = null): HttpsURLConnection {
        val conn = URL("https://$host$path").openConnection() as HttpsURLConnection
        conn.sslSocketFactory = sslContext.socketFactory
        // Identity is cryptographically pinned by exact SHA-256 leaf DER digest above.
        conn.hostnameVerifier = HostnameVerifier { _, session ->
            val leaf = session.peerCertificates.firstOrNull() as? X509Certificate
            leaf != null && CertificatePinning.matches(leaf, expectedFingerprint)
        }
        conn.requestMethod = method
        conn.connectTimeout = 8_000
        conn.readTimeout = 10_000
        conn.instanceFollowRedirects = false
        if (token != null) {
            conn.setRequestProperty("Authorization", "Bearer $token")
        }
        return conn
    }

    private fun formEncode(pairs: List<Pair<String, String>>): ByteArray {
        val encoded = pairs.joinToString("&") { (k, v) ->
            URLEncoder.encode(k, "UTF-8") + "=" + URLEncoder.encode(v, "UTF-8")
        }
        return encoded.toByteArray(Charsets.UTF_8)
    }

    private fun readBody(conn: HttpsURLConnection): String {
        val stream = if (conn.responseCode in 200..299) conn.inputStream else conn.errorStream
        return stream?.bufferedReader(Charsets.UTF_8)?.use(BufferedReader::readText) ?: ""
    }

    private inline fun <T> guarded(block: () -> T): T {
        return try {
            block()
        } catch (e: ApiException) {
            throw e
        } catch (_: SSLHandshakeException) {
            throw ApiException.CertificateMismatch()
        } catch (e: Exception) {
            throw ApiException.Offline(e.message ?: "Connection failed")
        }
    }

    fun pair(code: String, deviceId: String, label: String): PairResponse = guarded {
        val body = formEncode(
            listOf(
                "code" to code,
                "device_id" to deviceId,
                "label" to label,
                "host_fingerprint" to expectedFingerprint
            )
        )
        val conn = openConnection("/api/admin/pair", "POST")
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
        conn.outputStream.use { it.write(body) }
        val text = readBody(conn)
        if (conn.responseCode != 200) {
            throw ApiException.ServerError(conn.responseCode, text)
        }
        val obj = JSONObject(text)
        PairResponse(
            deviceId = obj.getString("device_id"),
            label = obj.getString("label"),
            token = obj.getString("token"),
            enrolledAsResolver = obj.optBoolean("enrolled_as_resolver", false)
        )
    }

    fun fetchSummary(token: String): MobileSummary = guarded {
        val conn = openConnection("/api/mobile/summary", "GET", token)
        if (conn.responseCode == 401) throw ApiException.Unauthorized()
        val text = readBody(conn)
        if (conn.responseCode != 200) {
            throw ApiException.ServerError(conn.responseCode, text)
        }
        val obj = JSONObject(text)
        MobileSummary(
            status = obj.getString("status"),
            hostId = obj.getString("host_id"),
            deviceLabel = obj.getString("device_label"),
            revision = obj.getLong("revision"),
            paused = obj.getBoolean("paused"),
            pausedUntilUnix = obj.getLong("paused_until_unix"),
            allowedQueries = obj.getLong("allowed_queries"),
            blockedQueries = obj.getLong("blocked_queries"),
            securityBlocks = obj.getLong("security_blocks"),
            enrolledAsResolver = obj.optBoolean("enrolled_as_resolver", false)
        )
    }

    fun setPause(token: String, minutes: Int) = guarded {
        val body = formEncode(listOf("minutes" to minutes.toString()))
        val conn = openConnection("/api/mobile/pause", "POST", token)
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
        conn.outputStream.use { it.write(body) }
        if (conn.responseCode == 401) throw ApiException.Unauthorized()
        if (conn.responseCode != 200) {
            throw ApiException.ServerError(conn.responseCode, readBody(conn))
        }
    }

    fun exchangeSession(token: String): SessionResult = guarded {
        val conn = openConnection("/api/mobile/session", "POST", token)
        if (conn.responseCode == 401) throw ApiException.Unauthorized()
        val text = readBody(conn)
        if (conn.responseCode != 200) {
            throw ApiException.ServerError(conn.responseCode, text)
        }
        val cookies = conn.headerFields
            .filterKeys { it != null && it.equals("Set-Cookie", ignoreCase = true) }
            .values
            .flatten()
        val csrf = JSONObject(text).optString("csrf_token", "")
        SessionResult(csrf, cookies)
    }
}
