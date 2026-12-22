package dev.pallattu.kaaval

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Parsed `kaaval://pair?h=<host:port>&f=<sha256-hex>&c=<code>` invite (`NK-1027`, `NK-1032`).
 */
data class PairingUri(
    val host: String,
    val fingerprint: String,
    val code: String
) {
    companion object {
        private const val PREFIX = "kaaval://pair?"
        private const val MAX_BYTES = 134

        fun parse(raw: String): PairingUri? {
            val trimmed = raw.trim()
            if (!trimmed.startsWith(PREFIX) || trimmed.toByteArray(Charsets.UTF_8).size > MAX_BYTES) {
                return null
            }
            val query = trimmed.removePrefix(PREFIX)
            var host: String? = null
            var fp: String? = null
            var code: String? = null
            for (pair in query.split('&')) {
                val eq = pair.indexOf('=')
                if (eq <= 0 || eq == pair.length - 1) return null
                val k = pair.substring(0, eq)
                val v = pair.substring(eq + 1)
                when (k) {
                    "h" -> if (host == null) host = v else return null
                    "f" -> if (fp == null) fp = v.lowercase() else return null
                    "c" -> if (code == null) code = v else return null
                    else -> return null
                }
            }
            val h = host ?: return null
            val f = fp ?: return null
            val c = code ?: return null
            if (!isValidHost(h) || !isValidFingerprint(f) || !isValidCode(c)) return null
            return PairingUri(h, f, c)
        }

        private fun isValidHost(host: String): Boolean {
            if (host.isEmpty() || host.length > 80 || host.startsWith(':') || host.endsWith(':')) {
                return false
            }
            return host.all { ch ->
                ch.isLetterOrDigit() || ch == '.' || ch == '-' || ch == ':' || ch == '[' || ch == ']'
            }
        }

        private fun isValidFingerprint(fp: String): Boolean {
            if (fp.length !in 16..64) return false
            return fp.all { ch -> ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F' }
        }

        private fun isValidCode(code: String): Boolean {
            if (code.isEmpty() || code.length > 24) return false
            return code.all { ch -> ch.isLetterOrDigit() || ch == '-' }
        }
    }
}

data class PairedHost(
    val id: String,
    val label: String,
    val host: String,
    val fingerprint: String,
    val deviceId: String
)

data class MobileSummary(
    val status: String,
    val hostId: String,
    val deviceLabel: String,
    val revision: Long,
    val paused: Boolean,
    val pausedUntilUnix: Long,
    val allowedQueries: Long,
    val blockedQueries: Long,
    val securityBlocks: Long,
    val enrolledAsResolver: Boolean
)

data class PairResponse(
    val deviceId: String,
    val label: String,
    val token: String,
    val enrolledAsResolver: Boolean
)

/**
 * Hardware/OS-backed AES-256-GCM secret storage using only platform Android Keystore
 * and SharedPreferences (zero third-party dependencies).
 */
class KeystoreStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private fun encrypt(plaintext: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(iv, Base64.NO_WRAP) + ":" +
            Base64.encodeToString(ciphertext, Base64.NO_WRAP)
    }

    private fun decrypt(encoded: String): String? {
        return try {
            val parts = encoded.split(':', limit = 2)
            if (parts.size != 2) return null
            val iv = Base64.decode(parts[0], Base64.NO_WRAP)
            val ct = Base64.decode(parts[1], Base64.NO_WRAP)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }

    fun saveToken(hostId: String, token: String) {
        prefs.edit().putString("tok_$hostId", encrypt(token)).apply()
    }

    fun loadToken(hostId: String): String? {
        val raw = prefs.getString("tok_$hostId", null) ?: return null
        return decrypt(raw)
    }

    fun deleteToken(hostId: String) {
        prefs.edit().remove("tok_$hostId").apply()
    }

    fun saveHosts(hosts: List<PairedHost>) {
        val arr = JSONArray()
        for (h in hosts) {
            val obj = JSONObject()
                .put("id", h.id)
                .put("label", h.label)
                .put("host", h.host)
                .put("fingerprint", h.fingerprint)
                .put("deviceId", h.deviceId)
            arr.put(obj)
        }
        prefs.edit().putString(HOSTS_KEY, encrypt(arr.toString())).apply()
    }

    fun loadHosts(): List<PairedHost> {
        val raw = prefs.getString(HOSTS_KEY, null) ?: return emptyList()
        val json = decrypt(raw) ?: return emptyList()
        return try {
            val arr = JSONArray(json)
            val out = mutableListOf<PairedHost>()
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                out.add(
                    PairedHost(
                        id = obj.getString("id"),
                        label = obj.getString("label"),
                        host = obj.getString("host"),
                        fingerprint = obj.getString("fingerprint"),
                        deviceId = obj.getString("deviceId")
                    )
                )
            }
            out
        } catch (_: Exception) {
            emptyList()
        }
    }

    companion object {
        private const val PREFS_NAME = "kaaval_secure_prefs"
        private const val HOSTS_KEY = "paired_hosts_v1"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "dev.pallattu.kaaval.master_key"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
