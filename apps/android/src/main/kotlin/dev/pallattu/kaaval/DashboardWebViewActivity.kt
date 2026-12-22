package dev.pallattu.kaaval

import android.annotation.SuppressLint
import android.app.Activity
import android.net.Uri
import android.net.http.SslError
import android.os.Build
import android.os.Bundle
import android.webkit.CookieManager
import android.webkit.SslErrorHandler
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast

/**
 * Origin-locked, TLS-pinned WebView for the paired Kaaval dashboard (`ADR 0004`, `NK-1032`).
 */
class DashboardWebViewActivity : Activity() {
    private lateinit var webView: WebView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val host = intent.getStringExtra(EXTRA_HOST) ?: return finish()
        val fingerprint = intent.getStringExtra(EXTRA_FINGERPRINT) ?: return finish()
        val cookies = intent.getStringArrayListExtra(EXTRA_COOKIES) ?: arrayListOf()

        val baseUri = Uri.parse("https://$host")
        val expectedHost = baseUri.host ?: return finish()
        val expectedPort = if (baseUri.port == -1) 443 else baseUri.port

        val cookieManager = CookieManager.getInstance()
        cookieManager.setAcceptCookie(true)
        for (c in cookies) {
            cookieManager.setCookie("https://$host", c)
        }
        cookieManager.flush()

        webView = WebView(this)
        webView.settings.javaScriptEnabled = false
        webView.settings.domStorageEnabled = false
        webView.settings.allowFileAccess = false
        webView.settings.allowContentAccess = false
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest
            ): Boolean {
                val u = request.url
                val port = if (u.port == -1) 443 else u.port
                return !(u.scheme == "https" && u.host == expectedHost && port == expectedPort)
            }

            override fun onReceivedSslError(
                view: WebView,
                handler: SslErrorHandler,
                error: SslError
            ) {
                val cert = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    error.certificate.x509Certificate
                } else {
                    null
                }
                if (cert != null && CertificatePinning.matches(cert, fingerprint)) {
                    handler.proceed()
                } else {
                    handler.cancel()
                    Toast.makeText(
                        this@DashboardWebViewActivity,
                        "TLS certificate fingerprint mismatch. Connection blocked.",
                        Toast.LENGTH_LONG
                    ).show()
                    finish()
                }
            }
        }
        setContentView(webView)
        webView.loadUrl("https://$host/")
    }

    override fun onDestroy() {
        CookieManager.getInstance().removeSessionCookies(null)
        if (::webView.isInitialized) {
            webView.destroy()
        }
        super.onDestroy()
    }

    companion object {
        const val EXTRA_HOST = "host"
        const val EXTRA_FINGERPRINT = "fingerprint"
        const val EXTRA_COOKIES = "cookies"
    }
}
