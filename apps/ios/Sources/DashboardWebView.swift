import SwiftUI
import WebKit

/// Pinned `WKWebView` restricted strictly to the paired Kaaval host origin (`ADR 0004`, `NK-1031`).
struct DashboardWebView: UIViewRepresentable {
    let host: PairedHost
    let cookies: [HTTPCookie]
    let onCertificateError: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(host: host, onCertificateError: onCertificateError)
    }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator

        let store = config.websiteDataStore.httpCookieStore
        let group = DispatchGroup()
        for cookie in cookies {
            group.enter()
            store.setCookie(cookie) { group.leave() }
        }
        group.notify(queue: .main) {
            guard let url = host.baseURL else { return }
            webView.load(URLRequest(url: url))
        }
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}

    final class Coordinator: NSObject, WKNavigationDelegate {
        private let expectedHost: String
        private let expectedPort: Int?
        private let expectedFingerprint: String
        private let onCertificateError: (String) -> Void

        init(host: PairedHost, onCertificateError: @escaping (String) -> Void) {
            let parsed = host.baseURL
            self.expectedHost = parsed?.host ?? host.host
            self.expectedPort = parsed?.port
            self.expectedFingerprint = host.fingerprint
            self.onCertificateError = onCertificateError
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            guard let url = navigationAction.request.url else {
                decisionHandler(.cancel)
                return
            }
            if url.scheme == "https",
               url.host == expectedHost,
               url.port == expectedPort {
                decisionHandler(.allow)
            } else {
                decisionHandler(.cancel)
            }
        }

        func webView(
            _ webView: WKWebView,
            didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
                  let trust = challenge.protectionSpace.serverTrust else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            if CertificatePinning.matches(trust: trust, expectedHex: expectedFingerprint) {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                DispatchQueue.main.async {
                    self.onCertificateError("Certificate fingerprint mismatch. Connection blocked.")
                }
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
        }
    }
}
