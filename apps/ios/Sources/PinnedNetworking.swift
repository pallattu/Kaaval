import CryptoKit
import Foundation
import Security

enum KaavalAPIError: Error, LocalizedError {
    case invalidHost
    case unauthorized
    case certificateMismatch
    case serverError(Int, String)
    case offline(String)

    var errorDescription: String? {
        switch self {
        case .invalidHost:
            return "Invalid Kaaval host address."
        case .unauthorized:
            return "This phone is no longer paired or was revoked on the desktop."
        case .certificateMismatch:
            return "Host TLS certificate fingerprint did not match. Refusing connection for safety."
        case .serverError(let code, let message):
            return "Host returned HTTP \(code): \(message)"
        case .offline(let detail):
            return "Not reachable on this network: \(detail)"
        }
    }
}

/// Leaf DER SHA-256 certificate pinning verifier (`NK-926`, `NK-1031`).
/// Never accepts arbitrary self-signed certificates; only exact pinned digest matches pass.
enum CertificatePinning {
    static func leafSHA256Hex(from trust: SecTrust) -> String? {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first else {
            return nil
        }
        let der = SecCertificateCopyData(leaf) as Data
        let digest = SHA256.hash(data: der)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    static func matches(trust: SecTrust, expectedHex: String) -> Bool {
        guard let actual = leafSHA256Hex(from: trust) else { return false }
        let expected = expectedHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let actualBytes = Array(actual.utf8)
        let expectedBytes = Array(expected.utf8)
        guard !expectedBytes.isEmpty, actualBytes.count == expectedBytes.count else {
            return false
        }
        var diff: UInt8 = 0
        for (a, b) in zip(actualBytes, expectedBytes) {
            diff |= (a ^ b)
        }
        return diff == 0
    }
}

/// `URLSessionDelegate` enforcing exact SHA-256 pinning against the paired Kaaval host.
final class PinnedSessionDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    private let expectedFingerprint: String

    init(expectedFingerprint: String) {
        self.expectedFingerprint = expectedFingerprint
    }

    func urlSession(
        _ session: URLSession,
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
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

/// Minimal HTTPS API client matching `crates/web/src/mobile_api.rs` (`NK-1030`).
final class KaavalAPIClient {
    private let host: String
    private let expectedFingerprint: String
    private let session: URLSession

    init(host: String, expectedFingerprint: String) {
        self.host = host
        self.expectedFingerprint = expectedFingerprint
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 8
        config.timeoutIntervalForResource = 12
        self.session = URLSession(
            configuration: config,
            delegate: PinnedSessionDelegate(expectedFingerprint: expectedFingerprint),
            delegateQueue: nil
        )
    }

    private func url(for path: String) throws -> URL {
        guard let url = URL(string: "https://\(host)\(path)") else {
            throw KaavalAPIError.invalidHost
        }
        return url
    }

    private static func formEncoded(_ pairs: [(String, String)]) -> Data {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        let body = pairs.map { key, val in
            let k = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
            let v = val.addingPercentEncoding(withAllowedCharacters: allowed) ?? val
            return "\(k)=\(v)"
        }.joined(separator: "&")
        return Data(body.utf8)
    }

    private func send(_ req: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse else {
                throw KaavalAPIError.offline("Unexpected response type.")
            }
            return (data, http)
        } catch let err as URLError where err.code == .cancelled || err.code == .serverCertificateUntrusted {
            throw KaavalAPIError.certificateMismatch
        } catch let err as KaavalAPIError {
            throw err
        } catch {
            throw KaavalAPIError.offline(error.localizedDescription)
        }
    }

    func pair(code: String, deviceID: String, label: String) async throws -> PairResponse {
        var req = URLRequest(url: try url(for: "/api/admin/pair"))
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.httpBody = Self.formEncoded([
            ("code", code),
            ("device_id", deviceID),
            ("label", label),
            ("host_fingerprint", expectedFingerprint),
        ])
        let (data, http) = try await send(req)
        guard http.statusCode == 200 else {
            throw KaavalAPIError.serverError(
                http.statusCode,
                String(data: data, encoding: .utf8) ?? "Pairing failed"
            )
        }
        return try JSONDecoder().decode(PairResponse.self, from: data)
    }

    func fetchSummary(token: String) async throws -> MobileSummary {
        var req = URLRequest(url: try url(for: "/api/mobile/summary"))
        req.httpMethod = "GET"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let (data, http) = try await send(req)
        if http.statusCode == 401 { throw KaavalAPIError.unauthorized }
        guard http.statusCode == 200 else {
            throw KaavalAPIError.serverError(http.statusCode, "Unable to read status")
        }
        return try JSONDecoder().decode(MobileSummary.self, from: data)
    }

    func setPause(token: String, minutes: Int) async throws {
        var req = URLRequest(url: try url(for: "/api/mobile/pause"))
        req.httpMethod = "POST"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.httpBody = Self.formEncoded([("minutes", String(minutes))])
        let (_, http) = try await send(req)
        if http.statusCode == 401 { throw KaavalAPIError.unauthorized }
        guard http.statusCode == 200 else {
            throw KaavalAPIError.serverError(http.statusCode, "Unable to update pause state")
        }
    }

    func exchangeSession(token: String) async throws -> [HTTPCookie] {
        var req = URLRequest(url: try url(for: "/api/mobile/session"))
        req.httpMethod = "POST"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let (data, http) = try await send(req)
        if http.statusCode == 401 { throw KaavalAPIError.unauthorized }
        guard http.statusCode == 200 else {
            throw KaavalAPIError.serverError(http.statusCode, "Unable to start dashboard session")
        }
        _ = try? JSONDecoder().decode(SessionResponse.self, from: data)
        let headerFields = http.allHeaderFields.reduce(into: [String: String]()) { acc, item in
            if let k = item.key as? String, let v = item.value as? String {
                acc[k] = v
            }
        }
        guard let reqURL = req.url else { return [] }
        return HTTPCookie.cookies(withResponseHeaderFields: headerFields, for: reqURL)
    }
}
