import Foundation
import Security
import LocalAuthentication

/// Parsed `kaaval://pair?h=<host:port>&f=<sha256-hex>&c=<code>` pairing invite (`NK-1027`).
struct PairingURI: Equatable {
    let host: String
    let fingerprint: String
    let code: String

    static func parse(_ raw: String) -> PairingURI? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("kaaval://pair?"),
              trimmed.utf8.count <= 134 else {
            return nil
        }
        let query = String(trimmed.dropFirst("kaaval://pair?".count))
        var host: String?
        var fingerprint: String?
        var code: String?

        for pair in query.split(separator: "&", omittingEmptySubsequences: false) {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { return nil }
            let key = String(parts[0])
            let val = String(parts[1])
            switch key {
            case "h" where host == nil: host = val
            case "f" where fingerprint == nil: fingerprint = val.lowercased()
            case "c" where code == nil: code = val
            default: return nil
            }
        }
        guard let host, let fingerprint, let code,
              isValidHost(host),
              isValidFingerprint(fingerprint),
              isValidCode(code) else {
            return nil
        }
        return PairingURI(host: host, fingerprint: fingerprint, code: code)
    }

    private static func isValidHost(_ host: String) -> Bool {
        guard !host.isEmpty, host.count <= 80,
              !host.hasPrefix(":"), !host.hasSuffix(":") else {
            return false
        }
        return host.utf8.allSatisfy { b in
            (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122)
                || b == 46 || b == 45 || b == 58 || b == 91 || b == 93
        }
    }

    private static func isValidFingerprint(_ fp: String) -> Bool {
        guard fp.count >= 16, fp.count <= 64 else { return false }
        return fp.utf8.allSatisfy { b in
            (b >= 48 && b <= 57) || (b >= 65 && b <= 70) || (b >= 97 && b <= 102)
        }
    }

    private static func isValidCode(_ code: String) -> Bool {
        guard !code.isEmpty, code.count <= 24 else { return false }
        return code.utf8.allSatisfy { b in
            (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 45
        }
    }
}

/// Persisted metadata for one paired home Kaaval host (`NK-1031`, `NK-1033`).
/// Raw bearer tokens live exclusively in Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).
struct PairedHost: Codable, Identifiable, Equatable {
    let id: String
    let label: String
    let host: String
    let fingerprint: String
    let deviceID: String
    var lastReachableUnix: TimeInterval?

    var baseURL: URL? {
        URL(string: "https://\(host)")
    }
}

/// Response from `GET /api/mobile/summary`.
struct MobileSummary: Decodable, Equatable {
    let status: String
    let host_id: String
    let device_label: String
    let revision: UInt64
    let paused: Bool
    let paused_until_unix: Int64
    let allowed_queries: UInt64
    let blocked_queries: UInt64
    let security_blocks: UInt64
    let enrolled_as_resolver: Bool
}

struct PairResponse: Decodable {
    let device_id: String
    let label: String
    let token: String
    let enrolled_as_resolver: Bool
}

struct SessionResponse: Decodable {
    let csrf_token: String
    let dashboard_path: String
}

/// Device-bound Keychain helper using zero third-party packages.
enum KeychainStore {
    private static let tokenService = "dev.pallattu.kaaval.ios.token"
    private static let hostsService = "dev.pallattu.kaaval.ios.hosts"
    private static let hostsAccount = "paired_hosts_v1"

    static func saveToken(_ token: String, for hostID: String) -> Bool {
        guard let data = token.data(using: .utf8) else { return false }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: tokenService,
            kSecAttrAccount as String: hostID,
        ]
        SecItemDelete(query as CFDictionary)
        var attrs = query
        attrs[kSecValueData as String] = data
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
    }

    static func loadToken(for hostID: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: tokenService,
            kSecAttrAccount as String: hostID,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    static func deleteToken(for hostID: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: tokenService,
            kSecAttrAccount as String: hostID,
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func saveHosts(_ hosts: [PairedHost]) {
        guard let data = try? JSONEncoder().encode(hosts) else { return }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: hostsService,
            kSecAttrAccount as String: hostsAccount,
        ]
        SecItemDelete(query as CFDictionary)
        var attrs = query
        attrs[kSecValueData as String] = data
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(attrs as CFDictionary, nil)
    }

    static func loadHosts() -> [PairedHost] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: hostsService,
            kSecAttrAccount as String: hostsAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data,
              let hosts = try? JSONDecoder().decode([PairedHost].self, from: data) else {
            return []
        }
        return hosts
    }
}

/// Non-secret status snapshot shared with the iOS home-screen widget extension (`NK-1033`).
/// Never stores bearer tokens or raw browsing data.
struct WidgetSnapshot: Codable, Equatable {
    let hostLabel: String
    let paused: Bool
    let pausedUntilUnix: Int64
    let updatedUnix: TimeInterval
}

enum WidgetSnapshotStore {
    private static let suiteName = "group.dev.pallattu.kaaval"
    private static let key = "widget_snapshot_v1"

    static func save(_ snapshot: WidgetSnapshot) {
        let defaults = UserDefaults(suiteName: suiteName) ?? .standard
        guard let data = try? JSONEncoder().encode(snapshot) else { return }
        defaults.set(data, forKey: key)
    }

    static func load() -> WidgetSnapshot? {
        let defaults = UserDefaults(suiteName: suiteName) ?? .standard
        guard let data = defaults.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(WidgetSnapshot.self, from: data)
    }
}

/// Biometric / passcode unlock helper via Apple `LocalAuthentication`.
enum BiometricLock {
    static func authenticate(reason: String) async -> Bool {
        let ctx = LAContext()
        var error: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            return false
        }
        return await withCheckedContinuation { continuation in
            ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
                continuation.resume(returning: ok)
            }
        }
    }
}
