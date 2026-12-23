import AppKit
import CoreLocation
import CoreWLAN
import CryptoKit
import LocalAuthentication
import Security
import ServiceManagement
import SwiftUI
import WebKit

enum DeviceAuthHelper {
    private static let service = "dev.pallattu.kaaval.dashboard"
    private static let account = "admin"

    static func hasSavedPassword() -> Bool {
        // Query attributes only so checking existence never triggers a Keychain password prompt.
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        return SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess
    }

    static func savePassword(_ password: String) -> Bool {
        guard let data = password.data(using: .utf8) else { return false }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
        var attrs = query
        attrs[kSecValueData as String] = data
        var acError: Unmanaged<CFError>?
        if let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .userPresence,
            &acError
        ) {
            var aclAttrs = attrs
            aclAttrs[kSecAttrAccessControl as String] = access
            if SecItemAdd(aclAttrs as CFDictionary, nil) == errSecSuccess {
                return true
            }
        }
        // Fallback for ad-hoc local builds lacking Keychain access-control entitlements.
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
    }

    static func loadPassword(context: LAContext? = nil) -> String? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    static func deletePassword() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func authenticateContext(reason: String, completion: @escaping (LAContext?) -> Void) {
        let ctx = LAContext()
        var error: NSError?
        // Prefer Touch ID biometrics first; fall back to Mac login password only if unavailable.
        let policy: LAPolicy = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        if policy == .deviceOwnerAuthentication && !ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
            DispatchQueue.main.async { completion(nil) }
            return
        }
        ctx.evaluatePolicy(policy, localizedReason: reason) { ok, evalError in
            if ok {
                DispatchQueue.main.async { completion(ctx) }
                return
            }
            if policy == .deviceOwnerAuthenticationWithBiometrics,
               let laErr = evalError as? LAError,
               laErr.code == .userFallback {
                let fallbackCtx = LAContext()
                fallbackCtx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { fOk, _ in
                    DispatchQueue.main.async { completion(fOk ? fallbackCtx : nil) }
                }
                return
            }
            DispatchQueue.main.async { completion(nil) }
        }
    }

    static func authenticate(reason: String, completion: @escaping (Bool) -> Void) {
        authenticateContext(reason: reason) { ctx in
            completion(ctx != nil)
        }
    }
}

struct DiscoveredWifi: Identifiable, Hashable {
    var id: String { ssid }
    let ssid: String
    let rssi: Int
    let isCurrent: Bool
}

@MainActor
final class WifiMonitor: NSObject, ObservableObject, CLLocationManagerDelegate {
    @Published var currentSSID: String?
    @Published var nearbyNetworks: [DiscoveredWifi] = []
    @Published var statusNote: String = "Click Refresh Wi-Fi to scan."

    private let locationManager = CLLocationManager()
    private var wifiTimer: Timer?
    private var isScanning = false

    override init() {
        super.init()
        locationManager.delegate = self
        // Silently refresh Wi-Fi names in the background after SwiftUI mounts (does not prompt).
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.refreshWifi()
            self?.startBackgroundRefresh()
        }
    }

    private func startBackgroundRefresh() {
        wifiTimer?.invalidate()
        wifiTimer = Timer.scheduledTimer(withTimeInterval: 120.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshWifi()
            }
        }
    }

    func requestAndRefresh() {
        let auth = locationManager.authorizationStatus
        if auth == .notDetermined {
            locationManager.requestWhenInUseAuthorization()
            statusNote = "Allow Location access in macOS to show Wi-Fi names."
        } else if auth == .denied || auth == .restricted {
            statusNote = "Enable Location for Kaaval in System Settings > Privacy & Security."
        }
        refreshWifi()
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in
            self.refreshWifi()
        }
    }

    func refreshWifi() {
        guard !isScanning else { return }
        isScanning = true
        // Run blocking CoreWLAN RF channel scan off the main thread so scrolling/clicking never stalls.
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let iface = CWWiFiClient.shared().interface() else {
                Task { @MainActor in
                    guard let self else { return }
                    self.isScanning = false
                    self.currentSSID = nil
                    self.nearbyNetworks = []
                    self.statusNote = "No Wi-Fi interface detected."
                }
                return
            }

            let active = iface.ssid()
            var bestByName: [String: DiscoveredWifi] = [:]
            if let scanned = try? iface.scanForNetworks(withName: nil) {
                for net in scanned {
                    guard let name = net.ssid, !name.isEmpty else { continue }
                    let entry = DiscoveredWifi(ssid: name, rssi: net.rssiValue, isCurrent: name == active)
                    if let existing = bestByName[name] {
                        if entry.isCurrent || (!existing.isCurrent && entry.rssi > existing.rssi) {
                            bestByName[name] = entry
                        }
                    } else {
                        bestByName[name] = entry
                    }
                }
            }

            if let active, bestByName[active] == nil {
                bestByName[active] = DiscoveredWifi(ssid: active, rssi: iface.rssiValue(), isCurrent: true)
            }

            let sorted = bestByName.values.sorted { lhs, rhs in
                if lhs.isCurrent != rhs.isCurrent { return lhs.isCurrent }
                if lhs.rssi != rhs.rssi { return lhs.rssi > rhs.rssi }
                return lhs.ssid < rhs.ssid
            }

            Self.persistLocalWifiSnapshot(sorted)

            Task { @MainActor in
                guard let self else { return }
                self.isScanning = false
                if self.currentSSID != active { self.currentSSID = active }
                if self.nearbyNetworks != sorted { self.nearbyNetworks = sorted }
                let nextNote = (active == nil && sorted.isEmpty)
                    ? "Wi-Fi names are hidden until Location permission is granted."
                    : "Found \(sorted.count) Wi-Fi network(s)."
                if self.statusNote != nextNote { self.statusNote = nextNote }
            }
        }
    }

    private nonisolated static func persistLocalWifiSnapshot(_ networks: [DiscoveredWifi]) {
        guard !networks.isEmpty,
              let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return
        }
        let appDir = base.appendingPathComponent("Kaaval", isDirectory: true)
        try? FileManager.default.createDirectory(at: appDir, withIntermediateDirectories: true)
        let outURL = appDir.appendingPathComponent("wifi-networks.txt")
        let lines = networks.map { net in
            let safeName = net.ssid.replacingOccurrences(of: "\t", with: " ").replacingOccurrences(of: "\n", with: " ")
            return "\(net.isCurrent ? 1 : 0)\t\(net.rssi)\t\(safeName)"
        }
        let payload = lines.joined(separator: "\n") + "\n"
        try? payload.write(to: outURL, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: outURL.path)
    }
}

@MainActor
final class DaemonController: ObservableObject {
    static weak var shared: DaemonController?
    @Published var isRunning = false
    @Published var isPaused = false
    @Published var pausedUntilUnix: Int64 = 0
    @Published var isExternalDaemon = false
    @Published var serviceUpdateAvailable = false
    @Published var allowedCount = 0
    @Published var blockedCount = 0
    @Published var launchAtLogin = false
    @Published var lastMessage = "Checking status..."

    private let appDir: URL
    let configURL: URL
    private var process: Process?
    private var pollTimer: Timer?
    private var isCheckingStatus = false
    private var promptedServiceUpdate = false

    init() {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        self.appDir = base.appendingPathComponent("Kaaval", isDirectory: true)
        self.configURL = appDir.appendingPathComponent("kaaval.conf")
        Self.shared = self
        if #available(macOS 13.0, *) {
            self.launchAtLogin = SMAppService.mainApp.status == .enabled
        }
        // Defer first poll until after SwiftUI finishes mounting the AttributeGraph.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self] in
            self?.refreshStatus()
            self?.startPolling()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
            self?.checkForBundledServiceUpdate()
        }
    }

    private nonisolated static func fileSHA256(url: URL) -> String? {
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return nil }
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    func checkForBundledServiceUpdate() {
        guard !promptedServiceUpdate,
              let bundled = Bundle.main.resourceURL?.appendingPathComponent("kaaval"),
              FileManager.default.isExecutableFile(atPath: bundled.path) else {
            return
        }
        let installed = URL(fileURLWithPath: "/usr/local/bin/kaaval")
        guard FileManager.default.isExecutableFile(atPath: installed.path) else {
            return
        }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let bundledHash = Self.fileSHA256(url: bundled),
                  let installedHash = Self.fileSHA256(url: installed),
                  bundledHash != installedHash else {
                Task { @MainActor in
                    self?.serviceUpdateAvailable = false
                }
                return
            }
            Task { @MainActor in
                guard let self, !self.promptedServiceUpdate else { return }
                self.promptedServiceUpdate = true
                self.serviceUpdateAvailable = true
                let alert = NSAlert()
                alert.messageText = "Update Kaaval background service?"
                alert.informativeText = "This app includes a newer version of Kaaval than the background service currently running on this Mac. Updating keeps all your settings and rules. macOS will ask for your password once."
                alert.addButton(withTitle: "Update Now")
                alert.addButton(withTitle: "Later")
                if alert.runModal() == .alertFirstButtonReturn {
                    self.installBackgroundService(reloadDashboardAfter: true)
                }
            }
        }
    }

    private func startPolling() {
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshStatus()
            }
        }
    }

    func binaryURL() -> URL? {
        if let bundled = Bundle.main.resourceURL?.appendingPathComponent("kaaval"),
           FileManager.default.isExecutableFile(atPath: bundled.path) {
            return bundled
        }
        let installed = URL(fileURLWithPath: "/usr/local/bin/kaaval")
        if FileManager.default.isExecutableFile(atPath: installed.path) {
            return installed
        }
        return nil
    }

    private func runCLI(_ args: [String]) -> String? {
        guard let bin = binaryURL() else { return nil }
        let proc = Process()
        proc.executableURL = bin
        proc.arguments = args
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = Pipe()
        do {
            try proc.run()
            proc.waitUntilExit()
            guard proc.terminationStatus == 0 else { return nil }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            return String(data: data, encoding: .utf8)
        } catch {
            return nil
        }
    }

    func dashboardBaseURL() -> URL {
        Self.readDashboardBaseURL(from: configURL)
    }

    static func readDashboardBaseURL(from configURL: URL? = nil) -> URL {
        let resolvedURL: URL = configURL ?? {
            let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
            return base.appendingPathComponent("Kaaval", isDirectory: true).appendingPathComponent("kaaval.conf")
        }()
        var host = "127.0.0.1:8080"
        var useTLS = false
        if let raw = try? String(contentsOf: resolvedURL, encoding: .utf8) {
            for line in raw.split(whereSeparator: \.isNewline) {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
                let parts = trimmed.split(separator: "=", maxSplits: 1)
                guard parts.count == 2 else { continue }
                let key = parts[0].trimmingCharacters(in: .whitespaces)
                let val = parts[1].trimmingCharacters(in: .whitespaces)
                if key == "web_listen" && !val.isEmpty {
                    host = val
                } else if key == "web_tls_cert" && !val.isEmpty {
                    useTLS = true
                }
            }
        }
        let scheme = useTLS ? "https" : "http"
        return URL(string: "\(scheme)://\(host)/") ?? URL(string: "http://127.0.0.1:8080/")!
    }

    private final class LocalSelfSignedDelegate: NSObject, URLSessionDelegate {
        let allowedHost: String
        init(allowedHost: String) {
            self.allowedHost = allowedHost
        }
        func urlSession(
            _ session: URLSession,
            didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
        ) {
            if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
               challenge.protectionSpace.host == allowedHost,
               let trust = challenge.protectionSpace.serverTrust {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                completionHandler(.performDefaultHandling, nil)
            }
        }
    }

    private func probeDashboard() {
        let base = dashboardBaseURL()
        let url = base.appendingPathComponent("login")
        var req = URLRequest(url: url, timeoutInterval: 1.5)
        req.httpMethod = "HEAD"
        let host = base.host ?? "127.0.0.1"
        let session = URLSession(
            configuration: .ephemeral,
            delegate: LocalSelfSignedDelegate(allowedHost: host),
            delegateQueue: nil
        )
        session.dataTask(with: req) { [weak self] _, response, _ in
            session.finishTasksAndInvalidate()
            let reachable = (response as? HTTPURLResponse) != nil
            Task { @MainActor in
                guard let self else { return }
                if reachable {
                    let external = (self.process == nil || !(self.process!.isRunning))
                    let msg = "Running on \(base.absoluteString)"
                    if !self.isRunning { self.isRunning = true }
                    if self.isExternalDaemon != external { self.isExternalDaemon = external }
                    if self.lastMessage != msg { self.lastMessage = msg }
                } else if self.process == nil || !(self.process!.isRunning) {
                    if self.isRunning { self.isRunning = false }
                    if self.isPaused { self.isPaused = false }
                    if self.isExternalDaemon { self.isExternalDaemon = false }
                    if self.lastMessage != "Stopped" { self.lastMessage = "Stopped" }
                }
            }
        }.resume()
    }

    func refreshStatus() {
        guard !isCheckingStatus else { return }
        isCheckingStatus = true
        guard let bin = binaryURL() else {
            isCheckingStatus = false
            probeDashboard()
            return
        }
        let cfgPath = configURL.path
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let proc = Process()
            proc.executableURL = bin
            proc.arguments = ["status", "--config", cfgPath]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = Pipe()
            var output: String?
            if (try? proc.run()) != nil {
                proc.waitUntilExit()
                if proc.terminationStatus == 0 {
                    let data = pipe.fileHandleForReading.readDataToEndOfFile()
                    output = String(data: data, encoding: .utf8)
                }
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.isCheckingStatus = false
                if let out = output, out.contains("status=running") {
                    let external = (self.process == nil || !(self.process!.isRunning))
                    if !self.isRunning { self.isRunning = true }
                    if self.isExternalDaemon != external { self.isExternalDaemon = external }
                    var newAllowed = self.allowedCount
                    var newBlocked = self.blockedCount
                    var newPaused = self.isPaused
                    var newPausedUntil: Int64 = self.pausedUntilUnix
                    for token in out.split(whereSeparator: { $0.isWhitespace }) {
                        let parts = token.split(separator: "=", maxSplits: 1)
                        guard parts.count == 2 else { continue }
                        switch parts[0] {
                        case "allowed": newAllowed = Int(parts[1]) ?? newAllowed
                        case "blocked": newBlocked = Int(parts[1]) ?? newBlocked
                        case "paused": newPaused = parts[1] == "1"
                        case "family_paused_until": newPausedUntil = Int64(parts[1]) ?? newPausedUntil
                        default: break
                        }
                    }
                    if self.allowedCount != newAllowed { self.allowedCount = newAllowed }
                    if self.blockedCount != newBlocked { self.blockedCount = newBlocked }
                    if self.isPaused != newPaused { self.isPaused = newPaused }
                    if self.pausedUntilUnix != newPausedUntil { self.pausedUntilUnix = newPausedUntil }
                    let msg: String
                    if newPaused {
                        if newPausedUntil > 0 {
                            let fmt = DateFormatter()
                            fmt.timeStyle = .short
                            fmt.dateStyle = .none
                            let expiry = fmt.string(from: Date(timeIntervalSince1970: TimeInterval(newPausedUntil)))
                            msg = "Family restrictions paused until \(expiry) (security active)"
                        } else {
                            msg = "Family restrictions paused (security active)"
                        }
                    } else {
                        msg = "Allowed: \(newAllowed) | Blocked: \(newBlocked)"
                    }
                    if self.lastMessage != msg { self.lastMessage = msg }
                    return
                }
                // When kaaval runs as a root LaunchDaemon or via sudo, its control socket is
                // root-only; fall back to a loopback dashboard health check so the green icon stays accurate.
                self.probeDashboard()
            }
        }
    }

    func setPause(minutes: Int) {
        let cfgPath = configURL.path
        let bin = binaryURL()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let bin else { return }
            let proc = Process()
            proc.executableURL = bin
            proc.arguments = ["pause", "--config", cfgPath, "--minutes", String(minutes)]
            proc.standardOutput = Pipe()
            proc.standardError = Pipe()
            try? proc.run()
            proc.waitUntilExit()
            let exitStatus = proc.terminationStatus
            Task { @MainActor in
                if exitStatus != 0 {
                    self?.lastMessage = "Could not update pause state; use the dashboard for a managed service."
                }
                self?.refreshStatus()
            }
        }
    }

    func toggleLaunchAtLogin() {
        if #available(macOS 13.0, *) {
            do {
                if launchAtLogin {
                    try SMAppService.mainApp.unregister()
                    launchAtLogin = false
                } else {
                    try SMAppService.mainApp.register()
                    launchAtLogin = true
                }
            } catch {
                lastMessage = "Login item error: \(error.localizedDescription)"
            }
        }
    }

    func start() {
        guard let bin = binaryURL() else {
            lastMessage = "Missing kaaval binary. Rebuild with build.sh."
            return
        }
        if !FileManager.default.fileExists(atPath: configURL.path) {
            let initProc = Process()
            initProc.executableURL = bin
            initProc.arguments = ["init", "--dir", appDir.path]
            try? initProc.run()
            initProc.waitUntilExit()
        }
        guard process == nil || !(process!.isRunning) else {
            isRunning = true
            refreshStatus()
            return
        }
        let proc = Process()
        proc.executableURL = bin
        proc.arguments = ["start", "--config", configURL.path]
        proc.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                self?.refreshStatus()
            }
        }
        do {
            try proc.run()
            process = proc
            isRunning = true
            isExternalDaemon = false
            lastMessage = "Running on http://127.0.0.1:8080"
        } catch {
            lastMessage = "Failed to start: \(error.localizedDescription)"
        }
    }

    func stop() {
        if let proc = process, proc.isRunning {
            proc.terminate()
        }
        process = nil
        refreshStatus()
    }

    func openDashboard() {
        NSWorkspace.shared.open(dashboardBaseURL())
    }

    func openDashboardWindow() {
        DashboardWindowController.shared.show(url: dashboardBaseURL())
    }

    func ensureRunningAndOpenDashboard() {
        let base = dashboardBaseURL()
        let url = base.appendingPathComponent("login")
        var req = URLRequest(url: url, timeoutInterval: 1.0)
        req.httpMethod = "HEAD"
        let host = base.host ?? "127.0.0.1"
        let session = URLSession(
            configuration: .ephemeral,
            delegate: LocalSelfSignedDelegate(allowedHost: host),
            delegateQueue: nil
        )
        session.dataTask(with: req) { [weak self] _, response, _ in
            session.finishTasksAndInvalidate()
            let reachable = (response as? HTTPURLResponse) != nil
            Task { @MainActor in
                guard let self else { return }
                if reachable {
                    self.isRunning = true
                    self.isExternalDaemon = (self.process == nil || !(self.process!.isRunning))
                    DashboardWindowController.shared.show(url: self.dashboardBaseURL())
                } else {
                    DashboardWindowController.shared.showStarting()
                    self.start()
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
                        Task { @MainActor in
                            DashboardWindowController.shared.show(url: self.dashboardBaseURL())
                            self.refreshStatus()
                        }
                    }
                }
            }
        }.resume()
    }

    private func runBundledHelperWithAdmin(
        scriptName: String,
        args: [String] = [],
        envPrefix: String = "",
        onSuccess: (() -> Void)? = nil
    ) {
        guard let scriptURL = Bundle.main.resourceURL?.appendingPathComponent(scriptName),
              FileManager.default.fileExists(atPath: scriptURL.path) else {
            lastMessage = "Missing bundled helper: \(scriptName)"
            return
        }
        let escapeArg: (String) -> String = { arg in
            "'" + arg.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }
        let escapedArgs = args.map(escapeArg).joined(separator: " ")
        let argSuffix = escapedArgs.isEmpty ? "" : " \(escapedArgs)"
        let cmd = "\(envPrefix)/bin/bash \(escapeArg(scriptURL.path))\(argSuffix)"
        let appleCmd = cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let source = "do shell script \"\(appleCmd)\" with administrator privileges"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var errorInfo: NSDictionary?
            let script = NSAppleScript(source: source)
            _ = script?.executeAndReturnError(&errorInfo)
            Task { @MainActor in
                guard let self else { return }
                if let err = errorInfo {
                    let msg = err[NSAppleScript.errorMessage] as? String ?? "Canceled"
                    self.lastMessage = "Admin action canceled or failed: \(msg)"
                } else {
                    self.lastMessage = "Completed \(scriptName)"
                    self.refreshStatus()
                    onSuccess?()
                }
            }
        }
    }

    private func configuredDnsAddress() -> (ip: String, port: Int)? {
        guard let raw = try? String(contentsOf: configURL, encoding: .utf8) else { return nil }
        for line in raw.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let parts = trimmed.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            if key == "listen" || key == "dns_listen" {
                let val = parts[1].trimmingCharacters(in: .whitespaces)
                if let colon = val.lastIndex(of: ":") {
                    var ip = String(val[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                    if ip == "0.0.0.0" || ip == "::" {
                        ip = "127.0.0.1"
                    }
                    let port = Int(val[val.index(after: colon)...]) ?? 53
                    return (ip, port)
                }
            }
        }
        return nil
    }

    private func activeBackupFileURL() -> URL {
        let json = appDir.appendingPathComponent("dns-backup.json")
        if FileManager.default.fileExists(atPath: json.path) {
            return json
        }
        let legacy = appDir.appendingPathComponent("dns-backup.txt")
        if FileManager.default.fileExists(atPath: legacy.path) {
            return legacy
        }
        return json
    }

    func isHostDnsOwned(service: String = "Wi-Fi") -> Bool {
        let backup = activeBackupFileURL()
        guard FileManager.default.fileExists(atPath: backup.path),
              let scriptURL = Bundle.main.resourceURL?.appendingPathComponent("host-dns.sh"),
              FileManager.default.fileExists(atPath: scriptURL.path) else {
            return false
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/bash")
        proc.arguments = [scriptURL.path, "is-owned", "--service", service, "--backup-file", backup.path]
        proc.standardOutput = Pipe()
        proc.standardError = Pipe()
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus == 0
        } catch {
            return false
        }
    }

    func applyHostDns(service: String = "Wi-Fi") {
        guard let dns = configuredDnsAddress(), dns.port == 53 else {
            lastMessage = "Configure listen on port 53 in kaaval.conf first."
            return
        }
        let backup = appDir.appendingPathComponent("dns-backup.json").path
        runBundledHelperWithAdmin(
            scriptName: "host-dns.sh",
            args: ["apply", "--service", service, "--dns", dns.ip, "--backup-file", backup]
        )
    }

    func restoreHostDns(service: String = "Wi-Fi", onSuccess: (() -> Void)? = nil) {
        let backup = activeBackupFileURL().path
        runBundledHelperWithAdmin(
            scriptName: "host-dns.sh",
            args: ["restore-if-owned", "--service", service, "--backup-file", backup],
            onSuccess: onSuccess
        )
    }

    func installBackgroundService(reloadDashboardAfter: Bool = false) {
        let user = NSUserName().replacingOccurrences(of: "'", with: "")
        runBundledHelperWithAdmin(
            scriptName: "install-macos.sh",
            envPrefix: "KAAVAL_USER='\(user)' ",
            onSuccess: { [weak self] in
                guard let self else { return }
                self.serviceUpdateAvailable = false
                if reloadDashboardAfter {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
                        Task { @MainActor in
                            DashboardWindowController.shared.show(url: self.dashboardBaseURL())
                            self.refreshStatus()
                        }
                    }
                }
            }
        )
    }

    func uninstallBackgroundService() {
        let user = NSUserName().replacingOccurrences(of: "'", with: "")
        runBundledHelperWithAdmin(
            scriptName: "uninstall-macos.sh",
            envPrefix: "KAAVAL_USER='\(user)' "
        )
    }
}

final class DashboardWebView: WKWebView {
    var onNavigateBack: (() -> Void)?
    var onNavigateForward: (() -> Void)?
    var onReload: (() -> Void)?

    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        if flags == .command, let chars = event.charactersIgnoringModifiers?.lowercased() {
            switch chars {
            case "[":
                onNavigateBack?()
                return true
            case "]":
                onNavigateForward?()
                return true
            case "r":
                onReload?()
                return true
            case "w":
                window?.performClose(nil)
                return true
            default:
                break
            }
        }
        return super.performKeyEquivalent(with: event)
    }
}

@MainActor
final class DashboardWindowController: NSObject, WKNavigationDelegate {
    static let shared = DashboardWindowController()

    private var window: NSWindow?
    private var webView: DashboardWebView?
    private var allowedHost: String?
    private var allowedPort: Int?

    private static func effectivePort(for url: URL) -> Int {
        if let port = url.port {
            return port
        }
        return url.scheme?.lowercased() == "https" ? 443 : 80
    }

    func showStarting() {
        let html = """
        <!doctype html>
        <html>
        <head><meta charset="utf-8"><style>
        body { font-family: -apple-system, sans-serif; display:flex; align-items:center; justify-content:center; height:100vh; margin:0; background:#0f172a; color:#e2e8f0; }
        .card { text-align:center; padding:2rem; }
        h1 { font-size:1.3rem; margin-bottom:0.5rem; }
        p { color:#94a3b8; font-size:0.95rem; }
        </style></head>
        <body><div class="card"><h1>Starting Kaaval…</h1><p>Preparing your private local dashboard.</p></div></body>
        </html>
        """
        ensureWindow()
        webView?.loadHTMLString(html, baseURL: nil)
        window?.makeKeyAndOrderFront(nil)
        NSApplication.shared.activate(ignoringOtherApps: true)
    }

    private func ensureWindow() {
        if window != nil && webView != nil {
            return
        }
        let config = WKWebViewConfiguration()
        let wv = DashboardWebView(frame: NSRect(x: 0, y: 0, width: 1120, height: 740), configuration: config)
        wv.customUserAgent = "Mozilla/5.0 (Macintosh) KaavalDesktop/1.0"
        wv.navigationDelegate = self
        wv.translatesAutoresizingMaskIntoConstraints = false
        wv.onNavigateBack = { [weak self] in self?.goBack() }
        wv.onNavigateForward = { [weak self] in self?.goForward() }
        wv.onReload = { [weak self] in self?.reloadPage() }

        let container = NSView(frame: NSRect(x: 0, y: 0, width: 1120, height: 740))
        container.addSubview(wv)
        NSLayoutConstraint.activate([
            wv.topAnchor.constraint(equalTo: container.topAnchor),
            wv.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            wv.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            wv.bottomAnchor.constraint(equalTo: container.bottomAnchor),
        ])

        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1120, height: 740),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        win.title = "Kaaval"
        win.contentView = container
        win.center()
        win.isReleasedWhenClosed = false

        self.webView = wv
        self.window = win
    }

    private func ensureInlineTouchIDButton(in webView: WKWebView) {
        guard webView.url?.path == "/login" else { return }
        let js = """
        (() => {
          if (document.querySelector('a[href="kaaval-app://unlock-touch-id"]')) { return; }
          const header = document.querySelector('.site-header .header-inner');
          if (!header) { return; }
          const bar = document.createElement('div');
          bar.className = 'header-auth-bar';
          const hint = document.createElement('span');
          hint.className = 'header-auth-hint';
          hint.textContent = 'Sign in faster using your Mac:';
          const btn = document.createElement('a');
          btn.className = 'btn btn-secondary btn-sm';
          btn.href = 'kaaval-app://unlock-touch-id';
          btn.textContent = 'Unlock with Touch ID';
          bar.appendChild(hint);
          bar.appendChild(btn);
          header.appendChild(bar);
        })();
        """
        webView.evaluateJavaScript(js, completionHandler: nil)
    }

    @objc private func goBack() {
        if webView?.canGoBack == true { webView?.goBack() }
    }

    @objc private func goForward() {
        if webView?.canGoForward == true { webView?.goForward() }
    }

    @objc private func reloadPage() {
        if let url = webView?.url, url.scheme?.lowercased() != "about" {
            webView?.reload()
        } else {
            webView?.load(URLRequest(url: DaemonController.readDashboardBaseURL()))
        }
    }

    @objc private func unlockWithTouchID() {
        guard DeviceAuthHelper.hasSavedPassword() else {
            promptSavePasswordForTouchID { [weak self] saved in
                if saved {
                    self?.unlockWithTouchID()
                }
            }
            return
        }
        DeviceAuthHelper.authenticateContext(reason: "Sign in to Kaaval Dashboard") { [weak self] ctx in
            guard let ctx, let self, let password = DeviceAuthHelper.loadPassword(context: ctx) else { return }
            self.fillAndSubmitLogin(password: password)
        }
    }

    func promptSavePasswordForTouchID(completion: ((Bool) -> Void)? = nil) {
        let alert = NSAlert()
        alert.messageText = "Enable Touch ID sign-in"
        alert.informativeText = "Enter your Kaaval dashboard password once. It will be saved securely in your Mac Keychain and used only after Touch ID or your Mac login password succeeds."
        let input = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        input.placeholderString = "Dashboard admin password"
        alert.accessoryView = input
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: "Cancel")
        let ok = alert.runModal() == .alertFirstButtonReturn
        if ok && !input.stringValue.isEmpty {
            let saved = DeviceAuthHelper.savePassword(input.stringValue)
            completion?(saved)
        } else {
            completion?(false)
        }
    }

    private func fillAndSubmitLogin(password: String) {
        guard let jsonData = try? JSONSerialization.data(withJSONObject: [password]),
              let jsonArr = String(data: jsonData, encoding: .utf8) else {
            return
        }
        let js = """
        (() => {
          const pw = document.querySelector('input[type="password"]');
          if (!pw) { return 'no-password-field'; }
          pw.value = (\(jsonArr))[0];
          const form = pw.closest('form');
          if (form) { form.submit(); return 'submitted'; }
          return 'no-form';
        })();
        """
        webView?.evaluateJavaScript(js, completionHandler: nil)
    }

    private func showRecoveryAlert(title: String, message: String, style: NSAlert.Style = .warning) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.alertStyle = style
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    private func resetPasswordWithComputerVerification() {
        DeviceAuthHelper.authenticate(
            reason: "Verify your Mac account to reset your Kaaval dashboard password"
        ) { [weak self] ok in
            guard ok, let self else { return }
            let alert = NSAlert()
            alert.messageText = "Reset Kaaval dashboard password"
            alert.informativeText = "Enter and confirm a new dashboard password (at least 12 characters). Your Mac password is never sent to the dashboard."

            let hasSavedTouchID = DeviceAuthHelper.hasSavedPassword()
            let stack = NSStackView()
            stack.orientation = .vertical
            stack.alignment = .leading
            stack.spacing = 8
            stack.translatesAutoresizingMaskIntoConstraints = false

            let newLabel = NSTextField(labelWithString: "New dashboard password (12+ characters)")
            newLabel.font = .systemFont(ofSize: 12)
            let newField = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 300, height: 24))
            newField.placeholderString = "New password"
            newField.translatesAutoresizingMaskIntoConstraints = false

            let confirmLabel = NSTextField(labelWithString: "Confirm new password")
            confirmLabel.font = .systemFont(ofSize: 12)
            let confirmField = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 300, height: 24))
            confirmField.placeholderString = "Confirm new password"
            confirmField.translatesAutoresizingMaskIntoConstraints = false

            stack.addArrangedSubview(newLabel)
            stack.addArrangedSubview(newField)
            stack.addArrangedSubview(confirmLabel)
            stack.addArrangedSubview(confirmField)

            var updateTouchIDCheck: NSButton?
            if hasSavedTouchID {
                let check = NSButton(
                    checkboxWithTitle: "Update saved Touch ID password in Keychain",
                    target: nil,
                    action: nil
                )
                check.state = .on
                stack.addArrangedSubview(check)
                updateTouchIDCheck = check
            }

            let accessoryHeight: CGFloat = hasSavedTouchID ? 132 : 104
            let accessory = NSView(frame: NSRect(x: 0, y: 0, width: 300, height: accessoryHeight))
            accessory.addSubview(stack)
            NSLayoutConstraint.activate([
                stack.topAnchor.constraint(equalTo: accessory.topAnchor),
                stack.leadingAnchor.constraint(equalTo: accessory.leadingAnchor),
                stack.trailingAnchor.constraint(equalTo: accessory.trailingAnchor),
                stack.bottomAnchor.constraint(lessThanOrEqualTo: accessory.bottomAnchor),
                newField.widthAnchor.constraint(equalToConstant: 300),
                confirmField.widthAnchor.constraint(equalToConstant: 300),
            ])
            newField.nextKeyView = confirmField
            if let check = updateTouchIDCheck {
                confirmField.nextKeyView = check
            }

            alert.accessoryView = accessory
            alert.addButton(withTitle: "Reset password")
            alert.addButton(withTitle: "Cancel")
            alert.window.initialFirstResponder = newField

            let resp = alert.runModal()
            guard resp == .alertFirstButtonReturn else { return }

            let newPassword = newField.stringValue
            let confirmPassword = confirmField.stringValue
            guard newPassword.count >= 12 else {
                self.showRecoveryAlert(
                    title: "Password too short",
                    message: "Use at least 12 characters. Dashboard access was not changed."
                )
                return
            }
            guard newPassword == confirmPassword else {
                self.showRecoveryAlert(
                    title: "Passwords do not match",
                    message: "Enter the same password in both fields. Dashboard access was not changed."
                )
                return
            }

            let daemon = DaemonController.shared
            let binURL = daemon?.binaryURL() ?? URL(fileURLWithPath: "/usr/local/bin/kaaval")
            guard FileManager.default.isExecutableFile(atPath: binURL.path) else {
                self.showRecoveryAlert(
                    title: "Kaaval binary not found",
                    message: "Rebuild or reinstall Kaaval before resetting the password."
                )
                return
            }
            let cfgPath = daemon?.configURL.path ?? FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support/Kaaval/kaaval.conf").path
            let shouldUpdateKeychain = updateTouchIDCheck?.state == .on

            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                let result = Self.runPasswordReset(
                    binaryPath: binURL.path,
                    configPath: cfgPath,
                    newPassword: newPassword
                )
                Task { @MainActor in
                    guard let self else { return }
                    switch result {
                    case .success:
                        if hasSavedTouchID {
                            if shouldUpdateKeychain {
                                _ = DeviceAuthHelper.savePassword(newPassword)
                            } else {
                                DeviceAuthHelper.deletePassword()
                            }
                        }
                        let base = daemon?.dashboardBaseURL() ?? DaemonController.readDashboardBaseURL()
                        var comps = URLComponents(url: base.appendingPathComponent("login"), resolvingAgainstBaseURL: false)
                        comps?.queryItems = [URLQueryItem(name: "reset", value: "ok")]
                        if let loginURL = comps?.url {
                            self.webView?.load(URLRequest(url: loginURL))
                        }
                    case .failure(let err):
                        self.showRecoveryAlert(
                            title: "Password reset failed",
                            message: "\(err.localizedDescription) Dashboard access was not changed."
                        )
                    }
                }
            }
        }
    }

    nonisolated private static func runPasswordReset(
        binaryPath: String,
        configPath: String,
        newPassword: String
    ) -> Result<Void, NSError> {
        let payload = Data((newPassword + "\n").utf8)
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: binaryPath)
        proc.arguments = ["reset-password", "--config", configPath, "--password-stdin"]
        let stdinPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardOutput = Pipe()
        proc.standardError = stderrPipe
        do {
            try proc.run()
            stdinPipe.fileHandleForWriting.write(payload)
            try? stdinPipe.fileHandleForWriting.close()
            proc.waitUntilExit()
        } catch {
            return .failure(error as NSError)
        }
        if proc.terminationStatus == 0 {
            return .success(())
        }
        let errText = String(data: stderrPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let lowerErr = errText.lowercased()
        let needsElevation = lowerErr.contains("readonly")
            || lowerErr.contains("permission denied")
            || lowerErr.contains("operation not permitted")
        if !needsElevation {
            return .failure(NSError(
                domain: "dev.pallattu.kaaval",
                code: Int(proc.terminationStatus),
                userInfo: [NSLocalizedDescriptionKey: errText.isEmpty ? "Reset command failed." : errText]
            ))
        }

        // Fall back to a short-lived 0600 temp file piped via administrator privileges so the
        // password never appears in command-line arguments.
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("kaaval-reset-\(UUID().uuidString).tmp")
        let created = FileManager.default.createFile(
            atPath: tempURL.path,
            contents: payload,
            attributes: [.posixPermissions: 0o600]
        )
        guard created else {
            return .failure(NSError(
                domain: "dev.pallattu.kaaval",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Could not create temporary file for elevated reset."]
            ))
        }
        defer {
            let zeros = Data(repeating: 0, count: payload.count)
            if let handle = try? FileHandle(forWritingTo: tempURL) {
                try? handle.write(contentsOf: zeros)
                try? handle.close()
            }
            try? FileManager.default.removeItem(at: tempURL)
        }
        let escapeArg: (String) -> String = { arg in
            "'" + arg.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }
        let shellCmd = "\(escapeArg(binaryPath)) reset-password --config \(escapeArg(configPath)) --password-stdin < \(escapeArg(tempURL.path))"
        let appleCmd = shellCmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let source = "do shell script \"\(appleCmd)\" with administrator privileges"
        var errorInfo: NSDictionary?
        let script = NSAppleScript(source: source)
        _ = script?.executeAndReturnError(&errorInfo)
        if let err = errorInfo {
            let msg = err[NSAppleScript.errorMessage] as? String ?? "Administrator verification canceled."
            return .failure(NSError(
                domain: "dev.pallattu.kaaval",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: msg]
            ))
        }
        return .success(())
    }

    func show(url: URL) {
        allowedHost = url.host?.lowercased()
        allowedPort = Self.effectivePort(for: url)
        ensureWindow()
        webView?.load(URLRequest(url: url))
        window?.makeKeyAndOrderFront(nil)
        NSApplication.shared.activate(ignoringOtherApps: true)
    }

    // Block untrusted external navigation inside the desktop window (NK-917).
    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard let target = navigationAction.request.url else {
            decisionHandler(.cancel)
            return
        }
        if target.scheme?.lowercased() == "about" {
            decisionHandler(.allow)
            return
        }
        let targetHost = target.host?.lowercased()
        let targetPort = Self.effectivePort(for: target)
        if target.scheme?.lowercased() == "kaaval-app" {
            decisionHandler(.cancel)
            handleDesktopAction(target.host?.lowercased() ?? "", webView: webView)
            return
        }
        if targetHost == allowedHost && targetPort == allowedPort {
            decisionHandler(.allow)
            return
        }
        decisionHandler(.cancel)
    }

    private func handleDesktopAction(_ action: String, webView: WKWebView) {
        if action == "unlock-touch-id" {
            unlockWithTouchID()
            return
        }
        if action == "reset-password" {
            resetPasswordWithComputerVerification()
            return
        }
        if action == "open-full-disk-access" {
            if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
                NSWorkspace.shared.open(url)
            }
            return
        }
        if action == "pick-scan-folder" {
            let panel = NSOpenPanel()
            panel.canChooseDirectories = true
            panel.canChooseFiles = false
            panel.allowsMultipleSelection = false
            panel.prompt = "Select folder"
            if panel.runModal() == .OK, let path = panel.url?.path,
               let data = try? JSONSerialization.data(withJSONObject: [path]),
               let arr = String(data: data, encoding: .utf8) {
                let js = "var el = document.getElementById('scan-path'); if (el) el.value = \(arr)[0];"
                webView.evaluateJavaScript(js, completionHandler: nil)
            }
            return
        }
        guard let daemon = DaemonController.shared else { return }
        switch action {
        case "install-service":
            let alert = NSAlert()
            alert.messageText = daemon.isExternalDaemon ? "Update the background service?" : "Install always-on background service?"
            alert.informativeText = "This installs or updates the Kaaval background service while keeping your settings and rules. macOS will ask for your password once."
            alert.addButton(withTitle: "Cancel")
            alert.addButton(withTitle: daemon.isExternalDaemon ? "Update" : "Install")
            if alert.runModal() == .alertSecondButtonReturn {
                daemon.installBackgroundService(reloadDashboardAfter: true)
            }
        case "apply-dns":
            let alert = NSAlert()
            alert.messageText = "Route this Mac's Wi-Fi DNS through Kaaval?"
            alert.informativeText = "Your current DNS settings are backed up first and automatically restored if verification fails. macOS will ask for your password."
            alert.addButton(withTitle: "Cancel")
            alert.addButton(withTitle: "Enable")
            if alert.runModal() == .alertSecondButtonReturn {
                daemon.applyHostDns()
            }
        case "restore-dns":
            let alert = NSAlert()
            alert.messageText = "Restore this Mac's previous Wi-Fi DNS?"
            alert.informativeText = "This restores the backed-up DNS settings (or Automatic) and removes Kaaval filtering on this Mac. macOS will ask for your password."
            alert.addButton(withTitle: "Cancel")
            alert.addButton(withTitle: "Restore")
            if alert.runModal() == .alertSecondButtonReturn {
                daemon.restoreHostDns()
            }
        case "uninstall-service":
            let alert = NSAlert()
            alert.messageText = "Uninstall Kaaval background service?"
            alert.informativeText = "Restore your router or device DNS back to Automatic first so browsing continues smoothly. macOS will ask for your password."
            alert.alertStyle = .warning
            alert.addButton(withTitle: "Cancel")
            alert.addButton(withTitle: "Uninstall")
            if alert.runModal() == .alertSecondButtonReturn {
                daemon.uninstallBackgroundService()
            }
        default:
            break
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        ensureInlineTouchIDButton(in: webView)
    }

    func webView(
        _ webView: WKWebView,
        didFailProvisionalNavigation navigation: WKNavigation!,
        withError error: Error
    ) {
        showLoadError(in: webView, error: error)
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        showLoadError(in: webView, error: error)
    }

    private func showLoadError(in webView: WKWebView, error: Error) {
        let nsErr = error as NSError
        if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled {
            return
        }
        let msg = error.localizedDescription
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
        let urlStr = (webView.url?.absoluteString ?? allowedHost ?? "Kaaval")
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
        let html = """
        <!doctype html>
        <html>
        <head><meta charset="utf-8"><style>
        body { font-family: -apple-system, sans-serif; padding: 3rem; background: #0f172a; color: #e2e8f0; }
        h1 { font-size: 1.4rem; }
        code { background: #1e293b; padding: 0.2rem 0.4rem; border-radius: 4px; }
        p { color: #cbd5e1; line-height: 1.5; }
        </style></head>
        <body>
          <h1>Could not load Kaaval Dashboard</h1>
          <p>Target: <code>\(urlStr)</code></p>
          <p>Error: \(msg)</p>
          <p>Make sure the Kaaval background service is running, or click <strong>Open in Browser</strong> from the Kaaval menu-bar shield icon.</p>
        </body>
        </html>
        """
        webView.loadHTMLString(html, baseURL: nil)
    }

    // Trust self-signed local cert only for the configured Kaaval host.
    func webView(
        _ webView: WKWebView,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let host = challenge.protectionSpace.host.lowercased()
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust,
           (host == allowedHost || host == "127.0.0.1" || host == "localhost") {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
            Task { @MainActor in
                if let daemon = DaemonController.shared {
                    daemon.ensureRunningAndOpenDashboard()
                } else {
                    DashboardWindowController.shared.show(url: DaemonController.readDashboardBaseURL())
                }
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            Task { @MainActor in
                if let daemon = DaemonController.shared {
                    daemon.ensureRunningAndOpenDashboard()
                } else {
                    DashboardWindowController.shared.show(url: DaemonController.readDashboardBaseURL())
                }
            }
        }
        return true
    }
}

@main
struct KaavalMenuBarApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var wifi = WifiMonitor()
    @StateObject private var daemon = DaemonController()

    private static let runningIcon: NSImage = makeShieldIcon(state: .running)
    private static let pausedIcon: NSImage = makeShieldIcon(state: .paused)
    private static let stoppedIcon: NSImage = makeShieldIcon(state: .stopped)

    private enum ShieldState {
        case stopped
        case running
        case paused
    }

    private static func shieldPath(inset: CGFloat) -> NSBezierPath {
        let top: CGFloat = 19.0 - inset
        let bottom: CGFloat = 1.2 + inset * 1.15
        let side: CGFloat = 2.3 + inset
        let right: CGFloat = 20.0 - side
        let shoulderY: CGFloat = 16.3 - inset * 0.65
        let mid: CGFloat = 10.0

        let path = NSBezierPath()
        path.move(to: NSPoint(x: mid, y: top))
        path.curve(
            to: NSPoint(x: right, y: shoulderY),
            controlPoint1: NSPoint(x: mid + (right - mid) * 0.42, y: top - 0.7),
            controlPoint2: NSPoint(x: right - 1.5, y: shoulderY + 0.8)
        )
        path.curve(
            to: NSPoint(x: mid, y: bottom),
            controlPoint1: NSPoint(x: right, y: 9.2),
            controlPoint2: NSPoint(x: mid + (right - mid) * 0.68, y: bottom + 3.2)
        )
        path.curve(
            to: NSPoint(x: side, y: shoulderY),
            controlPoint1: NSPoint(x: mid - (mid - side) * 0.68, y: bottom + 3.2),
            controlPoint2: NSPoint(x: side, y: 9.2)
        )
        path.curve(
            to: NSPoint(x: mid, y: top),
            controlPoint1: NSPoint(x: side + 1.5, y: shoulderY + 0.8),
            controlPoint2: NSPoint(x: mid - (mid - side) * 0.42, y: top - 0.7)
        )
        path.close()
        return path
    }

    private static func makeShieldIcon(state: ShieldState) -> NSImage {
        let size = NSSize(width: 20, height: 20)
        let image = NSImage(size: size, flipped: false) { _ in
            let outer = shieldPath(inset: 0)
            switch state {
            case .running:
                // Clean outline shield with light green border and hollow center.
                NSColor(srgbRed: 0.29, green: 0.87, blue: 0.50, alpha: 1.0).setFill()
                outer.fill()
                if let ctx = NSGraphicsContext.current?.cgContext {
                    ctx.saveGState()
                    ctx.setBlendMode(.clear)
                    let inner = shieldPath(inset: 1.9)
                    NSColor.black.setFill()
                    inner.fill()
                    ctx.restoreGState()
                }
            case .paused:
                // Clean outline shield with amber border and hollow center.
                NSColor(srgbRed: 0.92, green: 0.58, blue: 0.05, alpha: 1.0).setFill()
                outer.fill()
                if let ctx = NSGraphicsContext.current?.cgContext {
                    ctx.saveGState()
                    ctx.setBlendMode(.clear)
                    let inner = shieldPath(inset: 1.9)
                    NSColor.black.setFill()
                    inner.fill()
                    ctx.restoreGState()
                }
            case .stopped:
                // Monochrome outline shield matching light/dark menu bars.
                NSColor.black.setFill()
                outer.fill()
                if let ctx = NSGraphicsContext.current?.cgContext {
                    ctx.saveGState()
                    ctx.setBlendMode(.clear)
                    let inner = shieldPath(inset: 1.9)
                    NSColor.black.setFill()
                    inner.fill()
                    ctx.restoreGState()
                }
            }
            return true
        }
        image.isTemplate = (state == .stopped)
        return image
    }

    private var currentIcon: NSImage {
        if !daemon.isRunning {
            return Self.stoppedIcon
        }
        return daemon.isPaused ? Self.pausedIcon : Self.runningIcon
    }

    var body: some Scene {
        MenuBarExtra {
            Text(daemon.isRunning ? (daemon.isPaused ? "Kaaval: Family Restrictions Paused" : "Kaaval: Running") : "Kaaval: Stopped")
                .font(.headline)
            Text(daemon.lastMessage)
                .font(.caption)

            Divider()

            Button("Open Dashboard") {
                daemon.ensureRunningAndOpenDashboard()
            }
            Button("Open in Browser") {
                if !daemon.isRunning {
                    daemon.start()
                }
                daemon.openDashboard()
            }

            if daemon.serviceUpdateAvailable {
                Button("Update Background Service…") {
                    daemon.installBackgroundService(reloadDashboardAfter: true)
                }
            }

            Divider()

            Menu("Service") {
                Button("Refresh Status") {
                    daemon.refreshStatus()
                }
                if daemon.isRunning {
                    if daemon.isPaused {
                        Button("Resume Family Restrictions") {
                            daemon.setPause(minutes: 0)
                        }
                    } else {
                        Button("Pause Family Restrictions (5 min)") {
                            daemon.setPause(minutes: 5)
                        }
                        Button("Pause Family Restrictions (15 min)") {
                            daemon.setPause(minutes: 15)
                        }
                        Button("Pause Family Restrictions (60 min)") {
                            daemon.setPause(minutes: 60)
                        }
                    }
                }
                if daemon.isRunning && !daemon.isExternalDaemon {
                    Button("Stop Service") {
                        let alert = NSAlert()
                        alert.messageText = "Stop Kaaval DNS service?"
                        alert.informativeText = "If this Mac is the only DNS resolver configured for your home or devices, stopping the service will interrupt browsing and remove filtering. Closing or quitting the app keeps the background service running."
                        alert.alertStyle = .warning
                        alert.addButton(withTitle: "Cancel")
                        alert.addButton(withTitle: "Stop Service")
                        if alert.runModal() == .alertSecondButtonReturn {
                            daemon.stop()
                        }
                    }
                } else if !daemon.isRunning {
                    Button("Start Service") {
                        daemon.start()
                    }
                } else {
                    Text("Managed by background service (threat blocking stays active during pause).")
                }

                Divider()

                if daemon.isExternalDaemon {
                    Button("Update Background Service…") {
                        let alert = NSAlert()
                        alert.messageText = "Update the background service?"
                        alert.informativeText = "This replaces the installed Kaaval service with the version inside this app and restarts it. Your settings and rules are kept. macOS will ask for your password once."
                        alert.addButton(withTitle: "Cancel")
                        alert.addButton(withTitle: "Update")
                        if alert.runModal() == .alertSecondButtonReturn {
                            daemon.installBackgroundService(reloadDashboardAfter: true)
                        }
                    }
                    Button("Uninstall Background Service…") {
                        let alert = NSAlert()
                        alert.messageText = "Uninstall Kaaval background service?"
                        alert.informativeText = "Restore your router or device DNS back to Automatic first so browsing continues smoothly. macOS will ask for your password."
                        alert.alertStyle = .warning
                        alert.addButton(withTitle: "Cancel")
                        alert.addButton(withTitle: "Uninstall")
                        if alert.runModal() == .alertSecondButtonReturn {
                            daemon.uninstallBackgroundService()
                        }
                    }
                } else {
                    Button("Install Background Service…") {
                        let alert = NSAlert()
                        alert.messageText = "Install always-on background service?"
                        alert.informativeText = "This lets Kaaval start automatically at boot and keep protecting your home even when you close or quit the app. macOS will ask for your password once."
                        alert.addButton(withTitle: "Cancel")
                        alert.addButton(withTitle: "Install")
                        if alert.runModal() == .alertSecondButtonReturn {
                            daemon.installBackgroundService(reloadDashboardAfter: true)
                        }
                    }
                }

                Divider()

                Button(daemon.launchAtLogin ? "✓ Launch at Login" : "Launch at Login") {
                    daemon.toggleLaunchAtLogin()
                }
            }

            Menu("This Mac & Wi-Fi") {
                Text(wifi.currentSSID.map { "Wi-Fi: \($0)" } ?? "Wi-Fi: Name hidden")
                Button("Refresh Wi-Fi Networks") {
                    wifi.requestAndRefresh()
                }
                if !wifi.nearbyNetworks.isEmpty {
                    Divider()
                    ForEach(wifi.nearbyNetworks.prefix(8)) { net in
                        Text(net.isCurrent ? "✓ \(net.ssid) (\(net.rssi) dBm)" : "  \(net.ssid) (\(net.rssi) dBm)")
                    }
                }
                Text(wifi.statusNote)

                if daemon.isExternalDaemon {
                    Divider()
                    Button("Protect This Mac (Wi-Fi DNS)…") {
                        let alert = NSAlert()
                        alert.messageText = "Route this Mac's Wi-Fi DNS through Kaaval?"
                        alert.informativeText = "Your current DNS settings will be backed up first and automatically restored if verification fails. macOS will ask for your password."
                        alert.addButton(withTitle: "Cancel")
                        alert.addButton(withTitle: "Enable")
                        if alert.runModal() == .alertSecondButtonReturn {
                            daemon.applyHostDns()
                        }
                    }
                    Button("Restore Previous Wi-Fi DNS…") {
                        let alert = NSAlert()
                        alert.messageText = "Restore this Mac's previous Wi-Fi DNS?"
                        alert.informativeText = "This restores the backed-up DNS settings (or Automatic) and removes Kaaval filtering on this Mac. macOS will ask for your password."
                        alert.addButton(withTitle: "Cancel")
                        alert.addButton(withTitle: "Restore")
                        if alert.runModal() == .alertSecondButtonReturn {
                            daemon.restoreHostDns()
                        }
                    }
                }
            }

            Menu("Sign-in & Security") {
                Button("Save Password for Touch ID…") {
                    DashboardWindowController.shared.promptSavePasswordForTouchID()
                }
                Button("Forget Touch ID Password") {
                    DeviceAuthHelper.deletePassword()
                }
            }

            Divider()

            Button("Quit Kaaval") {
                if !daemon.isExternalDaemon && daemon.isHostDnsOwned() {
                    let alert = NSAlert()
                    alert.messageText = "Restore Wi-Fi DNS before quitting?"
                    alert.informativeText = "This Mac currently sends DNS lookups through the app-managed Kaaval resolver. Restoring DNS first prevents losing internet access."
                    alert.addButton(withTitle: "Restore & Quit")
                    alert.addButton(withTitle: "Keep Running")
                    if alert.runModal() == .alertFirstButtonReturn {
                        daemon.restoreHostDns {
                            daemon.stop()
                            NSApplication.shared.terminate(nil)
                        }
                    }
                    return
                }
                if !daemon.isExternalDaemon {
                    daemon.stop()
                }
                NSApplication.shared.terminate(nil)
            }
            .keyboardShortcut("q")
        } label: {
            Image(nsImage: currentIcon)
                .accessibilityLabel("Kaaval")
        }
    }
}

/// Optional FSEvents drop-zone watcher feeding coalesced changed paths without
/// requiring restricted EndpointSecurity entitlements (`NK-1048`).
final class DropZoneEventMonitor {
    private var stream: FSEventStreamRef?
    private let queue = DispatchQueue(label: "dev.pallattu.kaaval.fsevents", qos: .utility)
    private let onPaths: ([String]) -> Void
    private(set) var isActive: Bool = false

    init(onPaths: @escaping ([String]) -> Void) {
        self.onPaths = onPaths
    }

    func start(directories: [URL]) -> Bool {
        stop()
        let paths = directories.map(\.path) as CFArray
        var context = FSEventStreamContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil,
            release: nil,
            copyDescription: nil
        )
        let callback: FSEventStreamCallback = { _, info, numEvents, eventPaths, _, _ in
            guard let info else { return }
            let monitor = Unmanaged<DropZoneEventMonitor>.fromOpaque(info).takeUnretainedValue()
            let cfPaths = unsafeBitCast(eventPaths, to: CFArray.self)
            var collected: [String] = []
            collected.reserveCapacity(numEvents)
            for idx in 0..<numEvents {
                if let ptr = CFArrayGetValueAtIndex(cfPaths, idx) {
                    let s = unsafeBitCast(ptr, to: CFString.self) as String
                    collected.append(s)
                }
            }
            if !collected.isEmpty {
                monitor.onPaths(collected)
            }
        }
        let flags = FSEventStreamCreateFlags(
            kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer | kFSEventStreamCreateFlagUseCFTypes
        )
        guard let created = FSEventStreamCreate(nil, callback, &context, paths, FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 0.5, flags) else {
            isActive = false
            return false
        }
        stream = created
        FSEventStreamSetDispatchQueue(created, queue)
        isActive = FSEventStreamStart(created)
        if !isActive {
            stop()
        }
        return isActive
    }

    func stop() {
        if let stream {
            FSEventStreamStop(stream)
            FSEventStreamInvalidate(stream)
            FSEventStreamRelease(stream)
            self.stream = nil
        }
        isActive = false
    }

    deinit {
        stop()
    }
}
