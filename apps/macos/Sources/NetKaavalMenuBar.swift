import AppKit
import CoreLocation
import CoreWLAN
import SwiftUI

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

    override init() {
        super.init()
        locationManager.delegate = self
    }

    func requestAndRefresh() {
        let auth = locationManager.authorizationStatus
        if auth == .notDetermined {
            locationManager.requestWhenInUseAuthorization()
            statusNote = "Allow Location access in macOS to show Wi-Fi names."
        } else if auth == .denied || auth == .restricted {
            statusNote = "Enable Location for NetKaaval in System Settings > Privacy & Security."
        }
        refreshWifi()
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in
            self.refreshWifi()
        }
    }

    func refreshWifi() {
        guard let iface = CWWiFiClient.shared().interface() else {
            currentSSID = nil
            nearbyNetworks = []
            statusNote = "No Wi-Fi interface detected."
            return
        }

        let active = iface.ssid()
        currentSSID = active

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

        nearbyNetworks = bestByName.values.sorted { lhs, rhs in
            if lhs.isCurrent != rhs.isCurrent { return lhs.isCurrent }
            if lhs.rssi != rhs.rssi { return lhs.rssi > rhs.rssi }
            return lhs.ssid < rhs.ssid
        }

        if active == nil && nearbyNetworks.isEmpty {
            statusNote = "Wi-Fi names are hidden until Location permission is granted."
        } else {
            statusNote = "Found \(nearbyNetworks.count) Wi-Fi network(s)."
        }
    }
}

@MainActor
final class DaemonController: ObservableObject {
    @Published var isRunning = false
    @Published var lastMessage = "Stopped"

    private let appDir: URL
    private let configURL: URL
    private var process: Process?

    init() {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        self.appDir = base.appendingPathComponent("NetKaaval", isDirectory: true)
        self.configURL = appDir.appendingPathComponent("netkaaval.conf")
    }

    private func binaryURL() -> URL? {
        if let bundled = Bundle.main.resourceURL?.appendingPathComponent("netkaaval"),
           FileManager.default.isExecutableFile(atPath: bundled.path) {
            return bundled
        }
        let installed = URL(fileURLWithPath: "/usr/local/bin/netkaaval")
        if FileManager.default.isExecutableFile(atPath: installed.path) {
            return installed
        }
        return nil
    }

    func start() {
        guard let bin = binaryURL() else {
            lastMessage = "Missing netkaaval binary. Rebuild with build.sh."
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
            return
        }
        let proc = Process()
        proc.executableURL = bin
        proc.arguments = ["start", "--config", configURL.path]
        proc.terminationHandler = { [weak self] _ in
            Task { @MainActor in
                self?.isRunning = false
                self?.lastMessage = "Stopped"
            }
        }
        do {
            try proc.run()
            process = proc
            isRunning = true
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
        isRunning = false
        lastMessage = "Stopped"
    }

    func openDashboard() {
        if let url = URL(string: "http://127.0.0.1:8080") {
            NSWorkspace.shared.open(url)
        }
    }
}

@main
struct NetKaavalMenuBarApp: App {
    @StateObject private var wifi = WifiMonitor()
    @StateObject private var daemon = DaemonController()

    var body: some Scene {
        MenuBarExtra("NetKaaval", systemImage: daemon.isRunning ? "shield.checkered" : "shield") {
            Text(daemon.isRunning ? "NetKaaval: Running" : "NetKaaval: Stopped")
                .font(.headline)
            Text(daemon.lastMessage)
                .font(.caption)

            Divider()

            Button("Open Dashboard") {
                if !daemon.isRunning {
                    daemon.start()
                }
                daemon.openDashboard()
            }
            if daemon.isRunning {
                Button("Stop Service") {
                    daemon.stop()
                }
            } else {
                Button("Start Service") {
                    daemon.start()
                }
            }

            Divider()

            Text(wifi.currentSSID.map { "Wi-Fi: \($0)" } ?? "Wi-Fi: Name hidden")
                .font(.caption)
            Button("Refresh Wi-Fi Networks") {
                wifi.requestAndRefresh()
            }
            ForEach(wifi.nearbyNetworks.prefix(8)) { net in
                Text(net.isCurrent ? "✓ \(net.ssid) (\(net.rssi) dBm)" : "  \(net.ssid) (\(net.rssi) dBm)")
            }
            Text(wifi.statusNote)
                .font(.caption2)

            Divider()

            Button("Quit NetKaaval") {
                daemon.stop()
                NSApplication.shared.terminate(nil)
            }
            .keyboardShortcut("q")
        }
    }
}
