import SwiftUI

@main
struct KaavalMobileApp: App {
    @StateObject private var model = MobileAppModel()

    var body: some Scene {
        WindowGroup {
            Group {
                if !model.hosts.isEmpty && !model.isUnlocked {
                    LockScreenView(model: model)
                } else {
                    MainView(model: model)
                }
            }
            .task {
                if model.hosts.isEmpty {
                    model.isUnlocked = true
                }
            }
        }
    }
}

@MainActor
final class MobileAppModel: ObservableObject {
    @Published var hosts: [PairedHost] = KeychainStore.loadHosts()
    @Published var activeHostID: String?
    @Published var isUnlocked = false
    @Published var summary: MobileSummary?
    @Published var statusError: String?
    @Published var isBusy = false
    @Published var showingScanner = false
    @Published var showingManualPair = false
    @Published var activeCookies: [HTTPCookie] = []
    @Published var showingDashboard = false
    @Published var pendingDeepLink: PairingURI?
    @Published var pendingPauseMinutes: Int?

    init() {
        activeHostID = hosts.first?.id
    }

    var activeHost: PairedHost? {
        hosts.first(where: { $0.id == activeHostID }) ?? hosts.first
    }

    func unlock() async {
        if await BiometricLock.authenticate(reason: "Unlock Kaaval household controls") {
            isUnlocked = true
            if let minutes = pendingPauseMinutes {
                pendingPauseMinutes = nil
                await setPause(minutes: minutes)
            } else {
                await refreshSummary()
            }
        }
    }

    func refreshSummary() async {
        guard let host = activeHost,
              let token = KeychainStore.loadToken(for: host.id) else {
            summary = nil
            return
        }
        isBusy = true
        statusError = nil
        defer { isBusy = false }
        let client = KaavalAPIClient(host: host.host, expectedFingerprint: host.fingerprint)
        do {
            let latest = try await client.fetchSummary(token: token)
            summary = latest
            let now = Date().timeIntervalSince1970
            if let idx = hosts.firstIndex(where: { $0.id == host.id }) {
                hosts[idx].lastReachableUnix = now
                KeychainStore.saveHosts(hosts)
            }
            WidgetSnapshotStore.save(
                WidgetSnapshot(
                    hostLabel: host.label,
                    paused: latest.paused,
                    pausedUntilUnix: latest.paused_until_unix,
                    updatedUnix: now
                )
            )
        } catch {
            summary = nil
            statusError = error.localizedDescription
        }
    }

    func setPause(minutes: Int) async {
        guard let host = activeHost,
              let token = KeychainStore.loadToken(for: host.id) else {
            return
        }
        isBusy = true
        statusError = nil
        defer { isBusy = false }
        let client = KaavalAPIClient(host: host.host, expectedFingerprint: host.fingerprint)
        do {
            try await client.setPause(token: token, minutes: minutes)
            await refreshSummary()
        } catch {
            statusError = error.localizedDescription
        }
    }

    func openDashboard() async {
        guard let host = activeHost,
              let token = KeychainStore.loadToken(for: host.id) else {
            return
        }
        isBusy = true
        statusError = nil
        defer { isBusy = false }
        let client = KaavalAPIClient(host: host.host, expectedFingerprint: host.fingerprint)
        do {
            activeCookies = try await client.exchangeSession(token: token)
            showingDashboard = true
        } catch {
            statusError = error.localizedDescription
        }
    }

    func pair(with uri: PairingURI, label: String) async {
        isBusy = true
        statusError = nil
        defer { isBusy = false }
        let deviceID = "ios-\(UUID().uuidString.prefix(8).lowercased())"
        let client = KaavalAPIClient(host: uri.host, expectedFingerprint: uri.fingerprint)
        do {
            let result = try await client.pair(code: uri.code, deviceID: deviceID, label: label)
            let hostRecord = PairedHost(
                id: UUID().uuidString,
                label: result.label,
                host: uri.host,
                fingerprint: uri.fingerprint,
                deviceID: result.device_id,
                lastReachableUnix: Date().timeIntervalSince1970
            )
            guard KeychainStore.saveToken(result.token, for: hostRecord.id) else {
                statusError = "Unable to store pairing credential in Keychain."
                return
            }
            hosts.append(hostRecord)
            activeHostID = hostRecord.id
            KeychainStore.saveHosts(hosts)
            isUnlocked = true
            showingScanner = false
            showingManualPair = false
            await refreshSummary()
        } catch {
            statusError = error.localizedDescription
        }
    }

    func removeHost(_ host: PairedHost) {
        KeychainStore.deleteToken(for: host.id)
        hosts.removeAll { $0.id == host.id }
        KeychainStore.saveHosts(hosts)
        activeHostID = hosts.first?.id
        summary = nil
        statusError = nil
    }
}

private struct LockScreenView: View {
    @ObservedObject var model: MobileAppModel

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.system(size: 56))
                .foregroundStyle(.green)
            Text("Kaaval")
                .font(.largeTitle.bold())
            Text("Unlock with Face ID or device passcode to manage your home network.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .padding(.horizontal)
            Button("Unlock") {
                Task { await model.unlock() }
            }
            .buttonStyle(.borderedProminent)
        }
        .padding()
        .task {
            await model.unlock()
        }
    }
}

private struct MainView: View {
    @ObservedObject var model: MobileAppModel
    @StateObject private var discovery = LocalDiscovery()
    @State private var manualURI = ""
    @State private var deviceLabel = UIDevice.current.name

    var body: some View {
        NavigationStack {
            List {
                if model.hosts.isEmpty {
                    Section {
                        Text("Pair this phone with your home Kaaval desktop dashboard on the same Wi-Fi.")
                            .foregroundStyle(.secondary)
                        Button("Scan Pairing QR Code") {
                            model.showingScanner = true
                        }
                        Button("Enter Pairing URI Manually") {
                            model.showingManualPair = true
                        }
                    }
                    if !discovery.discoveredHosts.isEmpty {
                        Section("Discovered on home Wi-Fi (hint only)") {
                            ForEach(discovery.discoveredHosts) { found in
                                Text(found.name)
                            }
                            Text("Discovery never pairs automatically. Scan the desktop QR code to pin its TLS certificate.")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                } else {
                    if model.hosts.count > 1 {
                        Section("Home") {
                            Picker("Active host", selection: $model.activeHostID) {
                                ForEach(model.hosts) { h in
                                    Text("\(h.label) (\(h.host))").tag(Optional(h.id))
                                }
                            }
                            .onChange(of: model.activeHostID) { _ in
                                Task { await model.refreshSummary() }
                            }
                        }
                    }

                    if let host = model.activeHost {
                        Section("Status") {
                            LabeledContent("Host", value: host.host)
                            if let s = model.summary {
                                if s.paused {
                                    LabeledContent("State", value: "Family restrictions paused (security active)")
                                    if s.paused_until_unix > 0 {
                                        let expiry = Date(timeIntervalSince1970: TimeInterval(s.paused_until_unix))
                                        LabeledContent("Resumes", value: expiry.formatted(date: .omitted, time: .shortened))
                                    }
                                } else {
                                    LabeledContent("State", value: "Protecting")
                                }
                                LabeledContent("Policy revision", value: "\(s.revision)")
                                LabeledContent("Security blocks", value: "\(s.security_blocks)")
                                LabeledContent("Blocked / Allowed", value: "\(s.blocked_queries) / \(s.allowed_queries)")
                            } else if let err = model.statusError {
                                Text(err).foregroundStyle(.orange)
                            } else {
                                Text("Tap Refresh to check reachability on home Wi-Fi.")
                                    .foregroundStyle(.secondary)
                            }
                            Button("Refresh Status") {
                                Task { await model.refreshSummary() }
                            }
                            .disabled(model.isBusy)
                        }

                        Section("Pause Family Restrictions (security active)") {
                            HStack {
                                Button("5m") { Task { await model.setPause(minutes: 5) } }
                                Button("15m") { Task { await model.setPause(minutes: 15) } }
                                Button("1h") { Task { await model.setPause(minutes: 60) } }
                                Button("Resume") { Task { await model.setPause(minutes: 0) } }
                            }
                            .buttonStyle(.bordered)
                            .disabled(model.isBusy)
                        }

                        Section("Administration") {
                            Button("Open Full Dashboard") {
                                Task { await model.openDashboard() }
                            }
                            .disabled(model.isBusy)
                            Button("Unpair This Host", role: .destructive) {
                                model.removeHost(host)
                            }
                        }
                    }

                    Section {
                        Button("Pair Another Home (QR)") {
                            model.showingScanner = true
                        }
                    }
                }
            }
            .navigationTitle("Kaaval")
            .sheet(isPresented: $model.showingScanner) {
                NavigationStack {
                    QRScannerView(
                        onCode: { raw in
                            guard let parsed = PairingURI.parse(raw) else {
                                model.statusError = "Scanned QR code is not a valid Kaaval pairing invite."
                                model.showingScanner = false
                                return
                            }
                            Task { await model.pair(with: parsed, label: deviceLabel) }
                        },
                        onFailure: { msg in
                            model.statusError = msg
                            model.showingScanner = false
                            model.showingManualPair = true
                        }
                    )
                    .navigationTitle("Scan Pairing QR")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { model.showingScanner = false }
                        }
                    }
                }
            }
            .sheet(isPresented: $model.showingManualPair) {
                NavigationStack {
                    Form {
                        TextField("Phone label", text: $deviceLabel)
                        TextField("kaaval://pair?h=...&f=...&c=...", text: $manualURI)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button("Pair Phone") {
                            guard let parsed = PairingURI.parse(manualURI) else {
                                model.statusError = "Invalid pairing URI format."
                                return
                            }
                            Task { await model.pair(with: parsed, label: deviceLabel) }
                        }
                    }
                    .navigationTitle("Manual Pairing")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { model.showingManualPair = false }
                        }
                    }
                }
            }
            .sheet(isPresented: $model.showingDashboard) {
                if let host = model.activeHost {
                    NavigationStack {
                        DashboardWebView(
                            host: host,
                            cookies: model.activeCookies,
                            onCertificateError: { msg in
                                model.showingDashboard = false
                                model.statusError = msg
                            }
                        )
                        .navigationTitle(host.label)
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) {
                                Button("Done") { model.showingDashboard = false }
                            }
                        }
                    }
                }
            }
            .task {
                discovery.start()
                if model.activeHost != nil {
                    await model.refreshSummary()
                }
            }
            .onDisappear {
                discovery.stop()
            }
            .onOpenURL { url in
                if url.scheme == "kaaval", url.host == "pause" {
                    let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
                    let rawMinutes = comps?.queryItems?.first(where: { $0.name == "m" })?.value
                    if let rawMinutes, let mins = Int(rawMinutes), [0, 5, 15, 60].contains(mins) {
                        if model.isUnlocked {
                            Task { await model.setPause(minutes: mins) }
                        } else {
                            // Never bypass Face ID / passcode lock screen for widget actions.
                            model.pendingPauseMinutes = mins
                        }
                    }
                    return
                }
                guard let parsed = PairingURI.parse(url.absoluteString) else {
                    model.statusError = "Opened link is not a valid Kaaval pairing invite."
                    return
                }
                model.pendingDeepLink = parsed
            }
            .alert(
                "Pair with \(model.pendingDeepLink?.host ?? "Kaaval host")?",
                isPresented: Binding(
                    get: { model.pendingDeepLink != nil },
                    set: { if !$0 { model.pendingDeepLink = nil } }
                ),
                presenting: model.pendingDeepLink
            ) { uri in
                Button("Pair") {
                    model.pendingDeepLink = nil
                    Task { await model.pair(with: uri, label: deviceLabel) }
                }
                Button("Cancel", role: .cancel) {
                    model.pendingDeepLink = nil
                }
            } message: { uri in
                Text("Pin certificate fingerprint:\n\(uri.fingerprint.prefix(24))...")
            }
        }
    }
}
