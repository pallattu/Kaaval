import Foundation
import Network

/// Zero-dependency Bonjour/mDNS browser for `_kaaval._tcp` hosts on the home LAN (`NK-1033`).
///
/// Discovered entries are strictly read-only hints; pairing always requires an explicit
/// QR code or `kaaval://pair` URI carrying the host's pinned SHA-256 TLS fingerprint.
@MainActor
final class LocalDiscovery: ObservableObject {
    @Published var discoveredHosts: [DiscoveredHost] = []

    struct DiscoveredHost: Identifiable, Equatable {
        let id: String
        let name: String
    }

    private var browser: NWBrowser?

    func start() {
        stop()
        let descriptor = NWBrowser.Descriptor.bonjour(type: "_kaaval._tcp", domain: "local.")
        let params = NWParameters.tcp
        params.includePeerToPeer = false
        let browser = NWBrowser(for: descriptor, using: params)
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            let items: [DiscoveredHost] = results.compactMap { result in
                guard case let .service(name, _, _, _) = result.endpoint else {
                    return nil
                }
                return DiscoveredHost(id: name, name: name)
            }.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            Task { @MainActor in
                self?.discoveredHosts = items
            }
        }
        browser.start(queue: DispatchQueue(label: "dev.pallattu.kaaval.discovery"))
        self.browser = browser
    }

    func stop() {
        browser?.cancel()
        browser = nil
    }
}
