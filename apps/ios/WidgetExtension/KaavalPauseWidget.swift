import SwiftUI
import WidgetKit

/// Non-secret status snapshot shared from the main app via App Group `UserDefaults`.
private struct KaavalWidgetSnapshot: Codable {
    let hostLabel: String
    let paused: Bool
    let pausedUntilUnix: Int64
    let updatedUnix: TimeInterval
}

private enum KaavalWidgetStore {
    static let suiteName = "group.dev.pallattu.kaaval"
    static let key = "widget_snapshot_v1"

    static func load() -> KaavalWidgetSnapshot? {
        let defaults = UserDefaults(suiteName: suiteName) ?? .standard
        guard let data = defaults.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(KaavalWidgetSnapshot.self, from: data)
    }
}

struct KaavalWidgetEntry: TimelineEntry {
    let date: Date
    let hostLabel: String
    let paused: Bool
    let hasPairing: Bool
}

struct KaavalWidgetProvider: TimelineProvider {
    func placeholder(in context: Context) -> KaavalWidgetEntry {
        KaavalWidgetEntry(date: Date(), hostLabel: "Kaaval", paused: false, hasPairing: true)
    }

    func getSnapshot(in context: Context, completion: @escaping (KaavalWidgetEntry) -> Void) {
        completion(loadEntry())
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<KaavalWidgetEntry>) -> Void) {
        let entry = loadEntry()
        let next = Calendar.current.date(byAdding: .minute, value: 15, to: Date()) ?? Date().addingTimeInterval(900)
        completion(Timeline(entries: [entry], policy: .after(next)))
    }

    private func loadEntry() -> KaavalWidgetEntry {
        guard let snap = KaavalWidgetStore.load() else {
            return KaavalWidgetEntry(date: Date(), hostLabel: "Kaaval", paused: false, hasPairing: false)
        }
        return KaavalWidgetEntry(date: Date(), hostLabel: snap.hostLabel, paused: snap.paused, hasPairing: true)
    }
}

struct KaavalPauseWidgetView: View {
    let entry: KaavalWidgetEntry

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(entry.hostLabel)
                .font(.headline)
                .lineLimit(1)
            if !entry.hasPairing {
                Text("Open Kaaval to pair")
                    .font(.caption)
                    .foregroundColor(.secondary)
            } else if entry.paused {
                Text("Family restrictions paused (security active)")
                    .font(.caption)
                    .foregroundColor(.orange)
            } else {
                Text("Protecting")
                    .font(.caption)
                    .foregroundColor(.green)
            }
            Spacer(minLength: 4)
            HStack(spacing: 8) {
                if let pauseURL = URL(string: "kaaval://pause?m=15") {
                    Link("Pause 15m", destination: pauseURL)
                        .font(.caption.weight(.semibold))
                }
                if let resumeURL = URL(string: "kaaval://pause?m=0") {
                    Link("Resume", destination: resumeURL)
                        .font(.caption.weight(.semibold))
                }
            }
        }
        .padding(12)
    }
}

@main
struct KaavalPauseWidgetBundle: WidgetBundle {
    var body: some Widget {
        KaavalPauseWidget()
    }
}

struct KaavalPauseWidget: Widget {
    let kind: String = "KaavalPauseWidget"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: KaavalWidgetProvider()) { entry in
            KaavalPauseWidgetView(entry: entry)
        }
        .configurationDisplayName("Kaaval Quick Pause")
        .description("Check status and pause or resume family restrictions (security stays active).")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}
