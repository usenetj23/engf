import SwiftUI
import WidgetKit
import ENGFCore

@main
struct ENGFWidgetBundle: WidgetBundle {
    var body: some Widget { StatusWidget() }
}

struct StatusEntry: TimelineEntry {
    static let staleAfter: TimeInterval = 120

    let date: Date
    let snapshot: WidgetSnapshot?

    var isStale: Bool { snapshot.map { date.timeIntervalSince($0.writtenAt) > Self.staleAfter } ?? false }
}

struct StatusProvider: TimelineProvider {
    func placeholder(in context: Context) -> StatusEntry { StatusEntry(date: Date(), snapshot: nil) }

    func getSnapshot(in context: Context, completion: @escaping (StatusEntry) -> Void) {
        completion(StatusEntry(date: Date(), snapshot: Self.current()))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<StatusEntry>) -> Void) {
        let now = Date()
        let snapshot = Self.current()
        var entries = [StatusEntry(date: now, snapshot: snapshot)]
        if let snapshot, case let stale = snapshot.writtenAt.addingTimeInterval(StatusEntry.staleAfter + 1), stale > now {
            entries.append(StatusEntry(date: stale, snapshot: snapshot))
        }
        completion(Timeline(entries: entries, policy: .after(now.addingTimeInterval(15 * 60))))
    }

    private static func current() -> WidgetSnapshot? {
        let snapshot = WidgetSnapshotStore.containerURL().flatMap { WidgetSnapshotStore.read(from: $0) }
        Localization.force(language: snapshot?.language)
        return snapshot
    }
}

struct StatusWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: WidgetSnapshotStore.widgetKind, provider: StatusProvider()) { entry in
            StatusWidgetView(entry: entry)
                .environment(\.locale, Localization.locale)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName(WidgetText.title)
        .description(WidgetText.summary)
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge])
    }
}
