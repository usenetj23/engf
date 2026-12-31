import SwiftUI
import WidgetKit
import ENGFCore

struct StatusWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let entry: StatusEntry

    var body: some View {
        Group {
            if let snapshot = entry.snapshot {
                content(snapshot)
            } else {
                emptyState
            }
        }
        .widgetURL(WidgetLink.openMonitor.url)
    }

    private var emptyState: some View {
        VStack(spacing: 6) {
            Image(systemName: "shield.slash").font(.title2).foregroundStyle(.secondary)
            Text(WidgetText.open).font(.headline)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder private func content(_ snapshot: WidgetSnapshot) -> some View {
        switch family {
        case .systemSmall: SmallStatus(snapshot: snapshot, isStale: entry.isStale)
        case .systemMedium: MediumStatus(snapshot: snapshot, isStale: entry.isStale)
        default: LargeStatus(snapshot: snapshot, isStale: entry.isStale)
        }
    }
}


struct StatusLine: View {
    let snapshot: WidgetSnapshot
    let isStale: Bool

    private var tint: Color {
        if isStale { return .secondary }
        return snapshot.isFilterActive ? .green : .orange
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Label {
                Text(snapshot.statusText).font(.subheadline.weight(.semibold)).lineLimit(2)
            } icon: {
                Image(systemName: snapshot.isFilterActive && !isStale ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
            }
            .foregroundStyle(tint)
            if isStale {
                Text("\(WidgetText.notUpdatedFor) \(Text(snapshot.writtenAt, style: .relative))").font(.caption2).foregroundStyle(.secondary)
            } else {
                Text(snapshot.lockdown ? WidgetText.inLockdown(snapshot.modeTitle) : snapshot.modeTitle)
                    .font(.caption).foregroundStyle(snapshot.lockdown ? Color.red : Color.secondary)
            }
        }
    }
}

struct DeniedFigure: View {
    let snapshot: WidgetSnapshot

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let denied = snapshot.deniedLast24h {
                Text(denied.formatted()).font(.system(.title, design: .rounded).weight(.bold)).monospacedDigit()
                Text(WidgetText.denied).font(.caption).foregroundStyle(.secondary)
            } else {
                Label(WidgetText.locked, systemImage: "lock.fill").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

struct LockdownLink: View {
    let snapshot: WidgetSnapshot

    var body: some View {
        if snapshot.lockdown {
            Link(destination: WidgetLink.openProtection.url) { pill(WidgetText.lockdownIsOn, symbol: "lock.fill") }
        } else {
            Link(destination: WidgetLink.lockdownOn.url(token: snapshot.actionToken)) { pill(WidgetText.lockdown, symbol: "lock") }
        }
    }

    private func pill(_ title: String, symbol: String) -> some View {
        Label(title, systemImage: symbol)
            .font(.caption.weight(.medium))
            .padding(.horizontal, 8).padding(.vertical, 4)
            .background(.quaternary, in: Capsule())
    }
}

struct ProtectionLink: View {
    var body: some View {
        Link(destination: WidgetLink.openProtection.url) {
            Label(WidgetText.protection, systemImage: "slider.horizontal.3")
                .font(.caption.weight(.medium))
                .padding(.horizontal, 8).padding(.vertical, 4)
                .background(.quaternary, in: Capsule())
        }
    }
}

struct RateLine: View {
    let snapshot: WidgetSnapshot

    var body: some View {
        if let rate = snapshot.rate {
            HStack(spacing: 8) {
                Label("\(Formatting.bytes(rate.bytesIn))/s", systemImage: "arrow.down")
                Label("\(Formatting.bytes(rate.bytesOut))/s", systemImage: "arrow.up")
            }
            .font(.caption).monospacedDigit().foregroundStyle(.secondary)
        }
    }
}

struct TopApps: View {
    let snapshot: WidgetSnapshot
    var limit = 5

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(WidgetText.topApplications).font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
            if snapshot.topApps.isEmpty {
                Text(snapshot.isContentHidden ? WidgetText.locked : WidgetText.noTraffic).font(.caption).foregroundStyle(.secondary)
            }
            ForEach(Array(snapshot.topApps.prefix(limit)), id: \.name) { app in
                HStack {
                    Text(app.name).lineLimit(1)
                    Spacer(minLength: 4)
                    Text(Formatting.bytes(app.bytes)).foregroundStyle(.secondary).monospacedDigit()
                }
                .font(.caption)
            }
        }
    }
}
