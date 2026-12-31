import SwiftUI
import Charts
import WidgetKit
import ENGFCore

struct SmallStatus: View {
    let snapshot: WidgetSnapshot
    let isStale: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            StatusLine(snapshot: snapshot, isStale: isStale)
            Spacer(minLength: 0)
            DeniedFigure(snapshot: snapshot)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct MediumStatus: View {
    let snapshot: WidgetSnapshot
    let isStale: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                StatusLine(snapshot: snapshot, isStale: isStale)
                DeniedFigure(snapshot: snapshot)
                Spacer(minLength: 0)
                RateSparkline(snapshot: snapshot)
                RateLine(snapshot: snapshot)
            }
            VStack(alignment: .leading, spacing: 6) {
                TopApps(snapshot: snapshot, limit: 4)
                Spacer(minLength: 0)
                LockdownLink(snapshot: snapshot)
            }
        }
    }
}

struct LargeStatus: View {
    let snapshot: WidgetSnapshot
    let isStale: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top) {
                StatusLine(snapshot: snapshot, isStale: isStale)
                Spacer()
                DeniedFigure(snapshot: snapshot)
            }
            VStack(alignment: .leading, spacing: 4) {
                RateSparkline(snapshot: snapshot).frame(height: 56)
                RateLine(snapshot: snapshot)
            }
            TopApps(snapshot: snapshot)
            Divider()
            FindingAndProfile(snapshot: snapshot)
            Spacer(minLength: 0)
            HStack {
                LockdownLink(snapshot: snapshot)
                ProtectionLink()
            }
        }
    }
}

struct FindingAndProfile: View {
    let snapshot: WidgetSnapshot

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            if let finding = snapshot.finding {
                Label {
                    Text("\(finding.title), \(Text(finding.at, style: .relative))").lineLimit(1)
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
                }
                .font(.caption)
            } else {
                Label(snapshot.isContentHidden ? WidgetText.locked : WidgetText.noFindings, systemImage: "checkmark.circle")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if let profile = snapshot.profileName {
                Label(profile, systemImage: "person.crop.circle").font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }
}

struct RateSparkline: View {
    let snapshot: WidgetSnapshot

    var body: some View {
        if snapshot.history.count >= 2 {
            Chart(snapshot.history, id: \.at) { point in
                AreaMark(x: .value("Time", point.at), y: .value("Bytes per second", point.total))
                    .foregroundStyle(.tint.opacity(0.25))
                LineMark(x: .value("Time", point.at), y: .value("Bytes per second", point.total))
                    .foregroundStyle(.tint)
            }
            .chartXAxis(.hidden)
            .chartYAxis(.hidden)
            .chartYScale(domain: 0...max(1, snapshot.history.map(\.total).max() ?? 1))
            .frame(minHeight: 28)
        } else {
            Text(snapshot.isContentHidden ? WidgetText.locked : WidgetText.collecting).font(.caption2).foregroundStyle(.secondary)
        }
    }
}
