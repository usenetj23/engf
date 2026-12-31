import SwiftUI
import ENGFCore

struct TrafficEmptyState: View {
    enum Offer: CaseIterable, Identifiable {
        case clearFilters, allApps, year
        var id: Self { self }

        var title: String {
            switch self {
            case .clearFilters: tr("Clear Filters")
            case .allApps: tr("Show All Apps")
            case .year: tr("Show Last 12 Months")
            }
        }
    }

    let message: String
    let offers: [Offer]
    let choose: (Offer) -> Void

    var body: some View {
        ContentUnavailableView {
            Label(tr("No Traffic Recorded"), systemImage: "chart.bar.xaxis")
        } description: {
            Text(message)
        } actions: {
            ForEach(offers) { offer in Button(offer.title) { choose(offer) } }
        }
    }

    static func message(isNarrowed: Bool, scope: String?, period: String, appName: String?, status: String?) -> String {
        if isNarrowed { return tr("Nothing matches the current filters.") }
        if let scope { return tr("No traffic matches \(scope) in the \(period).") }
        let reason = appName.map { tr("No traffic from \($0) in the \(period).") }
            ?? tr("There is no traffic history for the \(period). Traffic is recorded as apps use the network.")
        return reason + (status.map { " \($0)." } ?? "")
    }
}

struct TrafficExportMenu: View {
    @Environment(AppModel.self) private var model
    let report: TrafficReport

    var body: some View {
        Menu(tr("Export"), systemImage: "square.and.arrow.up") {
            ForEach(TrafficExportKind.allCases) { kind in
                Button(kind.menuTitle, systemImage: kind.systemImage) { save(kind) }
            }
            Divider()
            Button(tr("Print…"), systemImage: "printer") { PrintableTable.print(TrafficExporter.printed(report)) }
        }
        .disabled(report.isBlank)
        .help(tr("Export the traffic shown"))
        .accessibilityLabel(tr("Export traffic"))
    }

    private func save(_ kind: TrafficExportKind) {
        guard let error = TrafficExporter.save(kind, report: report) else { return }
        model.lastError = error
    }
}

struct ClearTrafficButton: View {
    let isDisabled: Bool
    @Binding var isAsking: Bool

    var body: some View {
        Button(tr("Clear History…"), systemImage: "trash") { isAsking = true }
            .disabled(isDisabled)
            .help(tr("Delete all recorded traffic history"))
            .accessibilityLabel(tr("Clear history"))
    }
}

extension View {
    func clearTrafficQuestion(isPresented: Binding<Bool>, clear: @escaping () -> Void) -> some View {
        confirmationDialog(tr("Clear traffic history?"), isPresented: isPresented, titleVisibility: .visible) {
            Button(tr("Clear History"), role: .destructive, action: clear)
            Button(tr("Cancel"), role: .cancel, action: {})
        } message: {
            Text(tr("This permanently deletes the traffic history, the recorded connections and the rule match counts stored on this Mac. It can’t be undone."))
        }
    }
}
