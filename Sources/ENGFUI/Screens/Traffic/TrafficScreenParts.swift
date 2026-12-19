import SwiftUI
import ENGFCore

struct TrafficEmptyState: View {
    enum Offer: CaseIterable, Identifiable {
        case clearFilters, allApps, year
        var id: Self { self }

        var title: String {
            switch self {
            case .clearFilters: "Clear Filters"
            case .allApps: "Show All Apps"
            case .year: "Show Last 12 Months"
            }
        }
    }

    let message: String
    let offers: [Offer]
    let choose: (Offer) -> Void

    var body: some View {
        ContentUnavailableView {
            Label("No Traffic Recorded", systemImage: "chart.bar.xaxis")
        } description: {
            Text(message)
        } actions: {
            ForEach(offers) { offer in Button(offer.title) { choose(offer) } }
        }
    }

    static func message(isNarrowed: Bool, scope: String?, period: String, appName: String?, status: String?) -> String {
        if isNarrowed { return "Nothing matches the current filters." }
        if let scope { return "No traffic matches \(scope) in the \(period)." }
        let reason = appName.map { "No traffic from \($0) in the \(period)." }
            ?? "There is no traffic history for the \(period). Traffic is recorded as apps use the network."
        return reason + (status.map { " \($0)." } ?? "")
    }
}

struct TrafficExportMenu: View {
    @Environment(AppModel.self) private var model
    let report: TrafficReport

    var body: some View {
        Menu("Export", systemImage: "square.and.arrow.up") {
            ForEach(TrafficExportKind.allCases) { kind in
                Button(kind.menuTitle, systemImage: kind.systemImage) { save(kind) }
            }
            Divider()
            Button("Print…", systemImage: "printer") { PrintableTable.print(TrafficExporter.printed(report)) }
        }
        .disabled(report.isBlank)
        .help("Export the traffic shown")
        .accessibilityLabel("Export traffic")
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
        Button("Clear History…", systemImage: "trash") { isAsking = true }
            .disabled(isDisabled)
            .help("Delete all recorded traffic history")
            .accessibilityLabel("Clear history")
    }
}

extension View {
    func clearTrafficQuestion(isPresented: Binding<Bool>, clear: @escaping () -> Void) -> some View {
        confirmationDialog("Clear traffic history?", isPresented: isPresented, titleVisibility: .visible) {
            Button("Clear History", role: .destructive, action: clear)
            Button("Cancel", role: .cancel, action: {})
        } message: {
            Text("This permanently deletes the traffic history, the recorded connections and the rule match counts stored on this Mac. It can’t be undone.")
        }
    }
}
