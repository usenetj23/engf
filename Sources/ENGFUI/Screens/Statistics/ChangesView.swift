import SwiftUI
import ENGFCore

struct ChangesView: View {
    @Environment(AppModel.self) private var model
    let period: ComparisonPeriod
    @State private var comparison = PeriodComparison.empty
    @State private var isLoaded = false
    @State private var dimension = Dimension.apps
    @State private var kind: ChangeKind?

    private static let refresh = Duration.seconds(30)

    enum Dimension: String, CaseIterable, Identifiable {
        case apps = "Applications", servers = "Servers", countries = "Countries"
        var id: String { rawValue }
        var title: String {
            switch self { case .apps: tr("Applications"); case .servers: tr("Servers"); case .countries: tr("Countries") }
        }
    }

    private var changes: DimensionChanges {
        switch dimension { case .apps: comparison.apps; case .servers: comparison.hosts; case .countries: comparison.countries }
    }
    private var rows: [EntityChange] {
        kind.map { changes.list($0) } ?? changes.changes
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: Theme.Spacing.l) {
                Picker(tr("Show"), selection: $dimension) {
                    ForEach(Dimension.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                Picker(tr("Change"), selection: $kind) {
                    Text(tr("All")).tag(ChangeKind?.none)
                    ForEach([ChangeKind.new, .gone, .grew, .shrank], id: \.self) { Text($0.title).tag(Optional($0)) }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                .help(tr("Show only what is new, gone, grew or shrank"))
                Spacer()
            }
            .padding(Theme.Spacing.l)
            Divider()
            table
        }
        .task(id: period) { await keepCurrent(period) }
    }

    private func keepCurrent(_ period: ComparisonPeriod) async {
        while !Task.isCancelled {
            let ledger = model.ledger, connections = model.connections, showLocations = model.settings.showLocations
            let result = await Task.detached(priority: .userInitiated) {
                PeriodComparison.make(period: period, now: Date(), ledger: ledger, connections: connections, showLocations: showLocations)
            }.value
            guard !Task.isCancelled else { return }
            comparison = result
            isLoaded = true
            try? await Task.sleep(for: Self.refresh)
        }
    }

    private static func bytes(_ delta: Int64) -> String { ReportLayout.signed(delta) }

    private var table: some View {
        ListTable(rows, name: "changes", label: tr("Changes"), columns: [
            OutlineColumn(id: "name", title: tr("Name"), ideal: 240, min: 120, order: KeyPathComparator(\.name)) { CellContent(parts: [.text($0.name)], truncatesMiddle: true, help: $0.name) },
            OutlineColumn(id: "change", title: tr("Change"), ideal: 80, min: 70, order: KeyPathComparator(\.kind.title)) { .text($0.kind.title) },
            OutlineColumn(id: "bytesNow", title: tr("Data now"), ideal: 90, min: 70, order: KeyPathComparator(\.bytesNow)) { .text(Formatting.bytes($0.bytesNow)) },
            OutlineColumn(id: "bytesBefore", title: tr("Data before"), ideal: 96, min: 70, order: KeyPathComparator(\.bytesBefore)) { .text(Formatting.bytes($0.bytesBefore)) },
            OutlineColumn(id: "bytesChange", title: tr("Data change"), ideal: 96, min: 70, order: KeyPathComparator(\.bytesDelta.magnitude)) { .text(Self.bytes($0.bytesDelta)) },
            OutlineColumn(id: "bytesPercent", title: tr("Data change") + " (%)", ideal: 96, min: 70, order: nil) { .text(ReportLayout.percent($0.bytesPercent)) },
            OutlineColumn(id: "connectionsNow", title: tr("Connections now"), ideal: 120, min: 80, order: KeyPathComparator(\.connectionsNow)) { .text(Formatting.count($0.connectionsNow)) },
            OutlineColumn(id: "connectionsBefore", title: tr("Connections before"), ideal: 130, min: 80, order: KeyPathComparator(\.connectionsBefore)) { .text(Formatting.count($0.connectionsBefore)) },
            OutlineColumn(id: "connectionsChange", title: tr("Connection change"), ideal: 130, min: 80, order: KeyPathComparator(\.connectionsDelta.magnitude)) { .text(ReportLayout.signed($0.connectionsDelta)) },
            OutlineColumn(id: "connectionsPercent", title: tr("Connection change") + " (%)", ideal: 130, min: 80, order: nil) { .text(ReportLayout.percent($0.connectionsPercent)) },
        ], fill: "name", sortedBy: KeyPathComparator(\.bytesDelta.magnitude, order: .reverse))
        .overlay { emptyState }
    }

    @ViewBuilder private var emptyState: some View {
        if isLoaded, !comparison.hasPrevious {
            ContentUnavailableView(tr("No Data for the Previous Period"), systemImage: "clock.arrow.circlepath")
        } else if isLoaded, rows.isEmpty {
            if dimension == .countries, !model.settings.showLocations {
                ContentUnavailableView(tr("Locations Are Off"), systemImage: "location.slash")
            } else {
                ContentUnavailableView(tr("Nothing to Show"), systemImage: "arrow.up.arrow.down")
            }
        }
    }
}
