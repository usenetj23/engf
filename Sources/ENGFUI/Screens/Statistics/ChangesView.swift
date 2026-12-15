import SwiftUI
import ENGFCore

struct ChangesView: View {
    @Environment(AppModel.self) private var model
    let period: ComparisonPeriod
    @State private var comparison = PeriodComparison.empty
    @State private var isLoaded = false
    @State private var dimension = Dimension.apps
    @State private var kind: ChangeKind?
    @State private var sortOrder = [KeyPathComparator(\EntityChange.bytesDelta.magnitude, order: .reverse)]

    private static let refresh = Duration.seconds(30)

    enum Dimension: String, CaseIterable, Identifiable {
        case apps = "Applications", servers = "Servers", countries = "Countries"
        var id: String { rawValue }
    }

    private var changes: DimensionChanges {
        switch dimension { case .apps: comparison.apps; case .servers: comparison.hosts; case .countries: comparison.countries }
    }
    private var rows: [EntityChange] {
        (kind.map { changes.list($0) } ?? changes.changes).sorted(using: sortOrder)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: Theme.Spacing.l) {
                Picker("Show", selection: $dimension) {
                    ForEach(Dimension.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                Picker("Change", selection: $kind) {
                    Text("All").tag(ChangeKind?.none)
                    ForEach([ChangeKind.new, .gone, .grew, .shrank], id: \.self) { Text($0.title).tag(Optional($0)) }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                .help("Show only what is new, gone, grew or shrank")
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
        Table(rows, sortOrder: $sortOrder) {
            TableColumn("Name", value: \.name) { Text($0.name).lineLimit(1).truncationMode(.middle) }
            TableColumn("Change", value: \.kind.title) { Text($0.kind.title) }
                .width(min: 70, ideal: 80)
            TableColumn("Data now", value: \.bytesNow) { Text(Formatting.bytes($0.bytesNow)).tabularNumbers() }
                .width(min: 80, ideal: 90)
            TableColumn("Data before", value: \.bytesBefore) { Text(Formatting.bytes($0.bytesBefore)).tabularNumbers() }
                .width(min: 80, ideal: 90)
            TableColumn("Data change", value: \.bytesDelta.magnitude) { Text(Self.bytes($0.bytesDelta)).tabularNumbers() }
                .width(min: 80, ideal: 90)
            TableColumn("Data percent") { Text(ReportLayout.percent($0.bytesPercent)).tabularNumbers() }
                .width(min: 70, ideal: 80)
            TableColumn("Connections now", value: \.connectionsNow) { Text(Formatting.count($0.connectionsNow)).tabularNumbers() }
                .width(min: 90, ideal: 110)
            TableColumn("Connections before", value: \.connectionsBefore) { Text(Formatting.count($0.connectionsBefore)).tabularNumbers() }
                .width(min: 90, ideal: 110)
            TableColumn("Connection change", value: \.connectionsDelta.magnitude) { Text(ReportLayout.signed($0.connectionsDelta)).tabularNumbers() }
                .width(min: 90, ideal: 110)
            TableColumn("Connection percent") { Text(ReportLayout.percent($0.connectionsPercent)).tabularNumbers() }
                .width(min: 80, ideal: 100)
        }
        .overlay { emptyState }
    }

    @ViewBuilder private var emptyState: some View {
        if isLoaded, !comparison.hasPrevious {
            ContentUnavailableView("No Data for the Previous Period", systemImage: "clock.arrow.circlepath")
        } else if isLoaded, rows.isEmpty {
            if dimension == .countries, !model.settings.showLocations {
                ContentUnavailableView("Locations Are Off", systemImage: "location.slash")
            } else {
                ContentUnavailableView("Nothing to Show", systemImage: "arrow.up.arrow.down")
            }
        }
    }
}
