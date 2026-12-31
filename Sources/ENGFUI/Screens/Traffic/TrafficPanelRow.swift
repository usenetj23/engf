import SwiftUI
import ENGFCore

struct TrafficPanelRow: View {
    let apps: TopApplicationsCard
    let destinations: TopDestinationsCard
    let countries: CountriesCard?
    @State private var width: CGFloat = 1_000
    private static let narrowest: CGFloat = 280, gap = Theme.Spacing.l

    private func fits(_ columns: CGFloat) -> Bool { width >= columns * Self.narrowest + (columns - 1) * Self.gap }

    var body: some View {
        Group {
            if countries != nil, fits(3) {
                Grid(alignment: .top, horizontalSpacing: Self.gap) { GridRow { apps; destinations; countries } }.cardsOfOneHeight()
            } else if fits(2) {
                Grid(alignment: .top, horizontalSpacing: Self.gap, verticalSpacing: Self.gap) {
                    GridRow { apps; destinations }
                    if let countries { GridRow { countries.gridCellColumns(2) } }
                }
                .cardsOfOneHeight()
            } else {
                VStack(spacing: Self.gap) { apps; destinations; countries }
            }
        }
        .frame(maxWidth: .infinity)
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
    }
}

struct TrafficAppMenu: View {
    @Environment(AppModel.self) private var model
    @Binding var chosenAppID: String?
    let range: TrafficRange
    let title: String

    var body: some View {
        let choices = model.trafficApplications(range: range)
        Menu(title, systemImage: "square.grid.2x2") {
            TrafficAppPicker(chosenAppID: $chosenAppID, choices: choices).equatable()
        }
        .help(tr("Show traffic for one application"))
        .accessibilityLabel(tr("Application filter"))
        .accessibilityValue(title)
    }
}

private struct TrafficAppPicker: View, @MainActor Equatable {
    @Binding var chosenAppID: String?
    let choices: [AppIdentity]

    static func == (a: Self, b: Self) -> Bool { a.chosenAppID == b.chosenAppID && a.choices.map(\.id) == b.choices.map(\.id) }

    var body: some View {
        Picker(tr("Application"), selection: $chosenAppID) {
            Text(tr("All Apps")).tag(String?.none)
            if !choices.isEmpty { Divider() }
            ForEach(choices) { app in Text(app.name).tag(Optional(app.id)) }
            if let chosenAppID, !choices.contains(where: { $0.id == chosenAppID }) { Text(chosenAppID).tag(Optional(chosenAppID)) }
        }
        .pickerStyle(.inline)
    }
}
