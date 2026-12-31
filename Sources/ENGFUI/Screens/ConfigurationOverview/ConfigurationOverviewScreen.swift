import SwiftUI
import ENGFCore

struct ConfigurationOverviewScreen: View {
    @Environment(AppModel.self) private var model

    private var areas: [OverviewArea] {
        let needle = model.searchText.trimmingCharacters(in: .whitespaces)
        return model.overviewAreas().compactMap { area in
            let rows = needle.isEmpty ? area.rows : area.rows.filter { $0.title.localizedCaseInsensitiveContains(needle) || $0.state.localizedCaseInsensitiveContains(needle) }
            return rows.isEmpty ? nil : OverviewArea(title: area.title, rows: rows)
        }
    }

    var body: some View {
        let shown = areas
        Form {
            ForEach(shown) { area in
                Section(area.title) {
                    ForEach(area.rows) { OverviewRowView(row: $0) }
                }
            }
        }
        .formStyle(.grouped)
        .overlay {
            if shown.isEmpty { ContentUnavailableView.search(text: model.searchText) }
        }
        .navigationTitle(tr("Configuration Overview"))
        .navigationSubtitle(tr("\(shown.reduce(0) { $0 + $1.rows.count }) settings"))
    }
}

private struct OverviewRowView: View {
    @Environment(AppModel.self) private var model
    let row: OverviewRow

    var body: some View {
        if row.uses.isEmpty {
            header
        } else {
            DisclosureGroup {
                ForEach(row.uses) { use in
                    HStack {
                        Text(use.title).lineLimit(1)
                        Text(use.detail).foregroundStyle(.secondary).lineLimit(1)
                        Spacer()
                        Button(tr("Open")) { use.open() }.controlSize(.small)
                            .help(tr("Open \(use.title)"))
                    }
                }
            } label: {
                header
            }
        }
    }

    private var header: some View {
        HStack {
            Image(systemName: row.isOn ? "checkmark.circle.fill" : "circle")
                .foregroundStyle(row.isOn ? Theme.accent : .secondary)
                .accessibilityLabel(row.isOn ? tr("On") : tr("Off"))
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text(row.title)
                Text(row.state).font(.callout).foregroundStyle(.secondary)
            }
            .infoHelp(row.short, more: row.more)
            Spacer()
            Button(row.destination.buttonTitle) { model.open(row.destination) }
                .controlSize(.small)
                .help(tr("Open \(row.destination.buttonTitle)"))
        }
    }
}
