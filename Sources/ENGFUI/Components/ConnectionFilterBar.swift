import ENGFCore
import SwiftUI

struct ConnectionFilterBar: View {
    @Environment(AppModel.self) private var model
    @Binding var range: TrafficRange
    let apps: [AppIdentity]
    let countries: [ViewScope.Country]

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Theme.Spacing.s) { segments; Spacer(minLength: Theme.Spacing.s); menus }
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                HStack(spacing: Theme.Spacing.s) { segments }
                HStack(spacing: Theme.Spacing.s) { menus }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
    }

    @ViewBuilder private var segments: some View {
        @Bindable var model = model
        PillSegmented(selection: $model.monitorFilter.decision, options: [(.all, tr("All")), (.allowed, tr("Allowed")), (.denied, tr("Denied"))], accessibilityLabel: tr("Show"))
        PillSegmented(selection: $model.monitorFilter.liveOnly, options: [(false, tr("Any Time")), (true, tr("Open Now"))], accessibilityLabel: tr("Activity"))
    }

    @ViewBuilder private var menus: some View {
        choice(tr("All Apps"), symbol: "square.grid.2x2", chosen: model.viewScope.app?.name, help: tr("Show only the connections of one application")) {
            Picker(tr("Application"), selection: app) {
                Text(tr("All Apps")).tag(String?.none)
                Divider()
                ForEach(apps) { Text($0.name).tag(Optional($0.id)) }
                if let own = model.viewScope.app, !apps.contains(where: { $0.id == own.id }) { Text(own.name).tag(Optional(own.id)) }
            }
        }
        choice(tr("All Countries"), symbol: "globe", chosen: model.viewScope.country?.name, help: tr("Show only the connections to one country")) {
            Picker(tr("Country"), selection: country) {
                Text(tr("All Countries")).tag(String?.none)
                Divider()
                ForEach(countries, id: \.code) { Text($0.name).tag(Optional($0.code)) }
                if let own = model.viewScope.country, !countries.contains(where: { $0.code == own.code }) { Text(own.name).tag(Optional(own.code)) }
            }
        }
        period
    }

    private var period: some View {
        let limit = model.viewScope.limit(of: range)
        return Picker(tr("Time range"), selection: limit.map { .constant($0) } ?? $range) {
            ForEach(TrafficRange.allCases) { Text($0.title).tag($0) }
        }
        .pickerStyle(.menu)
        .labelsHidden()
        .fixedSize()
        .disabled(limit != nil)
        .help(limit != nil ? model.viewScope.limitHelp : tr("Time range"))
    }

    private func choice<Items: View>(_ title: String, symbol: String, chosen: String?, help: String, @ViewBuilder items: () -> Items) -> some View {
        Menu {
            items().pickerStyle(.inline).labelsHidden()
        } label: {
            Label(chosen ?? title, systemImage: symbol).labelStyle(.titleAndIcon).lineLimit(1)
        }
        .tint(chosen == nil ? nil : Theme.accent)
        .frame(maxWidth: 190)
        .fixedSize(horizontal: true, vertical: false)
        .help(help)
        .accessibilityLabel(chosen.map { "\(title), \($0)" } ?? title)
    }

    private var app: Binding<String?> {
        Binding(get: { model.viewScope.app?.id }, set: { id in
            guard let id else { model.viewScope.app = nil; return }
            model.filterEverything(byApp: id, name: apps.first { $0.id == id }?.name ?? id)
        })
    }

    private var country: Binding<String?> {
        Binding(get: { model.viewScope.country?.code }, set: { code in
            guard let code else { model.viewScope.country = nil; return }
            model.filterEverything(byCountry: code, name: countries.first { $0.code == code }?.name)
        })
    }
}
