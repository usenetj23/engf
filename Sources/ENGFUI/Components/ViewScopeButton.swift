import SwiftUI
import ENGFCore

struct ViewScopeButton: View {
    @Environment(AppModel.self) private var model
    @State private var isOpen = false

    var body: some View {
        let scope = model.viewScope
        Button { isOpen = true } label: {
            Label("Filter Everything", systemImage: scope.isActive ? "viewfinder.circle.fill" : "viewfinder.circle")
                .foregroundStyle(scope.isActive ? Theme.accent : .primary)
        }
        .help(scope.isActive ? "Filtered by \(scope.summary). Click to change or clear."
                             : "Filter the Network Monitor, Logs, Map and Traffic by application, country or period")
        .accessibilityLabel(scope.isActive ? "Filter Everything, active" : "Filter Everything")
        .popover(isPresented: $isOpen, arrowEdge: .bottom) {
            ViewScopeForm().environment(model)
        }
    }
}

private struct ViewScopeForm: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let scope = model.viewScope
        let apps = model.scopeApplications()
        let countries = model.scopeCountries()
        Form {
            Picker("Application", selection: appChoice(apps)) {
                Text("Any Application").tag(String?.none)
                Divider()
                ForEach(apps) { Text($0.name).tag(Optional($0.id)) }
                if let chosen = scope.app, !apps.contains(where: { $0.id == chosen.id }) { Text(chosen.name).tag(Optional(chosen.id)) }
            }
            .help("Show only the connections of this application")
            Picker("Country", selection: countryChoice(countries)) {
                Text("Any Country").tag(String?.none)
                Divider()
                ForEach(countries, id: \.code) { Text($0.name).tag(Optional($0.code)) }
                if let chosen = scope.country, !countries.contains(where: { $0.code == chosen.code }) { Text(chosen.name).tag(Optional(chosen.code)) }
            }
            .help("Show only the connections to this country")
            Picker("Period", selection: periodChoice) {
                Text("Any Time").tag(TrafficRange?.none)
                Divider()
                ForEach(ViewScope.periods) { Text($0.title).tag(Optional($0)) }
            }
            .help("Show only what was active within this period")
            HStack {
                Spacer()
                Button("Clear Filter") { model.clearViewScope() }
                    .disabled(!scope.isActive)
                    .help("Show everything again")
            }
        }
        .padding(Theme.Spacing.m)
        .frame(width: 320)
    }

    private func appChoice(_ apps: [AppIdentity]) -> Binding<String?> {
        Binding(get: { model.viewScope.app?.id },
                set: { id in
                    guard let id else { model.viewScope.app = nil; return }
                    model.filterEverything(byApp: id, name: apps.first { $0.id == id }?.name ?? model.viewScope.app?.name ?? id)
                })
    }

    private func countryChoice(_ countries: [ViewScope.Country]) -> Binding<String?> {
        Binding(get: { model.viewScope.country?.code },
                set: { code in
                    guard let code else { model.viewScope.country = nil; return }
                    model.filterEverything(byCountry: code, name: countries.first { $0.code == code }?.name ?? model.viewScope.country?.name)
                })
    }

    private var periodChoice: Binding<TrafficRange?> {
        Binding(get: { model.viewScope.period }, set: { model.viewScope.period = $0 })
    }
}

struct ViewScopeItems: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity?
    let countryCode: String?
    let countryName: String?

    init(app: AppIdentity?, country: GeoLocation?) {
        self.app = app
        let usable = country.flatMap { $0.isLocal || $0.countryCode == "??" ? nil : $0 }
        countryCode = usable?.countryCode
        countryName = usable?.country
    }

    init(app: AppIdentity?, countryCode: String?, countryName: String? = nil) {
        self.app = app
        self.countryCode = countryCode
        self.countryName = countryName
    }

    var body: some View {
        if let app {
            Button("Filter Everything by This App", systemImage: "viewfinder.circle") { model.filterEverything(byApp: app) }
        }
        if let countryCode {
            Button("Filter Everything by This Country", systemImage: "viewfinder.circle") {
                model.filterEverything(byCountry: countryCode, name: countryName)
            }
        }
    }
}
