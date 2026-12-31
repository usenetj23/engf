import ENGFCore
import SwiftUI

struct ConnectionFiltersMenu: View {
    @Environment(AppModel.self) private var model
    var isMonitor = false

    var body: some View {
        @Bindable var model = model
        let filter = $model.monitorFilter
        let isActive = model.monitorFilter.isActive
        Menu {
            choice(tr("Rule"), filter.decision, MonitorDecision.allCases, title: \.title)
            choice(tr("State"), filter.state, MonitorFilter.State.allCases.filter { isMonitor || $0 != .listen }, title: \.title)
            Section(tr("Activity")) { Toggle(tr("Live Only"), isOn: filter.liveOnly) }
            Section(tr("Show")) {
                if isMonitor { Toggle(tr("Hide Listening"), isOn: model.setting(\.monitorHidesListening)) }
                Toggle(tr("Hide Loopback"), isOn: model.setting(\.monitorHidesLoopback))
                Toggle(tr("Look Up Host Names"), isOn: model.setting(\.resolveHostNames))
            }
            choice(tr("Network"), filter.scope, MonitorFilter.Scope.allCases, title: \.title) {
                Toggle(tr("Hide Network Extensions"), isOn: filter.hidesNetworkExtensions)
            }
            choice(tr("Run by"), filter.runBy, MonitorFilter.RunBy.allCases, title: \.title)
            choice(tr("Direction"), filter.direction, MonitorFilter.Direction.allCases, title: \.title)
            Section(tr("Protocol")) {
                ForEach(TransportProtocol.allCases, id: \.self) { transport in
                    Toggle(transport.title, isOn: filter.transports.contains(transport))
                }
            }
            if isMonitor {
                Button(tr("Add Filter…"), systemImage: "plus.circle") { model.monitorConditionEditor = MonitorCondition() }
            }
            Divider()
            Button(tr("Reset Filters")) { model.monitorFilter = MonitorFilter() }.disabled(!isActive)
        } label: {
            Label(tr("Filters"), systemImage: isActive ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
        }
        .help(isActive ? tr("Filter connections: \(FilterSummary.text(model.monitorFilter))") : tr("Filter connections##view"))
        .accessibilityLabel(isActive ? tr("Filters, active") : tr("Filters"))
    }

    private func choice<Value: Hashable & Identifiable, Extra: View>(
        _ title: String, _ selection: Binding<Value>, _ values: [Value], title label: KeyPath<Value, String>,
        @ViewBuilder extra: () -> Extra = { EmptyView() }
    ) -> some View {
        Section(title) {
            Picker(title, selection: selection) {
                ForEach(values) { Text($0[keyPath: label]).tag($0) }
            }
            .pickerStyle(.inline)
            .labelsHidden()
            extra()
        }
    }
}

private extension Binding where Value == Set<TransportProtocol> {
    func contains(_ member: TransportProtocol) -> Binding<Bool> {
        Binding<Bool>(
            get: { wrappedValue.contains(member) },
            set: { isIn in
                if isIn { wrappedValue.insert(member) } else { wrappedValue.remove(member) }
            })
    }
}
