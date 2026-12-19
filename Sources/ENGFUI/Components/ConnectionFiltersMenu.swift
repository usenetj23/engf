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
            choice("Rule", filter.decision, MonitorDecision.allCases, title: \.title)
            choice("State", filter.state, MonitorFilter.State.allCases.filter { isMonitor || $0 != .listen }, title: \.title)
            Section("Activity") { Toggle("Live Only", isOn: filter.liveOnly) }
            Section("Show") {
                if isMonitor { Toggle("Hide Listening", isOn: model.setting(\.monitorHidesListening)) }
                Toggle("Hide Loopback", isOn: model.setting(\.monitorHidesLoopback))
                Toggle("Look Up Host Names", isOn: model.setting(\.resolveHostNames))
            }
            choice("Network", filter.scope, MonitorFilter.Scope.allCases, title: \.title) {
                Toggle("Hide Network Extensions", isOn: filter.hidesNetworkExtensions)
            }
            choice("Run by", filter.runBy, MonitorFilter.RunBy.allCases, title: \.title)
            choice("Direction", filter.direction, MonitorFilter.Direction.allCases, title: \.title)
            Section("Protocol") {
                ForEach(TransportProtocol.allCases, id: \.self) { transport in
                    Toggle(transport.title, isOn: filter.transports.contains(transport))
                }
            }
            if isMonitor {
                Button("Add Filter…", systemImage: "plus.circle") { model.monitorConditionEditor = MonitorCondition() }
            }
            Divider()
            Button("Reset Filters") { model.monitorFilter = MonitorFilter() }.disabled(!isActive)
        } label: {
            Label("Filters", systemImage: isActive ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
        }
        .help(isActive ? "Filter connections: \(FilterSummary.text(model.monitorFilter))" : "Filter connections")
        .accessibilityLabel(isActive ? "Filters, active" : "Filters")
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
