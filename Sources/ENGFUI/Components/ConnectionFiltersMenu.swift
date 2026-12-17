import ENGFCore
import SwiftUI

struct ConnectionFiltersMenu: View {
    @Environment(AppModel.self) private var model
    var isMonitor = false

    var body: some View {
        @Bindable var model = model
        Menu {
            Section("Rule") {
                Picker("Rule", selection: $model.monitorFilter.decision) {
                    ForEach(MonitorDecision.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline).labelsHidden()
            }
            Section("State") {
                Picker("State", selection: $model.monitorFilter.state) {
                    ForEach(MonitorFilter.State.allCases.filter { isMonitor || $0 != .listen }) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline).labelsHidden()
            }
            Section("Activity") {
                Toggle("Live Only", isOn: $model.monitorFilter.liveOnly)
            }
            Section("Show") {
                if isMonitor { Toggle("Hide Listening", isOn: model.setting(\.monitorHidesListening)) }
                Toggle("Hide Loopback", isOn: model.setting(\.monitorHidesLoopback))
                Toggle("Look Up Host Names", isOn: model.setting(\.resolveHostNames))
            }
            Section("Network") {
                Picker("Network", selection: $model.monitorFilter.scope) {
                    ForEach(MonitorFilter.Scope.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline).labelsHidden()
                Toggle("Hide Network Extensions", isOn: $model.monitorFilter.hidesNetworkExtensions)
            }
            Section("Run by") {
                Picker("Run by", selection: $model.monitorFilter.runBy) {
                    ForEach(MonitorFilter.RunBy.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline).labelsHidden()
            }
            Section("Direction") {
                Picker("Direction", selection: $model.monitorFilter.direction) {
                    ForEach(MonitorFilter.Direction.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.inline).labelsHidden()
            }
            Section("Protocol") {
                ForEach(TransportProtocol.allCases, id: \.self) { proto in
                    Toggle(proto.title, isOn: Binding(
                        get: { model.monitorFilter.transports.contains(proto) },
                        set: { if $0 { model.monitorFilter.transports.insert(proto) } else { model.monitorFilter.transports.remove(proto) } }))
                }
            }
            if isMonitor {
                Button("Add Filter…", systemImage: "plus.circle") { model.monitorConditionEditor = MonitorCondition() }
            }
            Divider()
            Button("Reset Filters") { model.monitorFilter = MonitorFilter() }.disabled(!model.monitorFilter.isActive)
        } label: {
            Label("Filters", systemImage: model.monitorFilter.isActive ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
        }
        .help(model.monitorFilter.isActive ? "Filter connections: \(FilterSummary.text(model.monitorFilter))" : "Filter connections")
        .accessibilityLabel(model.monitorFilter.isActive ? "Filters, active" : "Filters")
    }
}
