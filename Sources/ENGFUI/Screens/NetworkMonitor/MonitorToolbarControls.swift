import SwiftUI
import ENGFCore

struct MonitorGroupingPicker: View {
    @Environment(AppModel.self) private var model

    private var choices: [ConnectionGrouping] {
        model.settings.showLocations ? ConnectionGrouping.allCases : ConnectionGrouping.allCases.filter { $0 != .countries }
    }

    var body: some View {
        Picker(tr("Group by"), selection: Bindable(model).monitorGrouping) {
            ForEach(choices) { grouping in Text(grouping.title).tag(grouping) }
        }
        .pickerStyle(.menu)
        .help(tr("Group connections by"))
        .accessibilityLabel(tr("Group by"))
    }
}

struct MonitorModeMenu: View {
    @Environment(AppModel.self) private var model

    private var mode: Binding<OperatingMode> {
        Binding { model.mode } set: { model.setMode($0, by: .user) }
    }

    var body: some View {
        Menu {
            Picker(tr("Operating Mode"), selection: mode) {
                ForEach(OperatingMode.allCases) { choice in Label(choice.longTitle, systemImage: choice.symbolName).tag(choice) }
            }
            .pickerStyle(.inline)
            .labelsHidden()
            Divider()
            Toggle(isOn: Binding(get: { model.monitorOnly }, set: { model.setMonitorOnly($0, by: .user) })) {
                Label(tr("Monitoring Only"), systemImage: "eye")
            }
        } label: {
            Label(model.monitorOnly ? tr("Monitoring Only") : model.mode.longTitle, systemImage: model.monitorOnly ? "eye" : model.mode.symbolName)
                .labelStyle(.titleAndIcon)
        }
        .help(model.monitorOnly ? tr("Nothing is blocked") : model.mode.summary)
        .accessibilityLabel(model.monitorOnly ? tr("Monitoring only") : tr("Operating mode: \(model.mode.longTitle)"))
    }
}

struct MonitorFocusBanner: View {
    let text: String
    let reset: String
    let onReset: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.m) {
            Image(systemName: "binoculars")
                .foregroundStyle(Theme.accent)
                .accessibilityHidden(true)
            Text(text)
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button(reset, action: onReset)
        }
        .padding(.horizontal, Theme.Spacing.screen)
        .padding(.vertical, Theme.Spacing.s)
        .background(Theme.accent.opacity(0.10), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .padding(.horizontal, Theme.Spacing.screen)
        .padding(.bottom, Theme.Spacing.s)
    }
}
