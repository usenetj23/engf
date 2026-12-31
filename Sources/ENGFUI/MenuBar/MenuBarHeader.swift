import SwiftUI
import ENGFCore

struct MenuBarHeader: View {
    @Environment(AppModel.self) private var model

    private static var lockedHelp: String { tr("Settings are locked. Click to unlock them.") }

    var body: some View {
        HStack(spacing: MenuBarMetrics.spacing) {
            modeTile
            filterSwitch
        }
        .frame(height: MenuBarMetrics.header)
    }


    @ViewBuilder private var modeControl: some View {
        if model.isSettingsLocked {
            Button { SettingsUnlock.request(model) } label: { modeLabel }
        } else {
            Menu {
                Picker(tr("Operating mode"), selection: Binding(get: { model.mode }, set: { model.setMode($0, by: .user) })) {
                    ForEach(OperatingMode.allCases) { mode in
                        Label(mode.title, systemImage: mode.symbolName).tag(mode)
                    }
                }
                .pickerStyle(.inline)
            } label: {
                modeLabel
            }
        }
    }

    private var modeTile: some View {
        modeControl
            .panelTileControls()
            .help(model.isSettingsLocked ? Self.lockedHelp : Self.statusDetail(model.status, filterEnabled: model.filterEnabled,
                                                                                   reason: model.filterRulesProblem ?? model.filterStatusDetail) ?? model.mode.summary)
            .accessibilityLabel(tr("Operating mode"))
            .accessibilityValue([title, model.menuBarStatusText, model.filterRulesProblem ?? model.filterStatusDetail].compactMap(\.self).joined(separator: ", "))
    }

    private var modeLabel: some View {
        HStack(spacing: Theme.Spacing.panel) {
            SymbolTile(symbol: symbol, color: tint, size: 28)
            VStack(alignment: .leading, spacing: 0) {
                Text(title).font(.callout.weight(.semibold)).lineLimit(1)
                Text(model.menuBarStatusText).font(.caption).foregroundStyle(.secondary).lineLimit(2, reservesSpace: true)
            }
            if model.isSettingsLocked {
                Spacer(minLength: 0)
                Image(systemName: "lock.fill").font(.caption).foregroundStyle(.secondary).accessibilityLabel(tr("Settings are locked"))
            }
        }
        .panelBackground(height: MenuBarMetrics.header)
    }

    private var title: String {
        guard model.status.isFiltering else { return model.status.shortText }
        return model.monitorOnly ? tr("Monitoring") : model.mode.title
    }

    private var symbol: String {
        switch model.status {
        case .active: model.monitorOnly ? "eye" : model.mode.symbolName
        case .monitoringOnly: "eye"
        case .off: "power"
        case .unavailable: "exclamationmark.triangle"
        }
    }

    private var tint: Color {
        switch model.status {
        case .active: model.monitorOnly ? Theme.attention : model.mode.tint
        case .off: .secondary
        case .monitoringOnly, .unavailable: Theme.attention
        }
    }


    private var filterSwitch: some View {
        Toggle(isOn: Binding(get: { model.filterEnabled }, set: switchFilter)) {
            Image(systemName: "power")
                .font(.system(size: 18, weight: .semibold))
                .frame(width: 34, height: MenuBarMetrics.header - 16)
        }
        .toggleStyle(.button)
        .controlSize(.large)
        .help(model.isSettingsLocked && model.filterEnabled ? Self.lockedHelp
              : model.filterEnabled ? tr("Turn the network filter off") : tr("Turn the network filter on"))
        .accessibilityLabel(tr("Network filter"))
    }

    private func switchFilter(_ on: Bool) {
        if model.isSettingsLocked && !on {
            SettingsUnlock.request(model)
        } else {
            model.setFilterEnabled(on, by: .user)
        }
    }


    private nonisolated static var notFiltering: String {
        tr("Connections are not being filtered. Rules are kept and apply again when you turn the filter back on.")
    }

    nonisolated static func statusDetail(_ status: FilterStatus, filterEnabled: Bool, reason: String?) -> String? {
        let meaning: String?
        switch status {
        case .unavailable: meaning = tr("eNGF can’t filter connections right now. Your rules are saved and apply once the filter is available.")
        case .monitoringOnly: meaning = tr("Connections are observed and logged, but none are blocked or asked about.")
        case .off: meaning = notFiltering
        case .active: meaning = filterEnabled ? nil : notFiltering
        }
        guard let reason = reason.map({ shown($0) }) else { return meaning }
        let sentence = reason.hasSuffix(".") || reason.hasSuffix("。") ? reason : "\(reason)."
        guard let meaning else { return sentence }
        return "\(sentence) \(meaning)"
    }
}
