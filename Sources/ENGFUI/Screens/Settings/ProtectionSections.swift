import SwiftUI
import ENGFCore

struct ProtectionHealthSection: View {
    @Environment(AppModel.self) private var model
    @AppStorage("settings.tab") private var tab: SettingsTab = .general

    var body: some View {
        healthSection
    }

    private var healthSection: some View {
        Section {
            healthRow("Traffic filter", destination: .general) {
                HStack(spacing: Theme.Spacing.s) {
                    LiveDot(isLive: model.status.isLive, color: model.status.isFiltering ? Theme.allowed : Theme.attention, pulses: false)
                    Text(model.status.text).help(model.filterStatusDetail ?? "")
                }
            }
            ExtensionHealthRow()
            healthRow("DNS protection", destination: .protection) {
                DNSProtectionStatusText()
            }
            if model.features.captureAccess, model.usesEndpointExtension {
                healthRow("Endpoint Security extension", destination: .protection) {
                    HStack(spacing: Theme.Spacing.s) {
                        if model.captureAccessLostEvents > 0 {
                            Text(model.captureAccessLostEvents == 1 ? "1 event lost" : "\(model.captureAccessLostEvents) events lost")
                                .foregroundStyle(Theme.attention)
                        }
                        CaptureAccessStatusText()
                    }
                }
            }
            healthRow("Start at login", destination: .general) {
                Text(model.loginItemStatus.isOn ? "On" : "Off").foregroundStyle(model.loginItemStatus.isOn ? Theme.allowed : .secondary)
            }
            healthRow("Reputation checks", destination: .intelligence) {
                Text(model.settings.threatIntelProvider == .none ? "Off" : model.settings.threatIntelProvider.title).foregroundStyle(.secondary)
            }
            LabeledContent("Security checkup") {
                HStack(spacing: Theme.Spacing.s) {
                    checkupStatus
                    Button("Show in Audit") { model.showThisMacInAudit() }
                        .help("Open This Mac in the Security Audit, which reads the settings again")
                }
            }
            .help("How many macOS settings of this Mac need attention, read when the Security Audit opens. eNGF only reads these settings and never changes them.")
        } header: {
            Text("Protection Health")
        }
        .settingsAnchor("Protection Health")
    }

    @ViewBuilder private var checkupStatus: some View {
        if let check = model.macCheck {
            let count = check.attentionCount
            Text(count == 0 ? "Nothing needs attention" : count == 1 ? "1 setting needs attention" : "\(count) settings need attention")
                .foregroundStyle(count == 0 ? Theme.allowed : Theme.attention)
        } else {
            Text(model.macCheckRunning ? "Checking" : "Not checked").foregroundStyle(.secondary)
        }
    }

    private func healthRow<Trailing: View>(_ title: String,
                                           destination: SettingsTab,
                                           @ViewBuilder trailing: () -> Trailing) -> some View {
        Button {
            tab = destination
        } label: {
            HStack(spacing: Theme.Spacing.s) {
                Text(title)
                Spacer()
                trailing()
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("Open the setting that controls \(title)")
        .accessibilityHint("Opens the setting that controls \(title)")
    }
}

struct AttackPatternSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            Toggle("Automatically block confirmed patterns", isOn: model.setting(\.attackPatternAutoBlockEnabled))
                .infoHelp("Create a temporary Deny rule when a detector confirms a pattern. Off by default: the detectors then only raise alerts.", more: "When a detector confirms an attack pattern, eNGF creates a temporary Deny rule for it. With this off, the detectors only raise alerts. Off by default.")
            if model.settings.attackPatternAutoBlockEnabled {
                Stepper("Block for \(model.settings.attackPatternAutoBlockTTLMinutes) min",
                        value: Binding(get: { model.settings.attackPatternAutoBlockTTLMinutes },
                                       set: { newValue in
                                           let clamped = max(1, min(1440, newValue))
                                           model.updateSettingsFromWindow { $0.attackPatternAutoBlockTTLMinutes = clamped }
                                       }),
                        in: 1...1440, step: 5)
                            .infoHelp("How long an automatic block stays in force, from 1 to 1440 minutes.", more: "How long a rule made by automatic blocking stays in force. Allowed values are 1 to 1440 minutes, in steps of 5.")
            }
            Toggle("Learn per-app volume baselines", isOn: model.setting(\.volumeBaselineEnabled))
                .infoHelp("Learn the normal traffic volume of each application and raise a finding when it goes well above it. On by default.", more: "eNGF learns how much traffic each application normally uses and raises a finding when an application goes well above that. On by default.")
            Stepper("Warn at \(model.settings.dataLimitWarningPercent) percent of a daily data limit",
                    value: Binding(get: { model.settings.dataLimitWarningPercent },
                                   set: { newValue in model.updateSettingsFromWindow { $0.dataLimitWarningPercent = DataLimits.clampedPercent(newValue) } }),
                    in: DataLimits.warningPercents, step: 5)
                .infoHelp("Raise a Data use finding when an application has used this share of the daily data limit set in its inspector. At 100 percent its new connections are blocked until midnight.", more: "Applies to applications that have a daily data limit set in their inspector. When one has used this share of its limit, eNGF raises a Data use finding. At 100 percent, its new connections are blocked until midnight.")
        } header: {
            Text("Attack Patterns")
                .infoHelp("The detectors that watch recorded connections and raise findings",
                          more: "Port scan, connection burst, credential guessing, exfiltration burst and volume deviation. They only raise alerts unless automatic blocking is on.")
        }
        .settingsAnchor("Attack Patterns")
    }
}

private struct ExtensionHealthRow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL

    private static func savedRulesProblem(_ kind: ConfigurationFault.Kind) -> LocalizedStringKey {
        switch kind {
        case .restoredPrevious: "Started with the previous saved rules"
        case .notSaved: "Rules in force could not be saved"
        case .rejected, .unusableSaved: "No saved rules were usable"
        case .blocklistsMissing: "Blocklists missing in the filter, sent again"
        case .blocklistsUnsaved: "Blocklists not saved by the filter"
        case .managedRefused: "Managed settings refused"
        }
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 15)) { context in
            LabeledContent("Filter extension") {
                HStack(spacing: Theme.Spacing.s) {
                    switch model.extensionHealth.state(now: context.date) {
                    case .inSync:
                        Text("Answering, rules in sync").foregroundStyle(Theme.allowed)
                    case .drifted:
                        if let fault = model.extensionHealth.fault, fault.kind == .rejected {
                            Text("Last rule change refused, previous rules in force").foregroundStyle(Theme.attention)
                                .help(fault.summary)
                        } else {
                            Text("Rules differed, sent again").foregroundStyle(Theme.attention)
                        }
                    case .silent:
                        Text("Not answering").foregroundStyle(Theme.attention)
                    case .notConnected:
                        Text("Not connected").foregroundStyle(.secondary)
                    }
                    if let fault = model.extensionHealth.fault, fault.kind != .rejected {
                        Text(Self.savedRulesProblem(fault.kind))
                            .foregroundStyle(Theme.attention).help(fault.summary)
                    }
                    if model.extensionHealth.lastSeen != nil {
                        Button("Resync Rules") { model.resyncFilter?() }
                            .help("Send the rules to the filter extension again")
                    } else if model.resyncFilter != nil {
                        Button("Open System Settings") {
                            if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") { openURL(url) }
                        }
                            .help("Open System Settings to approve the filter extension")
                    }
                }
            }
            .help("Whether the filter extension answers eNGF and holds the same rules. Answering means rules are enforced. Not connected means no extension is running, for example before macOS approval or when the app is not the signed build in /Applications.")
        }
    }
}
