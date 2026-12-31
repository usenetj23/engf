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
            healthRow(tr("Traffic filter"), destination: .general) {
                HStack(spacing: Theme.Spacing.s) {
                    LiveDot(isLive: model.status.isLive, color: model.status.isFiltering ? Theme.allowed : Theme.attention, pulses: false)
                    Text(model.status.text).help(model.filterStatusDetail ?? "")
                }
            }
            ExtensionHealthRow()
            healthRow(tr("DNS protection"), destination: .protection) {
                DNSProtectionStatusText()
            }
            if model.features.captureAccess, model.usesEndpointExtension {
                healthRow(tr("Endpoint Security extension"), destination: .protection) {
                    HStack(spacing: Theme.Spacing.s) {
                        if model.captureAccessLostEvents > 0 {
                            Text(tr("\(model.captureAccessLostEvents) events lost"))
                                .foregroundStyle(Theme.attention)
                        }
                        CaptureAccessStatusText()
                    }
                }
            }
            healthRow(tr("Start at login"), destination: .general) {
                Text(model.loginItemStatus.isOn ? tr("On") : tr("Off")).foregroundStyle(model.loginItemStatus.isOn ? Theme.allowed : .secondary)
            }
            healthRow(tr("Reputation checks"), destination: .intelligence) {
                Text(model.settings.threatIntelProvider == .none ? tr("Off") : model.settings.threatIntelProvider.title).foregroundStyle(.secondary)
            }
            LabeledContent(tr("Security checkup")) {
                HStack(spacing: Theme.Spacing.s) {
                    checkupStatus
                    Button(tr("Show in Audit")) { model.showThisMacInAudit() }
                        .help(tr("Open This Mac in the Security Audit, which reads the settings again"))
                }
            }
            .help(tr("How many macOS settings of this Mac need attention, read when the Security Audit opens. eNGF only reads these settings and never changes them."))
        } header: {
            Text(tr("Protection Health"))
        }
        .settingsAnchor("Protection Health")
    }

    @ViewBuilder private var checkupStatus: some View {
        if let check = model.macCheck {
            let count = check.attentionCount
            Text(count == 0 ? tr("Nothing needs attention") : tr("\(count) settings need attention"))
                .foregroundStyle(count == 0 ? Theme.allowed : Theme.attention)
        } else {
            Text(model.macCheckRunning ? tr("Checking") : tr("Not checked")).foregroundStyle(.secondary)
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
        .help(tr("Open the setting that controls \(title)"))
        .accessibilityHint(tr("Opens the setting that controls \(title)"))
    }
}

struct AttackPatternSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            Toggle(tr("Automatically block confirmed patterns"), isOn: model.setting(\.attackPatternAutoBlockEnabled))
                .infoHelp(tr("Create a temporary Deny rule when a detector confirms a pattern. Off by default: the detectors then only raise alerts."), more: tr("When a detector confirms an attack pattern, eNGF creates a temporary Deny rule for it. With this off, the detectors only raise alerts. Off by default."))
            if model.settings.attackPatternAutoBlockEnabled {
                Stepper(tr("Block for \(model.settings.attackPatternAutoBlockTTLMinutes) min"),
                        value: Binding(get: { model.settings.attackPatternAutoBlockTTLMinutes },
                                       set: { newValue in
                                           let clamped = max(1, min(1440, newValue))
                                           model.updateSettingsFromWindow { $0.attackPatternAutoBlockTTLMinutes = clamped }
                                       }),
                        in: 1...1440, step: 5)
                            .infoHelp(tr("How long an automatic block stays in force, from 1 to 1440 minutes."), more: tr("How long a rule made by automatic blocking stays in force. Allowed values are 1 to 1440 minutes, in steps of 5."))
            }
            Toggle(tr("Learn per-app volume baselines"), isOn: model.setting(\.volumeBaselineEnabled))
                .infoHelp(tr("Learn the normal traffic volume of each application and raise a finding when it goes well above it. On by default."), more: tr("eNGF learns how much traffic each application normally uses and raises a finding when an application goes well above that. On by default."))
            Stepper(tr("Warn at \(model.settings.dataLimitWarningPercent) percent of a daily data limit"),
                    value: Binding(get: { model.settings.dataLimitWarningPercent },
                                   set: { newValue in model.updateSettingsFromWindow { $0.dataLimitWarningPercent = DataLimits.clampedPercent(newValue) } }),
                    in: DataLimits.warningPercents, step: 5)
                .infoHelp(tr("Raise a Data use finding when an application has used this share of the daily data limit set in its inspector. At 100 percent its new connections are blocked until midnight."), more: tr("Applies to applications that have a daily data limit set in their inspector. When one has used this share of its limit, eNGF raises a Data use finding. At 100 percent, its new connections are blocked until midnight."))
        } header: {
            Text(tr("Attack Patterns"))
                .infoHelp(tr("The detectors that watch recorded connections and raise findings"),
                          more: tr("Port scan, connection burst, credential guessing, exfiltration burst and volume deviation. They only raise alerts unless automatic blocking is on."))
        }
        .settingsAnchor("Attack Patterns")
    }
}

private struct ExtensionHealthRow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL

    private static func savedRulesProblem(_ kind: ConfigurationFault.Kind) -> String {
        switch kind {
        case .restoredPrevious: tr("Started with the previous saved rules")
        case .notSaved: tr("Rules in force could not be saved")
        case .keyLate: tr("Saved rules came into force late")
        case .rejected: tr("Last rule change refused, previous rules in force")
        case .rejectedFirst: tr("Rules refused")
        case .onlyEssentials, .unusableSaved, .keyUnavailable: tr("No rules in force")
        case .blocklistsMissing: tr("Blocklists missing in the filter, sent again")
        case .blocklistsUnsaved: tr("Blocklists not saved by the filter")
        case .managedRefused: tr("Managed settings refused")
        }
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 15)) { context in
            LabeledContent(tr("Filter extension")) {
                HStack(spacing: Theme.Spacing.s) {
                    switch model.extensionHealth.state(now: context.date) {
                    case .inSync:
                        Text(tr("Answering, rules in sync")).foregroundStyle(Theme.allowed)
                    case .drifted:
                        if let fault = model.extensionHealth.fault, fault.kind.isRefusal {
                            Text(Self.savedRulesProblem(fault.kind)).foregroundStyle(Theme.attention)
                                .help(shown(fault.summary))
                        } else {
                            Text(tr("Rules differed, sent again")).foregroundStyle(Theme.attention)
                        }
                    case .silent:
                        Text(tr("Not answering")).foregroundStyle(Theme.attention)
                    case .notConnected:
                        Text(tr("Not connected")).foregroundStyle(.secondary)
                    }
                    if let fault = model.extensionHealth.fault, !fault.kind.isRefusal {
                        Text(Self.savedRulesProblem(fault.kind))
                            .foregroundStyle(Theme.attention).help(shown(fault.summary))
                    }
                    if model.extensionHealth.lastSeen != nil {
                        Button(tr("Resync Rules")) { model.resyncFilter?() }
                            .help(tr("Send the rules to the filter extension again"))
                    } else if model.resyncFilter != nil {
                        Button(tr("Open System Settings")) {
                            if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") { openURL(url) }
                        }
                            .help(tr("Open System Settings to approve the filter extension"))
                    }
                }
            }
            .help(tr("Whether the filter extension answers eNGF and holds the same rules. Answering means rules are enforced. Not connected means no extension is running, for example before macOS approval or when the app is not the signed build in /Applications."))
        }
    }
}
