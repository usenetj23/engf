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
                    Text(model.status.text)
                }
            }
            ExtensionHealthRow()
            healthRow("DNS protection", destination: .protection) {
                DNSProtectionStatusText()
            }
            healthRow("Start at login", destination: .general) {
                Text(model.loginItemStatus.isOn ? "On" : "Off").foregroundStyle(model.loginItemStatus.isOn ? Theme.allowed : .secondary)
            }
            healthRow("Reputation checks", destination: .intelligence) {
                Text(model.settings.threatIntelProvider == .none ? "Off" : model.settings.threatIntelProvider.title).foregroundStyle(.secondary)
            }
            LabeledContent("Security checkup") {
                HStack(spacing: Theme.Spacing.s) {
                    if let report = model.securityCheckupReport {
                        Text("\(report.score)/100 (\(report.grade))")
                            .foregroundStyle(report.score >= 80 ? Theme.allowed : Theme.attention)
                        Text("(\(report.items.count) checks)").font(.caption).foregroundStyle(.secondary)
                    } else {
                        Text(model.checkupRunning ? "Running…" : "Never run").foregroundStyle(.secondary)
                    }
                    Button(model.checkupRunning ? "Running…" : "Run Checkup") { model.runSecurityCheckup() }
                        .help("Check the security settings of this Mac and score them out of 100. It runs system tools such as csrutil and fdesetup on this Mac.")
                        .disabled(model.checkupRunning)
                }
            }
            .help("Scores the security settings of this Mac out of 100 by running system tools on it (such as csrutil, fdesetup, spctl and networksetup). It changes nothing. Never run until you run it.")
        } header: {
            Text("Protection Health")
        }
        .settingsAnchor("Protection Health")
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
            LabeledContent("Detectors") {
                Text("Port scan, connection burst, credential guessing, exfiltration burst, volume deviation")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .help("The attack pattern detectors that watch recorded connections and raise findings. They only alert unless automatic blocking below is on.")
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
        }
        .settingsAnchor("Attack Patterns")
    }
}

private struct ExtensionHealthRow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openURL) private var openURL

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
                        Text(fault.kind == .restoredPrevious ? "Started with the previous saved rules" : "No saved rules were usable")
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
