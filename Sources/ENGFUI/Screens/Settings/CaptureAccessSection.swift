import SwiftUI
import ENGFCore

struct CaptureAccessSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.captureAccess {
            Section("Packet Capture Access") {
                Toggle("Control packet capture", isOn: isOn)
                    .infoHelp("Decide which programs may read raw network traffic through the capture devices. Turning this on installs eNGF's Endpoint Security extension, turning it off removes it.", more: "Programs such as Wireshark and tcpdump read raw network traffic through the capture devices (/dev/bpf). eNGF's Endpoint Security extension sees each program that opens one and allows or denies it at once. macOS asks you to allow the extension, and the extension needs Full Disk Access, which Endpoint Security requires of every client. Off removes the extension; macOS asks for an administrator password.")
                if model.settings.captureAccessMode != .off {
                    Picker("Programs that open capture devices", selection: model.setting(\.captureAccessMode)) {
                        ForEach([CaptureAccessMode.monitor, .enforce]) { Text($0.title).tag($0) }
                    }
                    .infoHelp("Monitor Only lets every program through and reports the unknown ones. Enforce denies programs that no rule, eNGF itself or Apple's own software allows.", more: "Start with Monitor Only, read the notices, allow the programs you use, then switch to Enforce. A denied program cannot capture.")
                    LabeledContent("Status") { CaptureAccessStatusText() }
                    statusAction
                    CaptureAccessPrograms()
                } else if model.captureAccessState != .off {
                    LabeledContent("Status") { CaptureAccessStatusText() }
                    if model.captureAccessState.offersRemoval {
                        Button("Remove Extension") { model.sendCaptureAccessCommand(.remove) }
                    }
                }
            }
            .settingsAnchor("Packet Capture Access")
        }
    }

    private var isOn: Binding<Bool> {
        Binding(get: { model.settings.captureAccessMode != .off },
                set: { on in model.updateSettingsFromWindow { $0.captureAccessMode = on ? .monitor : .off } })
    }

    @ViewBuilder private var statusAction: some View {
        switch model.captureAccessState {
        case .needsApproval:
            Button("Open Login Items and Extensions") { model.openSystemSettings(.networkExtensions) }
        case .needsFullDiskAccess:
            Button("Open Full Disk Access") { model.openSystemSettings(.fullDiskAccess) }
        case .policyRejected:
            Button("Apply Changes") { model.sendCaptureAccessCommand(.apply) }
        default:
            EmptyView()
        }
    }
}

struct CaptureAccessStatusText: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let state = model.captureAccessState
        Text(state.text).foregroundStyle(state.isActive ? Theme.allowed : state == .off ? .secondary : Theme.attention)
    }
}

private struct CaptureAccessPrograms: View {
    @Environment(AppModel.self) private var model
    @State private var refusal: String?

    var body: some View {
        let ruled = model.settings.captureAccessRules
        let unruled = reported.filter { process in !ruled.contains { $0.matches(process) } }
        ForEach(unruled, id: \.self) { process in
            LabeledContent(URL(fileURLWithPath: process.path).lastPathComponent) {
                Button("Allow") { refusal = model.setCaptureAccessRule(for: process, allow: true) }
                Button("Deny") { refusal = model.setCaptureAccessRule(for: process, allow: false) }
            }
            .help(process.path)
        }
        .alert("No rule was added", isPresented: Binding(get: { refusal != nil }, set: { if !$0 { refusal = nil } })) {
            Button("OK") { refusal = nil }
        } message: {
            Text(refusal ?? "")
        }
        ForEach(model.settings.captureAccessRules) { rule in
            LabeledContent(rule.programTitle) {
                if model.isCaptureAccessRuleApplied(rule) {
                    Text(rule.allow ? "Allowed" : "Denied").foregroundStyle(rule.allow ? Theme.allowed : Theme.denied)
                } else {
                    Text("Not applied").foregroundStyle(.secondary)
                }
                Button("Remove") { model.removeCaptureAccessRule(rule.id) }
            }
        }
    }

    private var reported: [CaptureProcess] {
        var seen = Set<String>()
        return model.captureAccessEvents.compactMap { event in
            var process = event.process
            process.pid = nil
            return seen.insert(process.reportKey).inserted ? process : nil
        }
    }
}

private extension CaptureProcess {
    var reportKey: String { [signingID ?? "", teamID ?? "", path].joined(separator: "|") }
}
