import SwiftUI
import ENGFCore

struct CaptureAccessSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.captureAccess {
            Section("Packet Capture Access") {
                Toggle("Control packet capture", isOn: isOn)
                    .infoHelp("Decide which programs may read raw network traffic through the capture devices. Uses eNGF's Endpoint Security extension, which is removed once nothing uses it.", more: "Programs such as Wireshark and tcpdump read raw network traffic through the capture devices (/dev/bpf). eNGF's Endpoint Security extension sees each program that opens one and allows or denies it at once. macOS asks you to allow the extension, and the extension needs Full Disk Access, which Endpoint Security requires of every client. Off removes the extension, unless another feature of eNGF still uses it; macOS asks for an administrator password.")
                if model.settings.captureAccessMode != .off {
                    Picker("Programs that open capture devices", selection: model.setting(\.captureAccessMode)) {
                        ForEach([CaptureAccessMode.monitor, .enforce]) { Text($0.title).tag($0) }
                    }
                    .infoHelp("Monitor Only lets every program through and reports the unknown ones. Enforce denies programs that no rule, eNGF itself or Apple's own software allows.", more: "Start with Monitor Only, read the notices, allow the programs you use, then switch to Enforce. A denied program cannot capture.")
                    EndpointStatusRows(capability: \.capture)
                    CaptureAccessPrograms(list: .capture, processes: model.captureAccessEvents.map(\.process))
                } else if model.captureAccessState != .off, !model.usesEndpointExtension {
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
}

struct CaptureAccessStatusText: View {
    @Environment(AppModel.self) private var model
    var capability: KeyPath<EndpointCapabilities, EndpointClientState?>?

    var body: some View {
        let state = capability.map(model.endpointState(of:)) ?? model.captureAccessState
        Text(state.text).foregroundStyle(state.isActive ? Theme.allowed : state == .off ? .secondary : Theme.attention)
    }
}

struct CaptureAccessPrograms: View {
    @Environment(AppModel.self) private var model
    let list: CaptureRuleList
    let processes: [CaptureProcess]
    @State private var refusal: String?

    var body: some View {
        let ruled = model.settings[keyPath: list.settings]
        let unruled = reported.filter { process in !ruled.contains { $0.matches(process) } }
        ForEach(unruled, id: \.self) { process in
            LabeledContent(URL(fileURLWithPath: process.path).lastPathComponent) {
                Button("Allow") { refusal = model.setCaptureAccessRule(for: process, allow: true, in: list) }
                Button("Deny") { refusal = model.setCaptureAccessRule(for: process, allow: false, in: list) }
            }
            .help(process.path)
        }
        .alert("No rule was added", isPresented: Binding(get: { refusal != nil }, set: { if !$0 { refusal = nil } })) {
            Button("OK") { refusal = nil }
        } message: {
            Text(refusal ?? "")
        }
        ForEach(ruled) { rule in
            LabeledContent(rule.programTitle) {
                if model.isCaptureAccessRuleApplied(rule, in: list) {
                    Text(rule.allow ? "Allowed" : "Denied").foregroundStyle(rule.allow ? Theme.allowed : Theme.denied)
                } else {
                    Text("Not applied").foregroundStyle(.secondary)
                }
                Button("Remove") { model.removeCaptureAccessRule(rule.id, in: list) }
            }
        }
    }

    private var reported: [CaptureProcess] {
        var seen = Set<String>()
        return processes.compactMap {
            var process = $0
            process.pid = nil
            return seen.insert(process.reportKey).inserted ? process : nil
        }
    }
}

extension CaptureProcess {
    var reportKey: String { [signingID ?? "", teamID ?? "", path].joined(separator: "|") }
}
