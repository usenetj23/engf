import SwiftUI
import ENGFCore

struct CaptureAccessSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.features.captureAccess {
            Section(tr("Packet Capture Access")) {
                Toggle(tr("Control packet capture"), isOn: isOn)
                    .infoHelp(tr("Decide which programs may read raw network traffic through the capture devices. Uses eNGF's Endpoint Security extension, which is removed once nothing uses it."), more: tr("Programs such as Wireshark and tcpdump read raw network traffic through the capture devices (/dev/bpf). eNGF's Endpoint Security extension sees each program that opens one and allows or denies it at once. macOS asks you to allow the extension, and the extension needs Full Disk Access, which Endpoint Security requires of every client. Off removes the extension, unless another feature of eNGF still uses it; macOS asks for an administrator password."))
                if model.settings.captureAccessMode != .off {
                    Picker(tr("Programs that open capture devices"), selection: model.setting(\.captureAccessMode)) {
                        ForEach([CaptureAccessMode.monitor, .enforce]) { Text($0.title).tag($0) }
                    }
                    .infoHelp(tr("Monitor Only lets every program through and reports the unknown ones. Enforce denies every program except eNGF itself, the system services of macOS and those a rule allows."), more: tr("Start with Monitor Only, read the notices, allow the programs you use, then switch to Enforce. A denied program cannot capture."))
                    EndpointStatusRows(capability: \.capture)
                    CaptureAccessPrograms(list: .capture, processes: model.captureAccessEvents.map(\.process))
                } else if model.captureAccessState != .off, !model.usesEndpointExtension {
                    LabeledContent(tr("Status")) { CaptureAccessStatusText() }
                    if model.captureAccessState.offersRemoval {
                        Button(tr("Remove Extension")) { model.sendCaptureAccessCommand(.remove) }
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
    var readers: [EnvFileReader] = []
    @State private var refusal: String?

    var body: some View {
        let ruled = model.settings[keyPath: list.settings]
        let unruled = reported.filter { process in !ruled.contains { $0.matches(process) } }
        ForEach(unruled, id: \.self) { process in
            LabeledContent(URL(fileURLWithPath: process.path).lastPathComponent) {
                Button(tr("Allow")) { refusal = model.setCaptureAccessRule(for: process, allow: true, in: list) }
                Button(tr("Deny")) { refusal = model.setCaptureAccessRule(for: process, allow: false, in: list) }
            }
            .help(process.path)
        }
        ForEach(readers.filter { !$0.isDecided(by: ruled) }) { reader in
            LabeledContent(reader.title) {
                Button(tr("Allow")) { refusal = model.setCaptureAccessRule(for: reader.process, allow: true, in: list, place: reader.place) }
                Button(tr("Deny")) { refusal = model.setCaptureAccessRule(for: reader.process, allow: false, in: list, place: reader.place) }
            }
            .help("\(reader.process.path)\n\(reader.place)")
        }
        .alert(tr("No rule was added"), isPresented: Binding(get: { refusal != nil }, set: { if !$0 { refusal = nil } })) {
            Button(tr("OK")) { refusal = nil }
        } message: {
            Text(refusal ?? "")
        }
        ForEach(ruled) { rule in
            LabeledContent(rule.programTitle) {
                if model.isCaptureAccessRuleApplied(rule, in: list) {
                    Text(rule.allow ? tr("Allowed##access") : tr("Denied##access")).foregroundStyle(rule.allow ? Theme.allowed : Theme.denied)
                } else {
                    Text(tr("Not applied")).foregroundStyle(.secondary)
                }
                Button(tr("Remove")) { model.removeCaptureAccessRule(rule.id, in: list) }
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
