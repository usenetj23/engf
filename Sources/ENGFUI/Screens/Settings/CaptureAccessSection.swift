import SwiftUI
import ENGFCore

struct CaptureAccessSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let present = model.captureAccessExtensionPresent
        Section("Packet Capture Access") {
            Picker("Programs that open capture devices", selection: model.setting(\.captureAccessMode)) {
                ForEach(CaptureAccessMode.allCases) { Text($0.title).tag($0) }
            }
            .disabled(!present)
            .infoHelp("Control which programs may read raw network traffic through the capture devices. Off does nothing, Monitor Only reports programs, Enforce denies the ones you did not allow.", more: "Programs such as Wireshark and tcpdump read raw network traffic through the capture devices (/dev/bpf). Monitor Only lets every program through and reports the unknown ones. Enforce denies programs that no rule, eNGF itself or Apple's own software allows. A denied program cannot capture. Off turns this off completely.")
            if !present {
                LabeledContent("Status") {
                    Text("Needs the Endpoint Security extension, not installed").foregroundStyle(.secondary)
                }
                .help("This needs a second system extension that uses Endpoint Security, with its own Apple entitlement and Full Disk Access. It is not part of this build.")
            }
        }
        .settingsAnchor("Packet Capture Access")
    }
}
