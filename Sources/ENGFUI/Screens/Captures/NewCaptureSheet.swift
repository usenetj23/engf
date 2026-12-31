import SwiftUI
import ENGFCore

struct NewCaptureSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State var spec: CaptureSpec
    var onStart: (CaptureSpec) -> Void
    @State private var interfaces = CaptureSpec.systemInterfaces()

    private var problem: CaptureSpec.Invalid? {
        do { try spec.validate(); return nil } catch { return error }
    }

    var body: some View {
        Form {
            Section(tr("Capture")) {
                Picker(tr("Interface"), selection: $spec.interface) {
                    Text(tr("All Interfaces")).tag(CaptureSpec.anyInterface)
                    ForEach(interfaces, id: \.self) { Text($0).tag($0) }
                }
                TextField(tr("Maximum duration (seconds)"), value: $spec.seconds, format: .number.grouping(.never))
                TextField(tr("Maximum packets (0 for no limit)"), value: $spec.maxPackets, format: .number.grouping(.never))
                TextField(tr("Bytes per packet (0 for whole)"), value: $spec.snaplen, format: .number.grouping(.never))
            }
            Section(tr("Filter##capture")) {
                field(tr("Transport protocols"), $spec.transports, "tcp, udp, icmp")
                field(tr("Network protocols"), $spec.networks, "ip, ip6, arp")
                field(tr("Hosts and networks"), $spec.hosts, "192.168.1.1, 2001:db8::/32")
                field(tr("Ports"), $spec.ports, "443, 8000-8010")
                field(tr("MAC addresses"), $spec.macs, "e8:2a:ea:44:55:66")
            }
            if let problem {
                Section { Label(shown(problem.message), systemImage: "exclamationmark.triangle").foregroundStyle(Theme.problem) }
            }
        }
        .formStyle(.grouped)
        .sheetFrame(width: Theme.Sheet.medium)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button(tr("Cancel")) { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button(tr("Start")) {
                    dismiss()
                    onStart(spec)
                }
                .disabled(problem != nil)
            }
        }
    }

    private func field(_ title: String, _ value: Binding<CaptureSpec.Field>, _ example: String) -> some View {
        LabeledContent(title) {
            HStack {
                Picker(title, selection: value.negated) {
                    Text(tr("Is")).tag(false)
                    Text(tr("Is Not")).tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                TextField(title, text: value.values, prompt: Text(example))
                    .labelsHidden()
                    .autocorrectionDisabled()
                    .frame(width: 210)
            }
        }
    }
}
