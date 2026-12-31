import SwiftUI
import ENGFCore

struct SyslogTransportRows: View {
    @Environment(AppModel.self) private var model
    @State private var pinDraft: String?
    @FocusState private var isEditingPin: Bool

    var body: some View {
        Picker(tr("Syslog transport"), selection: model.setting(\.syslogTransport)) {
            ForEach(SyslogTransport.allCases, id: \.self) { Text($0.title).tag($0) }
        }
        .pickerStyle(.segmented)
        .infoHelp(tr("UDP, TCP or TLS to the syslog server. UDP is unencrypted and not checked. TLS verifies the server certificate."),
                  more: tr("UDP sends one datagram per finding, unencrypted, without a check that it arrived. TCP keeps a connection and queues findings while it is down, still unencrypted. TLS also encrypts and verifies the server certificate against the certificates this Mac trusts. TCP and TLS frame each message with its length (RFC 6587), TLS uses port 6514 unless you write another (RFC 5425)."))
        if model.settings.syslogTransport == .tls {
            TextField(tr("Pinned certificate"), text: Binding(get: { pinDraft ?? model.settings.syslogPinnedSHA256 }, set: { pinDraft = $0 }),
                      prompt: Text(tr("SHA-256 of the server certificate, optional")))
                .focused($isEditingPin)
                .onSubmit(commitPin)
                .onChange(of: isEditingPin) { if !isEditingPin { commitPin() } }
                .onDisappear(perform: commitPin)
                .foregroundStyle(isPinValid ? Color.primary : Theme.attention)
                .infoHelp(tr("For a server with a self signed certificate: the SHA-256 fingerprint of its certificate, in hex. Empty uses the system trust store."),
                          more: tr("For a server whose certificate this Mac does not trust, such as a self signed one: write the SHA-256 fingerprint of its certificate in hex, with or without colons. The connection is then accepted only when the server presents exactly that certificate; the name and the system trust store are not checked in that case. Empty verifies the server against the certificates this Mac trusts. There is no way to accept any certificate."))
        }
        if model.settings.syslogTransport.isConnection, !model.settings.syslogTarget.isEmpty {
            LabeledContent(tr("Syslog connection")) {
                Text(model.syslogTarget == nil ? tr("Not sending, check the server and the fingerprint") : model.syslogStatus.summary)
                    .foregroundStyle(color)
                    .textSelection(.enabled)
            }
            .help(tr("The state of the connection to the syslog server, the findings waiting to be sent (at most 1000, the oldest are dropped first) and the last error."))
        }
    }

    private var isPinValid: Bool {
        let text = (pinDraft ?? model.settings.syslogPinnedSHA256).trimmingCharacters(in: .whitespaces)
        return text.isEmpty || SyslogPin.parse(text) != nil
    }

    private var color: Color {
        guard model.syslogTarget != nil else { return Theme.attention }
        switch model.syslogStatus.state {
        case .connected: return Theme.allowed
        case .waiting: return Theme.attention
        case .connecting, .idle: return .secondary
        }
    }

    private func commitPin() {
        guard let draft = pinDraft else { return }
        pinDraft = nil
        model.updateSettingsFromWindow { $0.syslogPinnedSHA256 = draft.trimmingCharacters(in: .whitespaces) }
    }
}
