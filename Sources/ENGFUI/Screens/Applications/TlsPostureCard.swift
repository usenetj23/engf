import SwiftUI
import ENGFCore

struct TlsPostureCard: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity

    var body: some View {
        _ = model.tlsPostureRevision
        let summary = model.tlsPosture.summary(for: app.id)
        return Group {
            if summary != nil || model.settings.recordsTlsPosture {
                SectionCard("TLS", symbol: "lock.fill") {
                    if let summary {
                        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                            row("TLS 1.0 and 1.1", offered: summary.offersLegacyTLS, bad: summary.offersLegacyTLS,
                                yes: "Offered", no: "Not offered")
                            row("TLS 1.3", offered: !summary.lacksTLS13, bad: summary.lacksTLS13, yes: "Offered", no: "Not offered")
                            row("Post-quantum key exchange", offered: !summary.lacksPostQuantum, bad: false, yes: "Offered", no: "Not offered")
                            row("Encrypted Client Hello", offered: summary.usesECH, bad: false, yes: "Offered", no: "Not offered")
                            KeyValueRow("Handshakes in 30 days", Formatting.count(summary.counts.hellos))
                        }
                    } else {
                        Text("No TLS handshake seen yet").foregroundStyle(.secondary)
                    }
                }
                .help("What this application offered in the cleartext TLS handshake over the last 30 days. Nothing is decrypted and no handshake is kept, only counts.")
            }
        }
    }

    private func row(_ title: String, offered: Bool, bad: Bool, yes: String, no: String) -> some View {
        KeyValueRow(title) {
            Text(offered ? yes : no).foregroundStyle(bad ? Theme.attention : offered ? .primary : .secondary)
        }
    }
}
