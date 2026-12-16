import SwiftUI
import ENGFCore

struct InspectionSection: View {
    @Environment(AppModel.self) private var model
    private static let shownImported = 500
    @State private var showsAppPicker = false

    private var s: AppSettings { model.settings }

    var body: some View {
        Section {
            Toggle("Identify protocols", isOn: model.setting(\.inspectionEnabled))
                .infoHelp("Read the first bytes of each connection on this Mac to name its protocol. Nothing is decrypted.", more: "eNGF reads the first bytes of each connection on this Mac to name its protocol. Nothing is decrypted. Inspection is off until you switch it on, and the switches below depend on it.")
            Toggle("Block connections whose protocol does not match the port", isOn: model.setting(\.inspectionBlocksMismatch))
                .disabled(!s.inspectionEnabled)
                .infoHelp("End a connection when its first bytes are not what the port is for.", more: "A connection is ended when its first bytes are not what the port is for: TLS on 443, DNS on 53, HTTP on 80, SSH on 22 and the other ports eNGF knows. Without this the mismatch is only reported as a finding. Needs Identify protocols. Some programs use port 443 for their own protocol, so leave it off unless you want it that strict. Off by default.")
            Toggle("Block connections that negotiate weak TLS", isOn: model.setting(\.inspectionBlocksWeakTls))
                .disabled(!s.inspectionEnabled)
                .infoHelp("End a connection when its server agrees on SSL 3.0, TLS 1.0 or 1.1, or a NULL, export or RC4 cipher suite.", more: "eNGF reads the server's cleartext TLS handshake of each connection this Mac opens and sees the version and cipher suite the server agreed on. Nothing is decrypted. Without this a weak choice is only reported as a finding. With it, a connection to a server that agrees on SSL 3.0, TLS 1.0, TLS 1.1, or a cipher suite that encrypts nothing, is export grade or uses RC4 is ended. Old printers, routers and other devices on the local network often still do this. Needs Identify protocols. Off by default.")
            Toggle("Record TLS posture of programs", isOn: model.setting(\.recordsTlsPosture))
                .disabled(!s.inspectionEnabled)
                .infoHelp("Count, per program, the TLS versions, post-quantum key exchange and Encrypted Client Hello offered in the handshake.", more: "Reads the cleartext TLS handshake of each connection on this Mac and counts, per program and day for 30 days, whether it offers TLS 1.0 or 1.1, TLS 1.3, a post-quantum key exchange or Encrypted Client Hello. Nothing is decrypted and no handshake is kept, only the counts. The result is on the TLS card of each application. Needs Identify protocols. Off by default.")
            Toggle("Detect with inspection rules", isOn: model.setting(\.intrusionDetection))
                .disabled(!s.inspectionEnabled)
                .infoHelp("Report connections whose first bytes match a rule", more: "Compares the first bytes of each connection with the detection rules you enable and reports a match. It does not stop the connection. Needs Identify protocols on.")
            Toggle("Drop connections that match a Drop rule", isOn: model.setting(\.intrusionPrevention))
                .disabled(!s.inspectionEnabled || !s.intrusionDetection)
                .infoHelp("End a connection when a rule chosen to drop matches", more: "Ends a connection when a rule that you marked Drop matches it. Rules without a Drop mark only report. Needs inspection and detection on.")
            if s.inspectionEnabled, s.intrusionDetection {
                readyRules
                importedRules
                exemptApps
            }
        } header: {
            Text("Inspection")
        }
        .settingsAnchor("Inspection")
    }

    private var readyRules: some View {
        DisclosureGroup("Ready rules: \(Formatting.count(s.inspectionCatalogRules.count)) on") {
            ForEach(PacketRuleCatalog.all) { entry in
                HStack {
                    Toggle(entry.name, isOn: membership(\.inspectionCatalogRules, entry.sid))
                        .help(entry.line)
                    Spacer()
                    dropToggle(entry.sid).disabled(!s.inspectionCatalogRules.contains(entry.sid))
                }
            }
        }
    }

    @ViewBuilder private var importedRules: some View {
        Toggle("Use the rules imported in Captures", isOn: model.setting(\.inspectionUsesImportedRules))
            .infoHelp("Run the rules imported in Captures on live traffic too. Needs Detect with inspection rules on.", more: "Applies the detection rules that you imported in Captures to live connections as well. Needs Detect with inspection rules on.")
        if s.inspectionUsesImportedRules {
            let rules = model.captures.liveRules
            if rules.isEmpty {
                Text("No imported rules").foregroundStyle(.secondary)
            } else {
                DisclosureGroup("Imported rules: \(Formatting.count(rules.count))") {
                    ForEach(rules.prefix(Self.shownImported)) { rule in
                        HStack {
                            Text("\(rule.message.isEmpty ? "Rule" : rule.message) (sid \(String(rule.sid)))")
                                .lineLimit(1).truncationMode(.middle)
                                .help(rule.line)
                            Spacer()
                            dropToggle(rule.sid)
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder private var exemptApps: some View {
        LabeledContent("Never dropped") {
            Button("Add Application…") { showsAppPicker = true }
                .help("Add an application whose connections a Drop rule never ends")
                .popover(isPresented: $showsAppPicker, arrowEdge: .bottom) {
                    AppPickerPopover { candidate in
                        let ref = candidate.ref()
                        showsAppPicker = false
                        guard !s.inspectionExemptApps.contains(ref) else { return }
                        model.updateSettingsFromWindow { $0.inspectionExemptApps.append(ref) }
                    }
                    .environment(model)
                }
        }
        .infoHelp("Applications whose connections a Drop rule never ends. Their matches are still reported.", more: "A Drop rule that matches a connection of an application listed here does not end it: the match is still reported as a finding. An application identified by its signature counts only with a valid signature of its developer.")
        ForEach(s.inspectionExemptApps, id: \.self) { ref in
            LabeledContent(ref.name) {
                Button("Remove") { model.updateSettingsFromWindow { $0.inspectionExemptApps.removeAll { $0 == ref } } }
                    .help("Drop this application's connections again when a Drop rule matches")
            }
        }
    }

    private func dropToggle(_ sid: Int) -> some View {
        Toggle("Drop", isOn: membership(\.inspectionDropRules, sid))
            .toggleStyle(.checkbox)
            .help("Drop a connection this rule matches while dropping is on")
    }

    private func membership(_ keyPath: WritableKeyPath<AppSettings, Set<Int>>, _ sid: Int) -> Binding<Bool> {
        Binding(get: { model.settings[keyPath: keyPath].contains(sid) },
                set: { on in
                    model.updateSettingsFromWindow { settings in
                        if on { settings[keyPath: keyPath].insert(sid) } else { settings[keyPath: keyPath].remove(sid) }
                    }
                })
    }
}
