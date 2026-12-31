import SwiftUI
import ENGFCore

struct CaptureRulesView: View {
    @Environment(AppModel.self) private var model
    let analysis: CaptureAnalysis
    @State private var importing = false
    @State private var problem: String?

    private var center: CaptureCenter { model.captures }

    var body: some View {
        List {
            Section(tr("Matches in this capture")) {
                if analysis.rules == nil {
                    Text(tr("No rules are switched on.")).foregroundStyle(.secondary)
                } else if analysis.ruleMatches.isEmpty {
                    Text(tr("No rule matched in the packets checked.")).foregroundStyle(.secondary)
                }
                ForEach(analysis.ruleMatches) { Text(shown($0.line)).textSelection(.enabled) }
                if analysis.report.truncated, analysis.rules != nil {
                    Text(tr("Only the first \(PcapSignals.maxPacketCount) packets were checked."))
                }
            }
            Section(tr("Ready rules")) {
                HStack {
                    Button(tr("Switch All On")) { center.setBuiltInRules(Set(PacketRuleCatalog.all.map(\.sid))) }
                        .help(tr("Check captures against every ready rule"))
                    Button(tr("Switch All Off")) { center.setBuiltInRules([]) }
                        .help(tr("Stop using the ready rules"))
                }
                ForEach(PacketRuleCatalog.groups, id: \.self) { group in
                    DisclosureGroup(shown(group)) {
                        ForEach(PacketRuleCatalog.all.filter { $0.group == group }) { entry in
                            Toggle(shown(entry.name), isOn: Binding(
                                get: { center.builtInRules.contains(entry.sid) },
                                set: { on in
                                    var sids = center.builtInRules
                                    if on { sids.insert(entry.sid) } else { sids.remove(entry.sid) }
                                    center.setBuiltInRules(sids)
                                }))
                                .help(entry.line)
                        }
                    }
                }
            }
            Section(tr("Your rules file")) {
                if let set = analysis.rules {
                    LabeledContent(tr("Rules in use"), value: Formatting.count(set.rules.count))
                    let partial = set.rules.filter(\.checksFlowPartlyInCaptures).count
                    if partial > 0 { LabeledContent(tr("Checked without their flow option"), value: Formatting.count(partial)) }
                    if !set.skipped.isEmpty {
                        DisclosureGroup(tr("Not supported: \(set.skipped.count)")) {
                            ForEach(set.skipped.prefix(200), id: \.self) {
                                Text(tr("Line \(String($0.line)): \(shown($0.reason))")).textSelection(.enabled)
                            }
                        }
                    }
                }
                if let problem { Text(problem).foregroundStyle(Theme.problem) }
                HStack {
                    Button(tr("Import Suricata or Snort Rules…")) { importing = true }
                        .help(tr("Choose rule files; they replace the file imported before"))
                    if center.hasRules {
                        Button(tr("Remove Imported Rules")) { center.removeRules() }
                            .help(tr("Forget the imported rules file"))
                    }
                }
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data], allowsMultipleSelection: true) { result in
            guard let urls = try? result.get() else { return }
            do {
                try center.importRules(urls)
                problem = nil
            } catch let error as CaptureCenter.Failure {
                problem = error.message
            } catch {
                problem = error.localizedDescription
            }
        }
    }
}
