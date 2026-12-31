import SwiftUI
import ENGFCore

struct MonitorConnectionDetail: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel
    let connection: Connection
    var moved: MonitorRow.Moved?
    @State private var chain: [String] = []

    var body: some View {
        let c = connection, opened = moved?.opened ?? connection.connectionCount
        let features = model.features
        Form {
            Section {
                InspectorHeading(caption: c.app.name, name: c.endpoint.displayHost, detail: c.endpoint.host == nil ? nil : c.endpoint.ip,
                                 detailIsSelectable: true) {
                    AppIconTile(app: c.app, size: InspectorSymbol.side)
                }
                decision(c)
                NewRuleAndRelated(newRule: { model.presentNewRuleEditor(for: c) }, showRelated: { model.showInMonitor(c) })
            }
            Section(tr("Matched rule")) { matchedRule(c) }
            RuleConditionsSection(connection: c)
            Section(tr("Connection")) {
                LabeledContent(tr("Remote##side"), value: remote(c)).textSelection(.enabled)
                if let service = ServiceNames.name(of: c.endpoint.host) { LabeledContent(tr("Service"), value: service).textSelection(.enabled) }
                LabeledContent(tr("Port"), value: PortServices.display(c.servicePort, transport: c.endpoint.transport.title))
                LabeledContent(tr("Protocol"), value: c.endpoint.transport.title)
                if let found = c.identifiedProtocol {
                    LabeledContent(tr("Application Protocol"), value: shown(found.title)).textSelection(.enabled)
                }
                LabeledContent(tr("Direction"), value: c.direction.title)
                LabeledContent(tr("Interface"), value: c.interface.displayName)
                if let route = c.route { LabeledContent(tr("Route"), value: shown(route.text)).textSelection(.enabled).help(shown(route.explanation)) }
                LabeledContent(tr("State"), value: c.stateDescription(now: vm.now))
                LabeledContent(tr("Opened"), value: tr("\(opened) times"))
            }
            .tabularNumbers()
            if features.portIntel { portIntelSection(c.servicePort) }
            if features.virusTotal {
                Section("VirusTotal") {
                    ForEach(virusTotalTargets(c), id: \.self) { VirusTotalCard(text: $0, connection: c) }
                }
            }
            if features.popularity, let host = c.endpoint.host, let domain = AppModel.trancoDomain(of: host) {
                Section(tr("Popularity")) { TrancoCard(domain: domain) }
            }
            if features.shodan, ThreatIntelFetcher.isShareable(c.endpoint.ip) {
                Section("Shodan") { ShodanCard(ip: c.endpoint.ip) }
            }
            if features.censys, ThreatIntelFetcher.isShareable(c.endpoint.ip) {
                Section("Censys") { CensysCard(ip: c.endpoint.ip) }
            }
            if features.urlscan, let target = AppModel.urlscanTarget(host: c.endpoint.host, ip: c.endpoint.ip) {
                Section("urlscan.io") { UrlscanCard(target: target) }
            }
            TrafficSection(received: moved?.received ?? c.bytesReceived, sent: moved?.sent ?? c.bytesSent)
            if features.ai || model.aiExplanation(for: c.id) != nil || model.aiBusy(for: c.id) {
                aiCard(c)
            }
            ProgramFlawsSection(app: c.app)
            ProcessSection(app: c.app, pid: c.pid, chain: c.app.ancestors?.map(\.path) ?? chain)
        }
        .formStyle(.grouped)
        .task(id: connection.id) { chain = Self.livingParents(connection) }
    }

    @ViewBuilder private func matchedRule(_ c: Connection) -> some View {
        let matched = model.matchedRule(for: c)
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text(matched.title)
                .font(.callout.weight(.semibold))
                .fixedSize(horizontal: false, vertical: true)
            Text(matched.meta)
                .font(.caption)
                .foregroundStyle(.secondary)
                .tabularNumbers()
            if matched.ruleID == nil, matched.blocklistID == nil, let rule = model.decidingRule(for: c) {
                Text(tr("Not enforced: \(model.ruleSentence(rule))")).font(.caption).fixedSize(horizontal: false, vertical: true)
                Button(tr("Go to Rule")) { model.showRule(rule.id) }.buttonStyle(.link).font(.caption)
            }
            if case .intrusionPrevention = c.verdict.source {
                Button(tr("Show Inspection Settings")) { model.openSettings(section: "Inspection") }
                    .buttonStyle(.link).font(.caption)
                if !model.isExemptFromPrevention(c.app) {
                    Button(tr("Never Drop for \(c.app.name)")) { model.setExemptFromPrevention(true, for: c.app) }
                        .buttonStyle(.link).font(.caption)
                        .help(tr("A Drop rule no longer ends this application's connections; matches are still reported"))
                }
            }
            if let ruleID = matched.ruleID {
                Button(tr("Show Rule")) { model.selectedRuleID = ruleID; model.navigate(to: .rules) }
                    .buttonStyle(.bordered).controlSize(.small)
            } else if let blocklistID = matched.blocklistID {
                Button(tr("Show Blocklist")) { model.selectedBlocklistID = blocklistID; model.navigate(to: .blocklists) }
                    .buttonStyle(.bordered).controlSize(.small)
            }
        }
    }

    private static func livingParents(_ c: Connection) -> [String] {
        guard c.app.ancestors == nil, c.isLive, let pid = c.pid, let started = ProcessChain.startTime(of: pid),
              started <= c.firstSeen.addingTimeInterval(AppModel.startTimeSlack) else { return [] }
        return ProcessChain.parents(of: pid)
    }

    private func virusTotalTargets(_ c: Connection) -> [String] {
        [c.endpoint.host, c.endpoint.ip].compactMap { $0 }.filter { VirusTotalReport.Target.detect($0) != nil }
            .reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
    }

    @ViewBuilder private func decision(_ c: Connection) -> some View {
        if model.undecidedIDs(among: [c]).contains(c.id) {
            HStack(spacing: Theme.Spacing.s) {
                Button(tr("Allow"), systemImage: "checkmark.circle") { model.decideUndecided(.allow, for: c) }
                Button(tr("Deny"), systemImage: "xmark.circle") { model.decideUndecided(.deny, for: c) }
                Button(tr("Ask"), systemImage: "questionmark.circle") { model.decideUndecided(.ask, for: c) }
            }
        } else {
            Picker(tr("Action"), selection: Binding(
                get: { model.chosenAction(for: c) },
                set: { model.setDecision($0, for: c) })) {
                ForEach([RuleAction.allow, .deny, .ask]) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
        }
    }

    @ViewBuilder private func portIntelSection(_ port: UInt16) -> some View {
        Section(tr("Port at SANS ISC")) {
            if let intel = model.portIntel[port] {
                if let name = intel.serviceName { LabeledContent(tr("Service"), value: name) }
                LabeledContent(tr("Probes on \(intel.date)"), value: Formatting.count(intel.records))
                LabeledContent(tr("From sources"), value: Formatting.count(intel.sources))
                LabeledContent(tr("Addresses probed"), value: Formatting.count(intel.targets))
                LabeledContent(tr("Source")) { Link(tr("SANS Internet Storm Center"), destination: URL(string: "https://isc.sans.edu")!) }
                LabeledContent(tr("Licence")) {
                    Link(tr("CC BY-NC-SA 4.0"), destination: URL(string: "https://creativecommons.org/licenses/by-nc-sa/4.0/")!)
                }
            } else if model.portIntelBusy.contains(port) {
                ProgressView().controlSize(.small)
            } else {
                Button(model.portIntelFailed.contains(port) ? tr("Try Again") : tr("Look Up Port \(String(port))"), systemImage: "magnifyingglass") {
                    model.lookUpPort(port)
                }
            }
        }
        .tabularNumbers()
    }

    private func remote(_ c: Connection) -> String {
        let ip = c.endpoint.ip
        guard model.settings.showLocations, let geo = c.endpoint.geo else { return ip }
        let place = geo.isLocal ? tr("Local network") : geo.placeName
        return "\(ip) (\(place))"
    }

    @ViewBuilder private func aiCard(_ c: Connection) -> some View {
        Section(tr("AI Explanation")) {
            if model.aiBusy(for: c.id) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text(tr("Asking the model…")).font(.caption).foregroundStyle(.secondary)
                }
            } else if let text = model.aiExplanation(for: c.id) {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
                    if let rec = model.aiRecommendation(for: c.id) {
                        aiRecommendation(rec, for: c)
                    }
                    Button(tr("Ask again")) { model.clearAIExplanation(for: c.id); model.askAIAbout(connection: c, id: c.id) }
                        .controlSize(.small)
                }
            } else if model.aiConfigured {
                Button(tr("Explain this connection"), systemImage: "sparkles") { model.askAIAbout(connection: c, id: c.id) }
                    .controlSize(.small)
            }
        }
    }

    @ViewBuilder private func aiRecommendation(_ rec: AIRecommendation, for c: Connection) -> some View {
        AIRecommendationRow(rec: rec, connection: c)
    }
}
