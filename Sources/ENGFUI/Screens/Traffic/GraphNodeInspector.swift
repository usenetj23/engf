import SwiftUI
import ENGFCore

struct GraphNodeInspector: View {
    @Environment(AppModel.self) private var model
    let node: TrafficGraphNode
    let close: () -> Void

    private var connection: Connection? { model.connectionForGraphHost(node.id) }
    private var publicIPs: [String] { node.ips.filter(ThreatIntelFetcher.isShareable) }

    var body: some View {
        let features = model.features
        return Form {
            headerSection
            if let device = node.device { deviceSection(device) } else { destinationSection }
            trafficSection
            applicationsSection
            if !node.isLAN, features.reputation || hasSavedReputation { reputationSection(features) }
            if !node.isLAN, features.popularity, let domain = AppModel.trancoDomain(of: node.id) { Section(tr("Popularity")) { TrancoCard(domain: domain) } }
            if !node.isLAN, features.shodan, let ip = publicIPs.first { Section("Shodan") { ShodanCard(ip: ip) } }
            if !node.isLAN, features.censys, let ip = publicIPs.first { Section("Censys") { CensysCard(ip: ip) } }
            if !node.isLAN, features.urlscan, let target = AppModel.urlscanTarget(host: node.id, ip: publicIPs.first) {
                Section("urlscan.io") { UrlscanCard(target: target) }
            }
            if features.ai || model.aiExplanation(for: node.id) != nil || model.aiBusy(for: node.id), node.device == nil { aiSection }
            if !node.isLAN { actionsSection }
        }
        .formStyle(.grouped)
    }


    private var headerSection: some View {
        Section {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text(node.label).font(.headline).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: Theme.Spacing.xs) {
                        if node.isLAN { TagLabel("LAN", tone: .info) }
                        if node.device == nil { TagLabel(node.categoryLabel, tone: tone(of: node.category)) }
                    }
                }
                Spacer()
                Button(tr("Close"), systemImage: "xmark.circle.fill", action: close)
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless).foregroundStyle(.secondary).help(tr("Close"))
            }
        }
    }

    private var destinationSection: some View {
        Section(tr("Destination")) {
            ForEach(node.ips.prefix(6), id: \.self) { ip in
                LabeledContent(tr("Address")) { Text(ip).font(.egMono).textSelection(.enabled) }
            }
            if node.ips.count > 6 { LabeledContent(tr("More addresses"), value: "\(node.ips.count - 6)") }
            if let location = node.location { LabeledContent(tr("Location"), value: location) }
            if let owner = node.ips.lazy.compactMap({ model.ownerDatabase.owner(ip: $0) }).first {
                LabeledContent(tr("Network"), value: "\(owner.organization) (AS\(owner.number))")
            }
            if let name = node.ips.lazy.compactMap({ model.resolvedHosts[$0] }).first(where: { !$0.isEmpty }), name != node.label {
                LabeledContent(tr("Reverse name"), value: name)
            }
            if let port = connection?.servicePort { LabeledContent(tr("Port"), value: PortServices.display(port)) }
        }
    }

    private func deviceSection(_ device: LanDeviceRow) -> some View {
        Section(tr("Device")) {
            ForEach(device.addresses.prefix(6), id: \.self) { ip in
                LabeledContent(tr("Address")) { Text(ip).font(.egMono).textSelection(.enabled) }
            }
            ForEach([(tr("MAC address"), device.mac), (tr("Vendor"), device.vendor), (tr("Type"), device.kind), (tr("Model"), device.model), (tr("System"), device.os),
                     (tr("Network"), device.network)].filter { !$0.1.isEmpty }, id: \.0) { LabeledContent($0.0, value: $0.1) }
            LabeledContent(tr("Last seen on the network"), value: Formatting.relativeTime(from: device.lastSeen))
            if device.canBeTrusted {
                Button(device.isTrusted ? tr("Untrust") : tr("Trust")) {
                    device.addresses.forEach { if device.isTrusted { model.unblessLANDevice($0) } else { model.blessLANDevice($0) } }
                }
            }
        }
    }

    private var trafficSection: some View {
        Section(tr("Traffic")) {
            LabeledContent(tr("Allowed"), value: Formatting.count(node.allowed))
            LabeledContent(tr("Blocked"), value: Formatting.count(node.denied))
            LabeledContent(tr("Data"), value: Formatting.bytes(node.bytes))
            if let first = node.firstSeen {
                LabeledContent(tr("First seen"), value: Formatting.relativeTime(from: first))
                LabeledContent(tr("Last seen"), value: Formatting.relativeTime(from: node.lastSeen))
            }
        }
        .tabularNumbers()
    }

    private var applicationsSection: some View {
        let perApp = Dictionary(grouping: model.connections.filter { node.device == nil ? $0.endpoint.displayHost == node.id : node.ips.contains($0.endpoint.ip) }, by: \.app.name)
            .map { (name: $0.key, bytes: $0.value.reduce(UInt64(0)) { $0 + $1.bytesSent + $1.bytesReceived }, count: $0.value.count) }
            .sorted { ($1.bytes, $0.name) < ($0.bytes, $1.name) }
        return Section(tr("Applications")) {
            if perApp.isEmpty, node.apps.isEmpty {
                Text(tr("None")).foregroundStyle(.secondary)
            } else if perApp.isEmpty {
                ForEach(node.apps.prefix(8), id: \.self) { Text($0) }
            } else {
                ForEach(perApp.prefix(8), id: \.name) { app in
                    LabeledContent(app.name, value: Formatting.bytes(app.bytes))
                }
            }
        }
        .tabularNumbers()
    }

    private var hasSavedReputation: Bool {
        publicIPs.prefix(3).contains { !model.reputationAnswers(forIP: $0).isEmpty || model.threatVerdict(forIP: $0) != nil }
    }

    @ViewBuilder private func reputationSection(_ features: FeatureAvailability) -> some View {
        Section(tr("Reputation")) {
            ForEach(publicIPs.prefix(3), id: \.self) { ip in
                let answers = model.reputationAnswers(forIP: ip)
                if publicIPs.count > 1 { Text(ip).font(.egMono).foregroundStyle(.secondary) }
                ForEach(answers, id: \.provider) { verdict in
                    LabeledContent(verdict.provider.title) {
                        if verdict.status == .error {
                            Text(shown(verdict.detail)).foregroundStyle(Theme.attention).lineLimit(2)
                        } else {
                            TagLabel("\(VirusTotalVerdict.title(verdict.status))", tone: VirusTotalVerdict.tone(verdict.status))
                        }
                    }
                    if verdict.status != .error { Text(shown(verdict.detail)).font(.caption).foregroundStyle(.secondary) }
                }
                if answers.isEmpty, let cached = model.threatVerdict(forIP: ip) {
                    LabeledContent(cached.provider.title) {
                        TagLabel(VirusTotalVerdict.title(cached.status), tone: VirusTotalVerdict.tone(cached.status))
                    }
                    Text(shown(cached.detail)).font(.caption).foregroundStyle(.secondary)
                }
            }
            if !model.reputationBusy.isDisjoint(with: publicIPs) {
                ProgressView().controlSize(.small)
            } else if features.reputation {
                Button(model.settings.threatIntelAccounts.count > 1 ? tr("Ask All Providers") : tr("Ask Provider"), systemImage: "shield.lefthalf.filled") {
                    publicIPs.prefix(3).forEach { model.checkReputation(ofIP: $0) }
                }
                .disabled(publicIPs.isEmpty)
            }
            if features.virusTotal {
                ForEach(virusTotalTargets, id: \.self) { VirusTotalCard(text: $0, connection: connection) }
            }
        }
    }

    private var virusTotalTargets: [String] {
        ([node.id] + publicIPs.prefix(1)).filter { VirusTotalReport.Target.detect($0) != nil }
            .reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
    }

    private var aiSection: some View {
        Section(tr("AI Explanation")) {
            if model.aiBusy(for: node.id) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text(tr("Asking the model…")).font(.caption).foregroundStyle(.secondary)
                }
            } else if let text = model.aiExplanation(for: node.id), let c = connection {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
                    if let rec = model.aiRecommendation(for: node.id) { AIRecommendationRow(rec: rec, connection: c) }
                    Button(tr("Ask again")) { model.clearAIExplanation(for: node.id); model.askAIAbout(connection: c, id: node.id) }
                        .controlSize(.small)
                }
            } else if let c = connection {
                Button(tr("Explain this connection"), systemImage: "sparkles") { model.askAIAbout(connection: c, id: node.id) }
                    .controlSize(.small)
            }
        }
    }

    private var actionsSection: some View {
        Section {
            if let c = connection {
                ControlGroup {
                    Button(tr("Allow")) { model.setDecision(.allow, for: c) }
                    Button(tr("Ask")) { model.setDecision(.ask, for: c) }
                    Button(tr("Deny")) { model.setDecision(.deny, for: c) }
                }
            } else {
                Button(tr("Block"), systemImage: "minus.circle") { model.blockGraphHost(node.id, ips: node.ips) }
            }
            Button(tr("Show in Monitor"), systemImage: "magnifyingglass") { model.navigate(to: .networkMonitor, search: node.id) }
        }
    }

    private func tone(of category: String) -> TagLabel.Tone {
        switch category {
        case "tracking": .warning
        case "safe": .success
        case "malicious", "suspicious": .danger
        default: .neutral
        }
    }
}
