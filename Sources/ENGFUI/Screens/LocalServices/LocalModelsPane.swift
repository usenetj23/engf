import AppKit
import SwiftUI
import ENGFCore

struct LocalModelsPane: View {
    @Environment(AppModel.self) private var model
    @Binding var selection: LocalModel.ID?
    let isFound: ([String]) -> Bool

    private var rows: [LocalModelReport.Row] {
        (model.localModels?.rows ?? []).filter { isFound([$0.model.name, $0.model.place, $0.model.script ?? ""]) }
    }

    private func amount(_ text: String, isKnown: Bool) -> CellContent {
        .number(text, color: isKnown ? .labelColor : .secondaryLabelColor)
    }

    var body: some View {
        let rows = rows, switches = model.localModelSwitches(rows)
        ListTable(rows, name: "localModels", label: tr("Local models"), columns: [
            OutlineColumn(id: "model", title: tr("Model##AI"), ideal: 96, min: 80, order: KeyPathComparator(\.model.name)) { .text($0.model.name, help: $0.model.name) },
            OutlineColumn(id: "program", title: tr("Program"), ideal: 170, min: 100, order: KeyPathComparator(\.programText)) {
                CellContent(parts: [.text($0.programText)], truncatesMiddle: true, help: $0.model.script ?? $0.model.place)
            },
            OutlineColumn(id: "limit", title: tr("Outgoing"), ideal: 200, min: 70, order: nil) { row in
                guard let state = switches[row.id], state.isOn else { return .text("") }
                return .text(state.shortText, color: state.isHeld ? .labelColor : NSColor(Theme.attention), help: state.isHeld ? state.shortText : row.text(of: state.decision.reason))
            },
            OutlineColumn(id: "sent", title: tr("Sent to the internet"), ideal: 130, min: 90, order: KeyPathComparator(\.sentAmount)) { amount($0.sentText, isKnown: $0.hasInternet) },
            OutlineColumn(id: "received", title: tr("Received from the internet"), ideal: 150, min: 90, order: KeyPathComparator(\.receivedAmount)) { amount($0.receivedText, isKnown: $0.hasInternet) },
            OutlineColumn(id: "blocked", title: tr("Blocked"), ideal: 120, min: 70, order: KeyPathComparator(\.blockedCount)) { amount($0.blockedText, isKnown: $0.model.isExact && $0.blockedCount > 0) },
            OutlineColumn(id: "local", title: tr("Sent to the local network"), ideal: 150, min: 90, order: KeyPathComparator(\.localAmount)) { amount($0.localSentText, isKnown: $0.hasLocal) },
        ], fill: "program", selection: $selection.asSet())
        .overlay {
            if rows.isEmpty { ContentUnavailableView(tr("No Local Models Found"), systemImage: "cpu") }
        }
    }
}

nonisolated private extension LocalModelReport.Row {
    var hasInternet: Bool { model.isExact && (total?.servers ?? 0) > 0 }
    var hasLocal: Bool { model.isExact && (total?.localServers ?? 0) > 0 }
    var sentAmount: UInt64 { total?.sent ?? 0 }
    var receivedAmount: UInt64 { total?.received ?? 0 }
    var localAmount: UInt64 { total?.localSent ?? 0 }
    var blockedCount: Int { total?.blocked ?? 0 }
}

struct LocalModelDetail: View {
    private static let shownServers = 50, shownReachable = 5

    @Environment(AppModel.self) private var model
    let row: LocalModelReport.Row
    let report: LocalModelReport

    var body: some View {
        Form {
            program
            limit
            if row.model.isExact { amounts }
            servers
            clients
            localServers
        }
        .formStyle(.grouped)
    }

    private var program: some View {
        Section(row.model.name) {
            Text(row.model.place).font(.egMonoSmall).textSelection(.enabled)
            if let script = row.model.script {
                LabeledContent(tr("Runs")) { Text(script).font(.egMonoSmall).textSelection(.enabled) }
            }
            if !row.ports.isEmpty {
                LabeledContent(tr("Listening on port"), value: row.ports.map { String($0.number) }.joined(separator: ", "))
                let isOpen = row.ports.contains(where: \.isOpen)
                LabeledContent(tr("Reachable")) {
                    Text(isOpen ? tr("From the network") : tr("This Mac only")).foregroundStyle(isOpen ? Theme.attention : .secondary)
                }
            }
            LabeledContent(tr("Filter"), value: model.status.text)
            LabeledContent(tr("Traffic recorded in"), value: report.recordedText)
            if let since = report.since {
                LabeledContent(tr("Recorded since")) { Text(since, format: .dateTime.day().month().hour().minute()) }
            }
        }
    }

    @ViewBuilder private var limit: some View {
        let state = model.localModelSwitch(of: row)
        let title = row.model.offer == .script ? tr("Block Outgoing Connections of This Script") : tr("Block Outgoing Connections")
        Section(tr("Outgoing Connections")) {
            if state.decision.state == .unavailable {
                LabeledContent(title, value: tr("Not possible"))
                LabeledContent(tr("Reason"), value: row.text(of: state.decision.reason))
            } else {
                Toggle(title, isOn: Binding { state.isOn } set: { model.setLocalModelLimited($0, row) })
                    .disabled(state.decision.state == .ownRule)
                    .help(tr("Make a rule that denies this program every connection to the internet and the local network"))
                if row.model.reach != .started {
                    LabeledContent(tr("Programs it starts"), value: row.model.reach == .unsure ? tr("Not always covered") : tr("Not covered"))
                }
            }
            if state.isOn {
                LabeledContent(tr("State")) {
                    Text(state.shortText).foregroundStyle(state.isHeld ? .primary : Theme.attention)
                }
                if !state.isHeld { LabeledContent(tr("Reason"), value: row.text(of: state.decision.reason)) }
                if state.decision.reason == .stillAllowed, let opening = state.opening {
                    LabeledContent(tr("Rule that comes first")) {
                        if opening.isManaged {
                            Text(model.ruleTitle(opening))
                        } else {
                            Button(model.ruleTitle(opening)) { model.showRule(opening.id) }.buttonStyle(.link)
                        }
                    }
                }
                servers(tr("Still allowed"), state.stillAllowed)
                servers(tr("Still open"), state.stillOpen)
            }
            if let rule = state.rule { Button(state.isOn ? tr("Show Rule") : tr("Show Changed Rule")) { model.showRule(rule.id) } }
        }
    }

    @ViewBuilder private func servers(_ title: String, _ lines: [String]) -> some View {
        if !lines.isEmpty {
            LabeledContent(title) {
                VStack(alignment: .trailing) {
                    Text(lines.prefix(Self.shownReachable).joined(separator: "\n")).textSelection(.enabled)
                    if lines.count > Self.shownReachable { Text(tr("\(lines.count - Self.shownReachable) more")) }
                }
                .foregroundStyle(Theme.attention)
            }
        }
    }

    private var amounts: some View {
        Group {
            Section(tr("Internet, \(report.range.phrase)")) {
                LabeledContent(tr("Sent"), value: row.sentText)
                LabeledContent(tr("Received"), value: row.receivedText)
                if let total = row.total, total.startedSent > 0 || total.startedReceived > 0 {
                    LabeledContent(tr("Sent by programs it started"), value: Formatting.bytes(total.startedSent))
                    LabeledContent(tr("Received by programs it started"), value: Formatting.bytes(total.startedReceived))
                }
            }
            Section(tr("Local network, \(report.range.phrase)")) {
                LabeledContent(tr("Sent"), value: row.localSentText)
                LabeledContent(tr("Received"), value: row.localReceivedText)
            }
            Section(tr("Internet and local network, \(report.range.phrase)")) {
                LabeledContent(tr("Blocked connections"), value: row.blockedText)
            }
        }
    }

    @ViewBuilder private var servers: some View {
        if !row.servers.isEmpty {
            Section(tr("Servers")) {
                ForEach(Array(row.servers.prefix(Self.shownServers).enumerated()), id: \.offset) { _, server in
                    LabeledContent {
                        Text(amount(of: server)).multilineTextAlignment(.trailing)
                    } label: {
                        Text(server.sample.endpoint.displayHost).textSelection(.enabled)
                        Text(kind(of: server))
                    }
                }
                if row.servers.count > Self.shownServers {
                    Text(tr("\(row.servers.count - Self.shownServers) more")).foregroundStyle(.secondary)
                }
            }
        }
    }

    private func amount(of server: LocalModels.Server) -> String {
        guard row.model.isExact else { return LocalModelReport.Row.notTold }
        guard server.isAllowed || server.sent > 0 || server.received > 0 else { return tr("Blocked") }
        return tr("\(Formatting.bytes(server.sent)) sent, \(Formatting.bytes(server.received)) received")
    }

    private func kind(of server: LocalModels.Server) -> String {
        let place = server.isLocal ? tr("Local network") : tr("Internet")
        let app = server.sample.app
        let direction = server.isOutgoing ? place : tr("\(place), incoming")
        return server.role == .started ? tr("\(direction), by \(app.name)") : direction
    }

    @ViewBuilder private var clients: some View {
        if !row.clients.isEmpty {
            Section(tr("Programs Connected to It Since eNGF Started")) {
                ForEach(row.clients) { client in
                    LabeledContent(client.app.name) { Text(client.lastSeen, format: .dateTime.hour().minute()) }
                        .help(client.app.path)
                }
            }
            Section(tr("All Internet Traffic of These Programs, \(report.range.phrase)")) {
                ForEach(row.clients) { client in
                    LabeledContent(client.app.name, value: traffic(of: client)).help(client.app.path)
                }
            }
        }
    }

    @ViewBuilder private var localServers: some View {
        let relays = row.localServers.filter { ($0.total?.servers ?? 0) > 0 }
        if !relays.isEmpty {
            Section(tr("All Internet Traffic of Programs It Connected To Since eNGF Started, \(report.range.phrase)")) {
                ForEach(relays) { server in LabeledContent(server.app.name, value: traffic(of: server)).help(server.app.path) }
            }
        }
    }

    private func traffic(of client: LocalModelReport.Client) -> String {
        guard let total = client.total, total.servers > 0 else { return LocalModelReport.Row.nothing }
        return tr("\(Formatting.bytes(total.sent)) sent, \(Formatting.bytes(total.received)) received")
    }
}

extension LocalModelSwitch {
    var shortText: String {
        switch decision.reason {
        case .none:
            switch reach {
            case .started: tr("Blocked")
            case .unsure: tr("Blocked, not always with programs it starts")
            case .itself: tr("Blocked, without programs it starts")
            }
        case .stillAllowed, .stillOpen: tr("Partly blocked")
        default: tr("Not blocked")
        }
    }
}

extension LocalModelReport.Row {
    func text(of reason: LocalModelLimit.Reason) -> String {
        switch reason {
        case .none: ""
        case .sharedProgram: tr("A rule would hold everything \(programText) runs")
        case .movingScript: tr("The place of the script changes with every version")
        case .noProgram: tr("The program was not found")
        case .noGroup: tr("No rule group is in force")
        case .notFiltering: tr("The filter blocks nothing now")
        case .otherMac: tr("The rule is for another Mac")
        case .sectionOff: tr("The section of the rule is off")
        case .groupOff: tr("The group of the rule is off")
        case .profile: tr("The active profile leaves out the group of the rule")
        case .notApplied: tr("The rule does not apply now")
        case .oldProgram: tr("The program changed after the rule was made")
        case .stillAllowed: tr("Another rule comes first")
        case .stillOpen: tr("Connections from before are still open")
        }
    }
}
