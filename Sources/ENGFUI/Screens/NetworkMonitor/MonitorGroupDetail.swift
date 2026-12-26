import SwiftUI
import ENGFCore

struct MonitorGroupDetail: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel
    let group: MonitorRow

    private var serverCount: String {
        let servers = "\(group.childCount) \(group.childCount == 1 ? "server" : "servers")"
        return model.settings.showLocations ? "\(servers), \(group.location)" : servers
    }

    var body: some View {
        Form {
            Section {
                InspectorHeading(caption: MonitorRow.groupNoun(group.grouping), name: group.title, detail: serverCount) { picture }
                actions
            }
            Section("Summary") {
                LabeledContent("Rule") { RuleBadge(group.verdict, showsLabel: true) }
                LabeledContent("Servers", value: "\(group.childCount)")
                LabeledContent("Last activity", value: group.isLive ? "now" : Formatting.relativeTime(from: group.lastSeen))
            }
            .tabularNumbers()
            TrafficSection(received: group.received, sent: group.sent)
            if let app = group.app {
                ProgramFlawsSection(app: app)
                ProcessSection(app: app, pid: nil)
            }
        }
        .formStyle(.grouped)
    }

    @ViewBuilder private var actions: some View {
        let showRelated = { model.searchText = group.title }
        if let app = group.app {
            ControlGroup {
                Button("Allow All…") { decide(.allow, for: app) }
                Button("Deny All…") { decide(.deny, for: app) }
            }
            .help("Allow or deny every connection of \(app.name) with one rule")
            NewRuleAndRelated(newRule: { model.presentNewRuleEditor(forApp: app) }, showRelated: showRelated)
        } else if group.countryCode != "??" {
            NewRuleAndRelated(showRelated: showRelated)
        }
    }

    private func decide(_ action: RuleAction, for app: AppIdentity) {
        vm.appDecision = AppDecisionRequest(app: app, action: action)
    }

    @ViewBuilder private var picture: some View {
        switch group.grouping {
        case .flat: EmptyView()
        case .apps:
            if let app = group.app { AppIconTile(app: app, size: InspectorSymbol.side) }
        case .countries:
            if let code = group.countryCode, CountryFlagImage.exists(code, in: model) {
                CountryFlagImage(code: code, width: InspectorSymbol.side).frame(width: InspectorSymbol.side, height: InspectorSymbol.side)
            } else {
                InspectorSymbol(name: "globe")
            }
        case .domains: InspectorSymbol(name: "network")
        case .direction: InspectorSymbol(name: "arrow.up.arrow.down")
        case .network: InspectorSymbol(name: "point.3.connected.trianglepath.dotted")
        case .helper: InspectorSymbol(name: "gearshape.2")
        }
    }
}
