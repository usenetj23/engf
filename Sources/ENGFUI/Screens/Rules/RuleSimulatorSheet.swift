import SwiftUI
import ENGFCore

struct RuleSimulatorSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var candidate: AppCandidate?
    @State private var showPicker = false
    @State private var server = ""
    @State private var port = ""
    @State private var transport = TransportProtocol.tcp
    @State private var direction = TrafficDirection.outgoing
    @State private var interface = NetworkInterface.Kind.wifi

    @State private var engine: RuleEngine?
    @State private var simulation: RuleSimulation?

    private var portNumber: UInt16? { UInt16(port.trimmingCharacters(in: .whitespaces)) }

    private struct Inputs: Equatable {
        var candidate: AppCandidate?
        var server: String
        var port: String
        var transport: TransportProtocol
        var direction: TrafficDirection
        var interface: NetworkInterface.Kind
    }

    private var inputs: Inputs {
        Inputs(candidate: candidate, server: server, port: port, transport: transport, direction: direction, interface: interface)
    }

    private func makeEngine() -> RuleEngine {
        let configuration = model.engineConfiguration.inForce(vpnCarriesTraffic: !model.isNoVPNProfileInForce)
        return (model.evaluator as? CachedRuleEvaluator)?.engine(for: configuration) ?? RuleEngine(configuration)
    }

    private func simulate() {
        guard let candidate, let portNumber else { simulation = nil; return }
        let (host, ip) = RuleSimulation.server(from: server)
        guard host != nil || ip != nil else { simulation = nil; return }
        let current = engine ?? makeEngine()
        engine = current
        let app = candidate.path.map { AppCatalog.resolver.identity(executablePath: $0) }
            ?? AppIdentity(name: candidate.name, bundleID: candidate.bundleID, path: "", signing: CodeSigning(kind: .unsigned))
        var request = ConnectionRequest(app: app, host: host, ip: ip, port: portNumber, transport: transport, direction: direction,
                                        interface: NetworkInterface(name: interface == .ethernet ? "en5" : interface == .vpn ? "utun4" : "en0", kind: interface),
                                        localPort: direction == .incoming ? portNumber : nil)
        request.aliases = model.recordedAliases(of: host)
        simulation = RuleSimulation.run(request, engine: current, now: model.clock())
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(tr("Test a Connection")).font(.title2.weight(.semibold))
            Form {
                LabeledContent(tr("Application")) {
                    Button { showPicker = true } label: { Text(candidate?.name ?? tr("Choose…")) }
                        .popover(isPresented: $showPicker, arrowEdge: .bottom) {
                            AppPickerPopover { picked in candidate = picked; showPicker = false }.environment(model)
                        }
                }
                TextField(tr("Server"), text: $server, prompt: Text(tr("example.com or 93.184.216.34")))
                TextField(tr("Port"), text: $port, prompt: Text(tr("443")))
                Picker(tr("Protocol"), selection: $transport) {
                    ForEach(TransportProtocol.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                Picker(tr("Direction"), selection: $direction) {
                    ForEach(TrafficDirection.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                Picker(tr("Interface"), selection: $interface) {
                    ForEach(InterfaceActivity.kinds, id: \.self) { Text(InterfaceActivity.name($0)).tag($0) }
                }
            }
            .formStyle(.grouped)
            result
            HStack {
                Spacer()
                Button(tr("Done")) { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(Theme.Spacing.l)
        .sheetFrame(width: Theme.Sheet.medium)
        .onChange(of: inputs) { simulate() }
    }

    @ViewBuilder private var result: some View {
        if let simulation {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                Label(simulation.verdict.action.title, systemImage: symbol(simulation.verdict.action))
                    .font(.headline).foregroundStyle(tint(simulation.verdict.action))
                Text(Verdict.shownReason(simulation.verdict.reason)).font(.callout).fixedSize(horizontal: false, vertical: true)
                if let id = simulation.verdict.matchedRuleID {
                    Button(tr("Show Rule")) { dismiss(); model.showRule(id) }.buttonStyle(.link)
                }
                if simulation.matching.count > 1 {
                    Text(tr("Every rule that matches")).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    List(simulation.matching) { rule in
                        Text(RuleSentence.make(rule, appGroups: model.appGroups, routeText: model.routeText, serverText: model.serverText)).font(.callout)
                    }
                    .frame(minHeight: 80)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            Text(tr("Choose an application, a server and a port.")).foregroundStyle(.secondary)
        }
    }

    private func symbol(_ action: RuleAction) -> String {
        switch action {
        case .allow: "checkmark.circle"
        case .deny: "xmark.octagon"
        case .ask: "questionmark.circle"
        case .pass: "arrow.right.circle"
        }
    }

    private func tint(_ action: RuleAction) -> Color { action == .allow ? Theme.attention : action == .deny ? Theme.denied : .secondary }
}
