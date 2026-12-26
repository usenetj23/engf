import ENGFCore
import SwiftUI

struct RuleRoutingFields: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: RuleDraft

    var body: some View {
        Section {
            Picker("Route via", selection: $draft.routeKind) {
                Text("Default").tag(RuleDraft.RouteKind.none)
                Text("Interface").tag(RuleDraft.RouteKind.interface)
                Text("Known network").tag(RuleDraft.RouteKind.network)
                if model.routeViaVPN || draft.routeKind == .vpn { Text("VPN").tag(RuleDraft.RouteKind.vpn) }
                Text("SOCKS5 proxy").tag(RuleDraft.RouteKind.socks5)
                Text("HTTP proxy").tag(RuleDraft.RouteKind.httpConnect)
                Text("Another server").tag(RuleDraft.RouteKind.server)
                if draft.routeKind == .unsupported { Text("Newer version").tag(RuleDraft.RouteKind.unsupported) }
            }
            target
            if draft.routeKind != .none {
                Picker("If the route is unavailable", selection: $draft.routeIfUnavailable) {
                    Text("Connect directly").tag(RouteUnavailable.direct)
                    Text("Block").tag(RouteUnavailable.block)
                }
                .pickerStyle(.segmented)
            }
        }
        if draft.routeKind == .interface { Section("Poor link") { fallback } }
        Section {
            Picker("Priority", selection: $draft.serviceClass) {
                Text("Default").tag(ServiceClass?.none)
                ForEach(ServiceClass.allCases, id: \.self) { Text($0.title).tag(ServiceClass?.some($0)) }
            }
        }
    }

    @ViewBuilder private var target: some View {
        switch draft.routeKind {
        case .none, .unsupported: EmptyView()
        case .interface: interfacePicker("Interface", $draft.routeInterface, interfaces)
        case .network:
            Picker("Network of", selection: $draft.routeProfileID) {
                if draft.routeProfileID == nil { Text("Choose…").tag(UUID?.none) }
                ForEach(networks, id: \.id) { Text($0.name).tag(UUID?.some($0.id)) }
            }
        case .vpn:
            Picker("VPN service", selection: $draft.routeVPNService) {
                Text("Any VPN").tag(String?.none)
                ForEach(vpnServices, id: \.id) { Text($0.name).tag(String?.some($0.id)) }
            }
        case .socks5, .httpConnect:
            TextField("Proxy address", text: $draft.proxyHost, prompt: Text("192.168.1.10")).font(.egMono).autocorrectionDisabled()
            TextField("Proxy port", text: $draft.proxyPort, prompt: Text(draft.routeKind == .socks5 ? "1080" : "8080")).tabularNumbers()
        case .server:
            TextField("Server address", text: $draft.serverHost, prompt: Text("192.168.1.10")).font(.egMono).autocorrectionDisabled()
                .help("The address or host name the connection goes to instead. The application still expects the certificate of the server it asked for.")
            TextField("Server port", text: $draft.serverPort, prompt: Text("Same port")).tabularNumbers()
                .help("Empty: the port the application asked for")
        }
    }

    @ViewBuilder private var fallback: some View {
        Toggle("Switch when the link is poor", isOn: $draft.fallbackOn)
            .help("While the gateway of the route's interface answers slowly or not at all, new connections use another interface. Existing connections stay. Off by default.")
        if draft.fallbackOn {
            interfacePicker("Use instead", $draft.fallbackInterface, interfaces.filter { $0.name != draft.routeInterface })
                .help("The interface new connections use while the route's interface is poor.")
            TextField("Latency above (ms)", text: $draft.fallbackLatency, prompt: Text("150")).tabularNumbers()
                .help("Poor when the mean round trip to the gateway over the last 30 seconds is above this. Empty: not judged by latency.")
            TextField("Loss above (percent)", text: $draft.fallbackLoss, prompt: Text("20")).tabularNumbers()
                .help("Poor when more than this share of the gateway probes over the last 30 seconds got no answer. Empty: not judged by loss. The route comes back after 60 seconds of a good link.")
        }
    }

    private func interfacePicker(_ title: String, _ name: Binding<String>, _ choices: [NetworkInterface]) -> some View {
        Picker(title, selection: name) {
            if name.wrappedValue.isEmpty { Text("Choose…").tag("") }
            ForEach(choices, id: \.name) { Text($0.displayName).tag($0.name) }
        }
    }

    private var interfaces: [NetworkInterface] {
        let resolver = InterfaceResolver()
        let here = CaptureSpec.systemInterfaces().map(resolver.interface(named:)).filter { $0.kind != .loopback }
        let chosen = draft.routeInterface
        return chosen.isEmpty || here.contains { $0.name == chosen } ? here : here + [NetworkInterface(name: chosen, kind: .other)]
    }

    private var vpnServices: [(id: String, name: String)] {
        let here = model.vpnServices.map { (id: $0.id, name: $0.name) }
        guard let chosen = draft.routeVPNService, !here.contains(where: { $0.id == chosen }) else { return here }
        return here + [(id: chosen, name: "A VPN not set up on this Mac")]
    }

    private var networks: [(id: UUID, name: String)] {
        let bound = model.profiles.filter { !model.networks(of: $0.id).isEmpty }.sorted { $0.sortOrder < $1.sortOrder }.map { (id: $0.id, name: $0.name) }
        guard let chosen = draft.routeProfileID, !bound.contains(where: { $0.id == chosen }) else { return bound }
        return bound + [(id: chosen, name: model.profiles.first { $0.id == chosen }.map { "\($0.name) (no known network)" } ?? "A deleted profile")]
    }
}
