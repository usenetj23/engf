import ENGFCore
import SwiftUI

struct RuleRoutingFields: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: RuleDraft

    var body: some View {
        Section {
            Picker(tr("Route via"), selection: $draft.routeKind) {
                Text(tr("Default")).tag(RuleDraft.RouteKind.none)
                Text(tr("Interface")).tag(RuleDraft.RouteKind.interface)
                Text(tr("Known network")).tag(RuleDraft.RouteKind.network)
                if model.routeViaVPN || draft.routeKind == .vpn { Text(tr("VPN")).tag(RuleDraft.RouteKind.vpn) }
                Text(tr("SOCKS5 proxy")).tag(RuleDraft.RouteKind.socks5)
                Text(tr("HTTP proxy")).tag(RuleDraft.RouteKind.httpConnect)
                Text(tr("Another server")).tag(RuleDraft.RouteKind.server)
                if draft.routeKind == .unsupported { Text(tr("Newer version")).tag(RuleDraft.RouteKind.unsupported) }
            }
            target
            if draft.routeKind != .none {
                Picker(tr("If the route is unavailable"), selection: $draft.routeIfUnavailable) {
                    Text(tr("Connect directly")).tag(RouteUnavailable.direct)
                    Text(tr("Block")).tag(RouteUnavailable.block)
                }
                .pickerStyle(.segmented)
            }
        }
        if draft.routeKind == .interface { Section(tr("Poor link")) { fallback } }
        Section {
            Picker(tr("Priority"), selection: $draft.serviceClass) {
                Text(tr("Default")).tag(ServiceClass?.none)
                ForEach(ServiceClass.allCases, id: \.self) { Text($0.title).tag(ServiceClass?.some($0)) }
            }
        }
    }

    @ViewBuilder private var target: some View {
        switch draft.routeKind {
        case .none, .unsupported: EmptyView()
        case .interface: interfacePicker(tr("Interface"), $draft.routeInterface, interfaces)
        case .network:
            Picker(tr("Network of"), selection: $draft.routeProfileID) {
                if draft.routeProfileID == nil { Text(tr("Choose…")).tag(UUID?.none) }
                ForEach(networks, id: \.id) { Text($0.name).tag(UUID?.some($0.id)) }
            }
        case .vpn:
            Picker(tr("VPN service"), selection: $draft.routeVPNService) {
                Text(tr("Any VPN")).tag(String?.none)
                ForEach(vpnServices, id: \.id) { Text($0.name).tag(String?.some($0.id)) }
            }
        case .socks5, .httpConnect:
            TextField(tr("Proxy address"), text: $draft.proxyHost, prompt: Text(verbatim: "192.168.1.10")).font(.egMono).autocorrectionDisabled()
            TextField(tr("Proxy port"), text: $draft.proxyPort, prompt: Text(verbatim: draft.routeKind == .socks5 ? "1080" : "8080")).tabularNumbers()
        case .server:
            TextField(tr("Server address"), text: $draft.serverHost, prompt: Text(verbatim: "192.168.1.10")).font(.egMono).autocorrectionDisabled()
                .help(tr("The address or host name the connection goes to instead. The application still expects the certificate of the server it asked for."))
            TextField(tr("Server port"), text: $draft.serverPort, prompt: Text(tr("Same port"))).tabularNumbers()
                .help(tr("Empty: the port the application asked for"))
        }
    }

    @ViewBuilder private var fallback: some View {
        Toggle(tr("Switch when the link is poor"), isOn: $draft.fallbackOn)
            .help(tr("While the gateway of the route's interface answers slowly or not at all, new connections use another interface. Existing connections stay. Off by default."))
        if draft.fallbackOn {
            interfacePicker(tr("Use instead"), $draft.fallbackInterface, interfaces.filter { $0.name != draft.routeInterface })
                .help(tr("The interface new connections use while the route's interface is poor."))
            TextField(tr("Latency above (ms)"), text: $draft.fallbackLatency, prompt: Text(verbatim: "150")).tabularNumbers()
                .help(tr("Poor when the mean round trip to the gateway over the last 30 seconds is above this. Empty: not judged by latency."))
            TextField(tr("Loss above (percent)"), text: $draft.fallbackLoss, prompt: Text(verbatim: "20")).tabularNumbers()
                .help(tr("Poor when more than this share of the gateway probes over the last 30 seconds got no answer. Empty: not judged by loss. The route comes back after 60 seconds of a good link."))
        }
    }

    private func interfacePicker(_ title: String, _ name: Binding<String>, _ choices: [NetworkInterface]) -> some View {
        Picker(title, selection: name) {
            if name.wrappedValue.isEmpty { Text(tr("Choose…")).tag("") }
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
        return here + [(id: chosen, name: tr("A VPN not set up on this Mac"))]
    }

    private var networks: [(id: UUID, name: String)] {
        let bound = model.profiles.filter { !model.networks(of: $0.id).isEmpty }.sorted { $0.sortOrder < $1.sortOrder }.map { (id: $0.id, name: $0.title) }
        guard let chosen = draft.routeProfileID, !bound.contains(where: { $0.id == chosen }) else { return bound }
        return bound + [(id: chosen, name: model.profiles.first { $0.id == chosen }.map { tr("\($0.title) (no known network)") } ?? tr("A deleted profile"))]
    }
}
