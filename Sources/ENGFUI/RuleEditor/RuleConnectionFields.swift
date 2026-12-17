import ENGFCore
import SwiftUI

struct RuleConnectionFields: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: RuleDraft

    var body: some View {
        Section {
            Picker("Direction", selection: $draft.direction) {
                ForEach(DirectionMatcher.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
        }
        Section("Server") {
            Picker("Server", selection: $draft.serverKind) {
                Text("Any").tag(RuleDraft.ServerKind.any)
                Text("Domain and its subdomains").tag(RuleDraft.ServerKind.domain)
                Text("Exact host name").tag(RuleDraft.ServerKind.host)
                Text("IP address or range").tag(RuleDraft.ServerKind.address)
                Text("Regular expression").tag(RuleDraft.ServerKind.regex)
                Text("Object").tag(RuleDraft.ServerKind.group)
                Text("Network").tag(RuleDraft.ServerKind.network)
                if draft.serverKind == .unsupported { Text("Newer version").tag(RuleDraft.ServerKind.unsupported) }
            }
            server
        }
        Section("Port") {
            Picker("Port", selection: $draft.portKind) {
                Text("Any").tag(RuleDraft.PortKind.any)
                Text("One").tag(RuleDraft.PortKind.single)
                Text("Range").tag(RuleDraft.PortKind.range)
                Text("Group").tag(RuleDraft.PortKind.group)
            }
            .pickerStyle(.segmented)
            port
            Picker("Protocol", selection: $draft.transport) {
                ForEach(TransportMatcher.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
        }
        Section("Interface") {
            Picker("Interface", selection: $draft.interfaceKind) {
                Text("Any").tag(RuleDraft.InterfaceKind.any)
                Text("Type").tag(RuleDraft.InterfaceKind.kind)
                Text("Name").tag(RuleDraft.InterfaceKind.named)
            }
            .pickerStyle(.segmented)
            interface
            Picker("Only while", selection: $draft.whileInterface) {
                Text("Always").tag(InterfaceActivity?.none)
                ForEach(InterfaceActivity.kinds, id: \.self) { Text("\(InterfaceActivity.name($0)) is active").tag(InterfaceActivity?.some(.active($0))) }
                ForEach(InterfaceActivity.kinds, id: \.self) { Text("\(InterfaceActivity.name($0)) is not active").tag(InterfaceActivity?.some(.inactive($0))) }
            }
            Picker("VPN", selection: $draft.vpn) {
                Text("Not required").tag(VPNPolicy?.none)
                Text("Only through VPN").tag(VPNPolicy?.some(.required))
                if draft.canAllow { Text("Allowed without VPN").tag(VPNPolicy?.some(.exempt)) }
            }
        }
    }

    @ViewBuilder private var server: some View {
        switch draft.serverKind {
        case .any, .unsupported: EmptyView()
        case .network:
            Picker("Addresses", selection: $draft.networkScope) {
                ForEach(NetworkScope.allCases, id: \.self) { Text($0.title).tag($0) }
            }
        case .group:
            Picker("Object", selection: $draft.hostGroupID) {
                Text("None").tag(UUID?.none)
                ForEach(model.hostGroups) { Text("\($0.name) (\($0.kind.title.lowercased()))").tag(Optional($0.id)) }
            }
        case .domain: address("Domain", "slack.com")
        case .host: address("Host name", "wss-primary.slack.com")
        case .address: address("Address", "203.0.113.0/24").help("An IPv4 or IPv6 address, or a range in CIDR form such as 10.0.0.0/8.")
        case .regex: address("Expression", #".*\.example\.com"#)
        }
    }

    private func address(_ label: String, _ example: String) -> some View {
        TextField(label, text: $draft.serverText, prompt: Text(example)).font(.egMono).autocorrectionDisabled()
    }

    @ViewBuilder private var port: some View {
        switch draft.portKind {
        case .any: EmptyView()
        case .single: LabeledContent("Number") { number("Port", $draft.portText, "443") }
        case .range:
            LabeledContent("From and to") {
                HStack {
                    number("From", $draft.portText, "8000")
                    number("To", $draft.portEndText, "8100")
                }
            }
        case .group:
            Picker("Port group", selection: $draft.portGroupID) {
                Text("None").tag(UUID?.none)
                ForEach(model.portGroups) { Text($0.name).tag(Optional($0.id)) }
            }
        }
    }

    private func number(_ label: String, _ text: Binding<String>, _ example: String) -> some View {
        TextField(label, text: text, prompt: Text(example)).labelsHidden()
            .multilineTextAlignment(.trailing).frame(width: 84).tabularNumbers()
    }

    @ViewBuilder private var interface: some View {
        switch draft.interfaceKind {
        case .any: EmptyView()
        case .kind:
            Picker("Type", selection: $draft.interfaceType) {
                ForEach(NetworkInterface.Kind.allKinds, id: \.self) { Text($0.displayTitle).tag($0) }
            }
        case .named:
            HStack {
                TextField("Name", text: $draft.interfaceName, prompt: Text("en0")).font(.egMono).autocorrectionDisabled()
                Menu("Choose") {
                    let resolver = InterfaceResolver()
                    ForEach(CaptureSpec.systemInterfaces(), id: \.self) { name in
                        Button(resolver.interface(named: name).displayName) { draft.interfaceName = name }
                    }
                }
                .fixedSize()
            }
        }
    }
}

struct RuleLocationFields: View {
    @Binding var draft: RuleDraft

    var body: some View {
        Section("Server in") {
            Picker("Applies to", selection: $draft.geoKind) {
                Text("Any country").tag(RuleDraft.GeoKind.any)
                Text("These countries").tag(RuleDraft.GeoKind.countries)
                Text("Every country except").tag(RuleDraft.GeoKind.except)
            }
            .pickerStyle(.segmented)
            if draft.geoKind != .any { CountryPicker(selected: draft.geoCodes) { draft.toggleCountry($0) } }
        }
        if draft.action != .deny { Section("This Mac") { ExitCountryFields(draft: $draft) } }
    }
}
