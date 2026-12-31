import ENGFCore
import SwiftUI

struct RuleConnectionFields: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: RuleDraft
    @State private var newObject: NetworkObjectRequest?
    @State private var usesNewObject = false

    var body: some View {
        Section {
            SegmentedChoice(title: tr("Direction"), selection: $draft.direction, options: DirectionMatcher.allCases.map { ($0, $0.title) })
        }
        Section(tr("Server")) {
            Picker(tr("Server"), selection: $draft.serverKind) {
                Text(tr("Any")).tag(RuleDraft.ServerKind.any)
                Text(tr("Domain and its subdomains")).tag(RuleDraft.ServerKind.domain)
                Text(tr("Exact host name")).tag(RuleDraft.ServerKind.host)
                Text(tr("IP address or range")).tag(RuleDraft.ServerKind.address)
                Text(tr("Regular expression")).tag(RuleDraft.ServerKind.regex)
                Text(tr("Object")).tag(RuleDraft.ServerKind.group)
                Text(tr("Network")).tag(RuleDraft.ServerKind.network)
                if draft.serverKind == .unsupported { Text(tr("Newer version")).tag(RuleDraft.ServerKind.unsupported) }
            }
            server
        }
        Section(tr("Port")) {
            SegmentedChoice(title: tr("Port"), selection: $draft.portKind,
                            options: [(.any, tr("Any")), (.single, tr("One")), (.range, tr("Range")), (.group, tr("Group"))])
            port
            SegmentedChoice(title: tr("Protocol"), selection: $draft.transport, options: TransportMatcher.allCases.map { ($0, $0.title) })
        }
        Section(tr("Interface")) {
            SegmentedChoice(title: tr("Interface"), selection: $draft.interfaceKind,
                            options: [(.any, tr("Any")), (.kind, tr("Type")), (.named, tr("Name"))])
            interface
            Picker(tr("Only while"), selection: $draft.whileInterface) {
                Text(tr("Always")).tag(InterfaceActivity?.none)
                ForEach(InterfaceActivity.kinds, id: \.self) { Text(tr("\(InterfaceActivity.name($0)) is active")).tag(InterfaceActivity?.some(.active($0))) }
                ForEach(InterfaceActivity.kinds, id: \.self) { Text(tr("\(InterfaceActivity.name($0)) is not active")).tag(InterfaceActivity?.some(.inactive($0))) }
            }
            Picker(tr("VPN"), selection: $draft.vpn) {
                Text(tr("Not required")).tag(VPNPolicy?.none)
                Text(tr("Only through VPN")).tag(VPNPolicy?.some(.required))
                if draft.canAllow { Text(tr("Allowed without VPN")).tag(VPNPolicy?.some(.exempt)) }
            }
        }
    }

    @ViewBuilder private var server: some View {
        switch draft.serverKind {
        case .any, .unsupported: EmptyView()
        case .network:
            Picker(tr("Addresses"), selection: $draft.networkScope) {
                ForEach(NetworkScope.allCases, id: \.self) { Text($0.title).tag($0) }
            }
        case .group:
            Picker(tr("Object"), selection: $draft.hostGroupID) {
                Text(tr("None")).tag(UUID?.none)
                ForEach(model.hostGroups) { Text(model.serverText(.group($0.id))).tag(Optional($0.id)) }
            }
        case .domain: address(tr("Domain"), "slack.com")
        case .host: address(tr("Host name"), "wss-primary.slack.com")
        case .address: address(tr("Address"), "203.0.113.0/24").help(tr("An IPv4 or IPv6 address, or a range in CIDR form such as 10.0.0.0/8."))
        case .regex: address(tr("Expression"), #".*\.example\.com"#)
        }
    }

    private func address(_ label: String, _ example: String) -> some View {
        HStack {
            TextField(label, text: $draft.serverText, prompt: Text(example)).font(.egMono).autocorrectionDisabled()
            if draft.serverKind != .regex { objectMenu }
        }
    }

    private var objectMenu: some View {
        let entry = draft.objectEntry
        let existing = entry.flatMap(model.networkObject)
        return Menu {
            if let existing {
                Button(tr("Use “\(existing.name)” in This Rule")) { use(existing) }
            } else if let entry {
                Button(tr("Add to Network Objects…")) { ask(entry, using: false) }
                Button(tr("Add and Use in This Rule…")) { ask(entry, using: true) }
            }
        } label: { Image(systemName: "rectangle.3.group") }
            .menuStyle(.borderlessButton).fixedSize().disabled(entry == nil)
            .help(tr("Network Objects")).accessibilityLabel(tr("Network objects"))
            .networkObjectSheet($newObject) { added in if usesNewObject, let object = added.first { use(object) } }
    }

    private func ask(_ entry: String, using: Bool) {
        usesNewObject = using
        newObject = NetworkObjectRequest(drafts: [model.objectDraft(entry)])
    }

    private func use(_ object: HostGroup) {
        draft.hostGroupID = object.id
        draft.serverKind = .group
    }

    @ViewBuilder private var port: some View {
        switch draft.portKind {
        case .any: EmptyView()
        case .single: LabeledContent(tr("Number")) { number(tr("Port"), $draft.portText, "443") }
        case .range:
            LabeledContent(tr("From and to")) {
                HStack {
                    number(tr("From"), $draft.portText, "8000")
                    number(tr("To"), $draft.portEndText, "8100")
                }
            }
        case .group:
            Picker(tr("Port group"), selection: $draft.portGroupID) {
                Text(tr("None")).tag(UUID?.none)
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
        case .any:
            EmptyView()
        case .kind:
            Picker(tr("Type"), selection: $draft.interfaceType) {
                ForEach(NetworkInterface.Kind.allKinds, id: \.self) { kind in Text(kind.displayTitle).tag(kind) }
            }
        case .named:
            HStack {
                TextField(tr("Name"), text: $draft.interfaceName, prompt: Text(verbatim: "en0")).font(.egMono).autocorrectionDisabled()
                Menu(tr("Choose")) {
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
        Section(tr("Server in")) {
            SegmentedChoice(title: tr("Applies to"), selection: $draft.geoKind,
                            options: [(.any, tr("Any country")), (.countries, tr("These countries")), (.except, tr("Every country except"))])
            if draft.geoKind != .any { CountryPicker(selected: draft.geoCodes) { draft.toggleCountry($0) } }
        }
        if draft.action != .deny { Section(tr("This Mac")) { ExitCountryFields(draft: $draft) } }
    }
}
