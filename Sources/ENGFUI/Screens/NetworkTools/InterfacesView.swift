import SwiftUI
import ENGFCore

struct InterfacesView: View {
    @State private var interfaces: [InterfaceInfo]
    @State private var hasRead: Bool
    @State private var showsSystem = false
    private let readsSystem: Bool

    init() { _interfaces = State(initialValue: []); _hasRead = State(initialValue: false); readsSystem = true }

    init(showing interfaces: [InterfaceInfo]) {
        _interfaces = State(initialValue: interfaces); _hasRead = State(initialValue: true); readsSystem = false
    }

    private static let refresh = Duration.seconds(2)
    private static let systemKinds: Set<InterfaceInfo.Kind> = [.awdl, .lowLatencyWLAN, .loopback, .other, .tunnel]

    var body: some View {
        Group {
            if hasRead {
                list
            } else {
                ProgressView()
            }
        }
        .toolbar {
            ToolbarItem {
                Toggle("System Interfaces", isOn: $showsSystem)
                    .help("Show the interfaces macOS uses for itself, such as AWDL, loopback and unused tunnels")
            }
        }
        .task {
            while readsSystem, !Task.isCancelled {
                let read = await Task.detached { InterfaceInventory.read() }.value
                if read != interfaces { interfaces = read }
                hasRead = true
                try? await Task.sleep(for: Self.refresh)
            }
        }
    }

    private var shown: [InterfaceInfo] {
        interfaces.filter { showsSystem || $0.isActive && $0.kind != .loopback || !Self.systemKinds.contains($0.kind) }
    }

    private var list: some View {
        let active = shown.filter(\.isActive), inactive = shown.filter { !$0.isActive }
        return Form {
            if active.isEmpty {
                Section { Text("No interface is connected") }
            }
            ForEach(active) { interface in
                Section { details(interface) } header: { header(interface) }
            }
            if !inactive.isEmpty {
                Section("Not Connected") {
                    ForEach(inactive) { interface in
                        LabeledContent(interface.title) {
                            Text(interface.isUp ? "No address" : "Down").foregroundStyle(.secondary)
                        }
                        .help(interface.name)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .monospacedDigit()
    }

    private func header(_ interface: InterfaceInfo) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Text(interface.title)
            Text(interface.name).foregroundStyle(.secondary)
            if interface.isPrimary { TagLabel("Default route", tone: .info) }
            if let vpn = interface.vpnTitle { TagLabel(vpn, tone: .success) }
        }
    }

    @ViewBuilder private func details(_ interface: InterfaceInfo) -> some View {
        if interface.kind == .vpn || interface.kind == .tunnel {
            LabeledContent("Kind", value: interface.kind == .vpn ? "VPN" : "Tunnel without a VPN service")
        }
        if let service = interface.serviceName, service != interface.title {
            LabeledContent("Service", value: service)
        }
        if !interface.ipv4.isEmpty { LabeledContent("IPv4", value: interface.ipv4.joined(separator: "\n")) }
        if !interface.ipv6.isEmpty { LabeledContent("IPv6", value: interface.ipv6.joined(separator: "\n")) }
        if let router = interface.router { LabeledContent("Router", value: router) }
        if !interface.dnsServers.isEmpty { LabeledContent("DNS", value: interface.dnsServers.joined(separator: "\n")) }
        if let mac = interface.macAddress { LabeledContent("Hardware address", value: mac).textSelection(.enabled) }
        if let inUse = interface.addressInUse { LabeledContent("Address in use", value: inUse).textSelection(.enabled) }
        if let mtu = interface.mtu { LabeledContent("MTU", value: "\(mtu)") }
    }
}
