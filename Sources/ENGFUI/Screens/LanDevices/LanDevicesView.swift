import SwiftUI
import ENGFCore

public struct LanDevicesView: View {
    @Environment(AppModel.self) private var model
    @State private var networks: [LanNetwork] = []
    @State private var names: [String: String] = [:]
    @State private var search = ""
    @State private var selection: Set<LanDeviceRow.ID> = []
    @State private var sortOrder = [KeyPathComparator(\LanDeviceRow.addressOrder)]

    @State private var scanTargets: (hosts: [String], skipped: [String])?

    public init() {}

    private var rows: [LanDeviceRow] {
        let all = LanDeviceRow.rows(devices: model.lanDevices, connections: model.connections, networks: networks,
                                    names: names, within: LanDevicesCard.presenceWindow)
        let found = search.isEmpty ? all : all.filter { row in
            row.searchable.contains { $0.localizedCaseInsensitiveContains(search) }
        }
        return found.sorted(using: sortOrder)
    }

    public var body: some View { content.hiddenWhileLocked() }

    @ViewBuilder private var content: some View {
        let shown = rows
        Table(shown, selection: $selection, sortOrder: $sortOrder) {
            addressColumns
            detailColumns
        }
        .contextMenu(forSelectionType: LanDeviceRow.ID.self) { ids in
            let targets = shown.filter { ids.contains($0.id) && $0.canBeTrusted }
            if targets.contains(where: { !$0.isTrusted }) {
                Button("Trust") { targets.flatMap(\.addresses).forEach { model.blessLANDevice($0) } }
            }
            if targets.contains(where: \.isTrusted) {
                Button("Untrust") { targets.flatMap(\.addresses).forEach { model.unblessLANDevice($0) } }
            }
        }
        .overlay {
            if shown.isEmpty { ContentUnavailableView("No LAN Devices", systemImage: "network") }
        }
        .safeAreaInset(edge: .bottom) {
            if model.neighbourTableHidden {
                Label("Neighbour table not readable, spoof detection unavailable", systemImage: "exclamationmark.triangle")
                    .font(.callout).padding(Theme.Spacing.s).frame(maxWidth: .infinity).background(.bar)
            }
        }
        .searchable(text: $search)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                if model.isScanningLAN {
                    ProgressView().controlSize(.small)
                } else {
                    Button("Scan", systemImage: "dot.radiowaves.left.and.right") { scanTargets = LanScanner.targets(in: networks) }
                        .disabled(networks.isEmpty)
                }
            }
        }
        .confirmationDialog("Scan \(scanTargets?.hosts.count ?? 0) addresses?",
                            isPresented: Binding(get: { scanTargets != nil }, set: { if !$0 { scanTargets = nil } }),
                            presenting: scanTargets) { targets in
            Button("Scan") {
                if !model.hasLANScanRules { model.addLANScanRules() }
                model.scanLAN(targets.hosts)
            }
            Button("Cancel", role: .cancel) {}
        } message: { targets in
            Text(scanMessage(targets.skipped))
        }
        .navigationTitle("LAN Devices")
        .navigationSubtitle(shown.count == 1 ? "1 device" : "\(shown.count) devices")
        .onChange(of: model.hostGroups, initial: true) { buildNetworks() }
        .onChange(of: model.network.subnets) { buildNetworks() }
        .task { model.refreshLANDevices() }
    }

    @TableColumnBuilder<LanDeviceRow, KeyPathComparator<LanDeviceRow>>
    private var addressColumns: some TableColumnContent<LanDeviceRow, KeyPathComparator<LanDeviceRow>> {
        TableColumn("Name", value: \LanDeviceRow.name)
        TableColumn("IP Address", value: \LanDeviceRow.addressOrder) { (row: LanDeviceRow) in
            Text(row.addressText).monospaced().help(row.addresses.joined(separator: "\n"))
        }
        TableColumn("MAC Address", value: \LanDeviceRow.mac) { (row: LanDeviceRow) in Text(row.mac).monospaced() }
        TableColumn("Vendor", value: \LanDeviceRow.vendor)
        TableColumn("Type", value: \LanDeviceRow.kind)
        TableColumn("Model", value: \LanDeviceRow.model)
        TableColumn("OS", value: \LanDeviceRow.os)
    }

    @TableColumnBuilder<LanDeviceRow, KeyPathComparator<LanDeviceRow>>
    private var detailColumns: some TableColumnContent<LanDeviceRow, KeyPathComparator<LanDeviceRow>> {
        TableColumn("Network", value: \LanDeviceRow.network)
        TableColumn("Detected By", value: \LanDeviceRow.detectedBy)
        TableColumn("Last Seen", value: \LanDeviceRow.lastSeen) { (row: LanDeviceRow) in
            Text(row.lastSeen, format: .dateTime.hour().minute())
        }
        TableColumn("Trusted", value: \LanDeviceRow.trustOrder) { (row: LanDeviceRow) in
            if row.canBeTrusted {
                Toggle("Trusted", isOn: Binding(get: { row.isTrusted }, set: { setTrust($0, of: row) }))
                    .toggleStyle(.checkbox).labelsHidden()
            }
        }
        .width(60)
    }

    private func setTrust(_ trusted: Bool, of row: LanDeviceRow) {
        for address in row.addresses {
            if trusted { model.blessLANDevice(address) } else { model.unblessLANDevice(address) }
        }
    }

    private func scanMessage(_ skipped: [String]) -> String {
        var lines = ["eNGF pings each address and asks those present for their name, type and system (NetBIOS, SNMP, SSDP, MNDP, SSH, HTTP, Modbus, EtherNet/IP)."]
        if !model.hasLANScanRules { lines.append("It adds the rule group “LAN Scan”, which lets eNGF connect to the local network.") }
        if !skipped.isEmpty { lines.append("Too large to scan: \(skipped.joined(separator: ", ")).") }
        return lines.joined(separator: "\n")
    }

    private func buildNetworks() {
        let objects = model.hostGroups.filter { model.isHere($0.machineID) }
        networks = LanNetwork.build(objects: objects, subnets: Array(model.network.subnets))
        names = Dictionary(objects.filter { $0.kind == .host }.compactMap { object in
            object.entries.first.flatMap(IPAddress.init).map { ($0.description, object.name) }
        }, uniquingKeysWith: { first, _ in first })
    }
}
