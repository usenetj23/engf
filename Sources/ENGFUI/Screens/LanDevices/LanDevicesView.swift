import SwiftUI
import ENGFCore

public struct LanDevicesView: View {
    @Environment(AppModel.self) private var model
    @State private var networks: [LanNetwork] = []
    @State private var names: [String: String] = [:]
    @State private var search = ""
    @State private var selection: Set<LanDeviceRow.ID> = []
    @State private var newObjects: NetworkObjectRequest?

    @State private var scanTargets: (hosts: [String], skipped: [String])?

    public init() {}

    private var rows: [LanDeviceRow] {
        let all = LanDeviceRow.rows(devices: model.lanDevices, connections: Array(model.connectionsSince(Date().addingTimeInterval(-LanDevicesCard.presenceWindow))), networks: networks,
                                    names: names, within: LanDevicesCard.presenceWindow)
        return search.isEmpty ? all : all.filter { row in
            row.searchable.contains { $0.localizedCaseInsensitiveContains(search) }
        }
    }

    public var body: some View { content.hiddenWhileLocked() }

    @ViewBuilder private var content: some View {
        let shown = rows
        ListTable(shown, name: "lanDevices", label: tr("LAN devices"), columns: Self.columns, fill: "name", sortedBy: KeyPathComparator(\.addressOrder),
                  selection: $selection, allowsMultipleSelection: true, perform: { _, row in setTrust(!row.isTrusted, of: row) }) { ids in
            let targets = shown.filter { ids.contains($0.id) && $0.canBeTrusted }
            if targets.contains(where: { !$0.isTrusted }) {
                Button(tr("Trust")) { targets.flatMap(\.addresses).forEach { model.blessLANDevice($0) } }
            }
            if targets.contains(where: \.isTrusted) {
                Button(tr("Untrust")) { targets.flatMap(\.addresses).forEach { model.unblessLANDevice($0) } }
            }
            NetworkObjectsItem(drafts: shown.filter { ids.contains($0.id) }.map { model.objectDraft($0.ip, name: $0.name) }) { newObjects = $0 }
        }
        .overlay {
            if shown.isEmpty { ContentUnavailableView(tr("No LAN Devices"), systemImage: "network") }
        }
        .safeAreaInset(edge: .bottom) {
            if model.neighbourTableHidden {
                Label(tr("Neighbor table not readable, spoof detection unavailable"), systemImage: "exclamationmark.triangle")
                    .font(.callout).padding(Theme.Spacing.s).frame(maxWidth: .infinity).background(.bar)
            }
        }
        .searchable(text: $search)
        .networkObjectSheet($newObjects)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                if model.isScanningLAN {
                    ProgressView().controlSize(.small)
                } else {
                    Button(tr("Scan"), systemImage: "dot.radiowaves.left.and.right") { scanTargets = LanScanner.targets(in: networks, attached: Array(model.network.subnets)) }
                        .disabled(model.network.subnets.isEmpty)
                }
            }
        }
        .confirmationDialog(tr("Scan \(scanTargets?.hosts.count ?? 0) addresses?"),
                            isPresented: Binding(get: { scanTargets != nil }, set: { if !$0 { scanTargets = nil } }),
                            presenting: scanTargets) { targets in
            Button(tr("Scan")) {
                if !model.hasLANScanRules { model.addLANScanRules() }
                model.scanLAN(targets.hosts)
            }
            Button(tr("Cancel"), role: .cancel) {}
        } message: { targets in
            Text(scanMessage(targets.skipped))
        }
        .navigationTitle(tr("LAN Devices"))
        .navigationSubtitle(tr("\(shown.count) devices"))
        .onChange(of: model.hostGroups, initial: true) { buildNetworks() }
        .onChange(of: model.network.subnets) { buildNetworks() }
        .task { model.refreshLANDevices() }
    }

    private static var columns: [OutlineColumn<LanDeviceRow>] {
        func text(_ id: String, _ title: String, _ value: any KeyPath<LanDeviceRow, String> & Sendable, _ ideal: CGFloat = 110, help: String? = nil) -> OutlineColumn<LanDeviceRow> {
            OutlineColumn(id: id, title: title, ideal: ideal, min: 60, help: help, order: KeyPathComparator(value)) { .text($0[keyPath: value], help: $0[keyPath: value]) }
        }
        return [
            text("name", tr("Name"), \.name, 180),
            OutlineColumn(id: "address", title: tr("IP Address"), ideal: 130, min: 100, order: KeyPathComparator(\.addressOrder)) {
                .text($0.addressText, font: .monospaced, help: $0.addresses.joined(separator: "\n"))
            },
            OutlineColumn(id: "mac", title: tr("MAC Address"), ideal: 145, min: 100, order: KeyPathComparator(\.mac)) { .text($0.mac, font: .monospaced) },
            text("vendor", tr("Vendor"), \.vendor, 130), text("kind", tr("Type"), \.kind), text("model", tr("Model"), \.model), text("os", tr("OS"), \.os, 90),
            text("network", tr("Network"), \.network, help: tr("Local network the device is on")), text("detectedBy", tr("Detected By"), \.detectedBy),
            OutlineColumn(id: "lastSeen", title: tr("Last Seen"), ideal: 74, min: 60, order: KeyPathComparator(\.lastSeen)) { .text($0.lastSeen.formatted(.dateTime.hour().minute())) },
            OutlineColumn(id: "trusted", title: tr("Trusted"), ideal: 64, min: 60, order: KeyPathComparator(\.trustOrder)) {
                $0.canBeTrusted ? .checkbox($0.isTrusted, .init(id: "trust", label: tr("Trusted"))) : CellContent()
            },
        ]
    }

    private func setTrust(_ trusted: Bool, of row: LanDeviceRow) {
        for address in row.addresses {
            if trusted { model.blessLANDevice(address) } else { model.unblessLANDevice(address) }
        }
    }

    private func scanMessage(_ skipped: [String]) -> String {
        var lines = [tr("eNGF pings each address and asks those present for their name, type and system (NetBIOS, SNMP, SSDP, MNDP, SSH, HTTP, Modbus, EtherNet/IP).")]
        if !model.hasLANScanRules { lines.append(tr("It adds the rule group “\(shown(LanScanRule.groupName))”, which lets eNGF connect to the local network.")) }
        if !skipped.isEmpty { lines.append(tr("Too many addresses to scan: \(skipped.joined(separator: ", ")).")) }
        return lines.joined(separator: "\n")
    }

    private func buildNetworks() { (networks, names) = model.lanNetworks() }
}

extension AppModel {
    func lanNetworks() -> (networks: [LanNetwork], names: [String: String]) {
        let objects = hostGroups.filter { isHere($0.machineID) }
        return (LanNetwork.build(objects: objects, subnets: Array(network.subnets)),
                Dictionary(objects.filter { $0.kind == .host }.compactMap { object in
                    object.entries.first.flatMap(IPAddress.init).map { ($0.description, object.name) }
                }, uniquingKeysWith: { first, _ in first }))
    }

    func lanDeviceRows() -> [LanDeviceRow] {
        let (networks, names) = lanNetworks()
        return LanDeviceRow.rows(devices: lanDevices, connections: [], networks: networks, names: names, within: LanDevicesCard.presenceWindow)
    }
}
