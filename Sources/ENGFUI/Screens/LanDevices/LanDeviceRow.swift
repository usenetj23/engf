import Foundation
import ENGFCore

nonisolated struct AddressOrder: Comparable, Sendable {
    var bytes: [UInt8]
    static func < (a: AddressOrder, b: AddressOrder) -> Bool {
        a.bytes.count == b.bytes.count ? a.bytes.lexicographicallyPrecedes(b.bytes) : a.bytes.count < b.bytes.count
    }
}

nonisolated struct LanDeviceRow: Identifiable, Equatable, Sendable {
    var id: String { ip }
    var ip: String
    var addresses: [String]
    var name: String
    var mac: String
    var vendor: String
    var kind: String
    var model: String
    var os: String
    var network: String
    var detectedBy: String
    var lastSeen: Date
    var isTrusted: Bool
    var canBeTrusted: Bool
    var addressOrder: AddressOrder { AddressOrder(bytes: IPAddress(ip)?.bytes ?? []) }
    var trustOrder: Int { isTrusted ? 1 : 0 }
    var searchable: [String] { addresses + [name, mac, vendor, kind, model, os, network, detectedBy] }
    var addressText: String { addresses.count > 1 ? "\(ip) (+\(addresses.count - 1))" : ip }

    static func rows(devices: [LanDevice], connections: some Collection<Connection>, networks: [LanNetwork],
                     names: [String: String] = [:], within window: TimeInterval, now: Date = Date()) -> [LanDeviceRow] {
        let present = LanDevices.recent(devices, within: window, now: now).filter {
            LanDevices.lanVisible($0) && ($0.mac != nil || $0.address?.isLinkLocal != true)
        }
        let ordered = present.sorted { ($0.isIPv6 ? 1 : 0, $0.ip) < ($1.isIPv6 ? 1 : 0, $1.ip) }
        var groups: [String: [LanDevice]] = [:]
        var keys: [String] = []
        for device in ordered {
            let key = device.mac ?? device.ip
            if groups[key] == nil { keys.append(key) }
            groups[key, default: []].append(device)
        }
        var rows = keys.compactMap { groups[$0] }.map { row(for: $0, networks: networks, names: names) }
        var listed = Set(rows.flatMap(\.addresses))
        let recent = connections
            .filter { $0.direction == .outgoing && $0.endpoint.onLocalSubnet != true && now.timeIntervalSince($0.lastSeen) <= window
                && $0.app.bundleID != FilterIPC.appBundleID }
            .sorted { $0.lastSeen > $1.lastSeen }
        for connection in recent {
            let ip = connection.endpoint.ip
            guard connection.interface.kind != .vpn, !listed.contains(ip),
                  let address = IPAddress(ip), LanNetwork.isPrivate(address),
                  !LanNetwork.isBroadcast(ip, of: networks.flatMap(\.blocks)),
                  let network = LanNetwork.containing(ip, in: networks) else { continue }
            listed.insert(ip)
            rows.append(LanDeviceRow(ip: ip, addresses: [ip], name: names[ip] ?? ip, mac: "", vendor: "", kind: "", model: "", os: "",
                                     network: network.name, detectedBy: LanDeviceSource.flow.title,
                                     lastSeen: connection.lastSeen, isTrusted: false, canBeTrusted: false))
        }
        return rows
    }

    private static func row(for devices: [LanDevice], networks: [LanNetwork], names: [String: String]) -> LanDeviceRow {
        let first = devices[0]
        func any(_ value: (LanDevice) -> String?) -> String? { devices.lazy.compactMap(value).first }
        let ips = devices.map(\.ip)
        let name = any(\.userLabel) ?? ips.lazy.compactMap { names[$0] }.first ?? any(\.about.name) ?? any(\.hostname).map(shown)
            ?? any(\.vendor) ?? first.ip
        return LanDeviceRow(ip: first.ip, addresses: ips, name: name, mac: first.mac ?? "",
                            vendor: any(\.about.vendor) ?? any(\.vendor) ?? (first.hasPrivateMAC ? tr("Private address") : ""),
                            kind: any(\.about.kind).map(shown) ?? "", model: any(\.about.model) ?? "", os: any(\.about.os).map(shown) ?? "",
                            network: ips.lazy.compactMap { LanNetwork.containing($0, in: networks)?.name }.first ?? tr("Other"),
                            detectedBy: devices.reduce(into: Set<LanDeviceSource>()) { $0.formUnion($1.sources) }
                                .map(\.title).sorted().joined(separator: ", "),
                            lastSeen: devices.map(\.lastSeen).max() ?? first.lastSeen,
                            isTrusted: devices.contains(where: \.isTrusted), canBeTrusted: true)
    }
}
