import Foundation
import ENGFCore

extension AppModel {
    struct DeviceName: Hashable, Identifiable {
        let name: String, source: String
        var id: Self { self }
    }

    nonisolated static func objectEntry(for server: ServerMatcher) -> String? {
        switch server {
        case .host(let name): name
        case .domain(let name): "*." + name
        case .cidr(let range): range.description
        default: nil
        }
    }

    nonisolated static func objectEntries(for c: Connection) -> [String] {
        [c.direction == .incoming ? nil : c.endpoint.host, c.endpoint.ip].compactMap { $0 }.reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
    }

    nonisolated static func objectKind(of entry: String) -> HostGroup.Kind? {
        switch HostGroup.kind(of: entry) {
        case .address, .name, .domain: .host
        case .subnet: .network
        case .range: .range
        case nil: nil
        }
    }

    func objectsByServer() -> [ServerMatcher: HostGroup] {
        hostGroups.reduce(into: [:]) { found, object in
            guard object.kind != .group, object.kind != .application, isHere(object.machineID) else { return }
            let servers = object.matchers
            if servers.count == 1, found[servers[0]] == nil { found[servers[0]] = object }
        }
    }

    func networkObject(for entry: String) -> HostGroup? {
        let wanted = HostGroup.matchers(for: entry)
        guard !wanted.isEmpty else { return nil }
        return hostGroups.first { object in
            object.kind != .group && object.kind != .application && isHere(object.machineID) && object.matchers == wanted
        }
    }

    func objectDraft(_ entry: String, name: String? = nil) -> NetworkObjectDraft {
        let given = name.flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0 }
        return NetworkObjectDraft(name: given ?? knownDeviceName(entry)?.name ?? entry, entry: entry)
    }

    @discardableResult
    func addNetworkObject(_ entry: String, name: String? = nil) -> HostGroup? {
        let entry = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let existing = networkObject(for: entry) { return existing }
        guard let kind = Self.objectKind(of: entry) else { return nil }
        return addHostGroup(name: objectDraft(entry, name: name).name.trimmingCharacters(in: .whitespacesAndNewlines), entries: [entry], kind: kind)
    }

    func askForNetworkObjects(_ request: NetworkObjectRequest) {
        networkObjectRequest = request
        windowOpener?()
    }

    func showNetworkObject(_ id: UUID) {
        selectedHostGroupID = id
        navigate(to: .hostGroups)
    }


    func knownDeviceName(_ address: String) -> DeviceName? {
        guard let address = IPAddress(address)?.description,
              let device = lanDevices.first(where: { $0.ip == address }),
              let name = (device.userLabel ?? device.about.name ?? device.hostname).flatMap(LanDescription.clean) else { return nil }
        return DeviceName(name: name, source: tr("LAN Devices"))
    }

    func isOnAttachedNetwork(_ text: String) -> Bool {
        guard let address = IPAddress(text), address.isIPv4, LanNetwork.isPrivate(address) else { return false }
        return network.subnets.contains { $0.contains(address) }
    }

    func deviceNames(of text: String) async -> [DeviceName] {
        guard let address = IPAddress(text)?.description else { return [] }
        let asksDevice = isOnAttachedNetwork(address), askDevice = deviceNameProbe
        async let answer = asksDevice ? askDevice(address) : nil
        async let lookup = reverseLookup(address)
        var names = [knownDeviceName(address)].compactMap { $0 }
        if let name = await answer.flatMap(LanDescription.clean) { names.append(DeviceName(name: name, source: "NetBIOS")) }
        if case .answered(let found) = await lookup, let name = found.flatMap(LanDescription.clean) {
            names.append(DeviceName(name: name, source: "DNS"))
        }
        var seen: Set<String> = []
        return names.filter { seen.insert($0.name.lowercased()).inserted }
    }
}
