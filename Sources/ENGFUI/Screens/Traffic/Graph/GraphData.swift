import ENGFCore
import Foundation

struct GraphData {
    struct Share: Equatable {
        var bytes: UInt64 = 0, sent: UInt64 = 0, received: UInt64 = 0, allowed = 0, denied = 0
        var last = Date.distantPast

        init() {}

        init(_ sum: ConnectionSums.Sum) {
            bytes = sum.bytes; sent = sum.bytesSent; received = sum.bytesReceived
            allowed = sum.connections - sum.denied; denied = sum.denied; last = sum.lastSeen
        }

        mutating func add(_ other: Share) {
            bytes += other.bytes; sent += other.sent; received += other.received
            allowed += other.allowed; denied += other.denied
            last = max(last, other.last)
        }

        var rank: Double { Double(bytes) + Double(denied) * 20_000 }
    }

    struct Host {
        let id: String
        var total = Share()
        var apps: [String: Share] = [:]
        var ips: Set<String> = []
        var isLAN = true
        var countryCode: String?, country: String?, location: String?
        var resolvedName: String?
        var port: UInt16 = 0
        var transport: TransportProtocol = .tcp
        var first = Date.distantFuture

        var isAddress: Bool { ips.contains(id) }
        var label: String { isAddress ? resolvedName ?? id : id }
        var classification: TrafficClassification {
            TrafficClassifier.classify(host: label == id && isAddress ? nil : label, ip: ips.first ?? id, port: port, transport: transport)
        }
    }

    private(set) var hosts: [String: Host] = [:]
    private(set) var apps: [String: AppIdentity] = [:]
    var version = 0

    init() {}

    init(_ sums: ConnectionSums, resolved: [String: String] = [:]) {
        for sum in sums.by(.peer, skipsLoopback: true) {
            let c = sum.sample
            hosts[c.endpoint.displayHost] = Host(id: c.endpoint.displayHost, total: Share(sum), isLAN: sum.isLocal, port: c.endpoint.port,
                                                 transport: c.endpoint.transport, first: sum.firstSeen)
        }
        for sum in sums.by(.peer, .app, skipsLoopback: true) {
            hosts[sum.sample.endpoint.displayHost]?.apps[sum.sample.app.id] = Share(sum)
            if apps[sum.sample.app.id] == nil { apps[sum.sample.app.id] = sum.sample.app }
        }
        for sum in sums.by(.peer, .address, skipsLoopback: true) {
            let end = sum.sample.endpoint
            hosts[end.displayHost]?.ips.insert(end.ip)
            if end.host == nil, let name = resolved[end.ip], !name.isEmpty { hosts[end.displayHost]?.resolvedName = name }
        }
        for sum in sums.by(.peer, .country, skipsLoopback: true) {
            let id = sum.sample.endpoint.displayHost
            guard let geo = sum.sample.endpoint.geo, hosts[id]?.countryCode == nil else { continue }
            hosts[id]?.countryCode = geo.countryCode; hosts[id]?.country = geo.country; hosts[id]?.location = geo.shortName
        }
    }

    func node(host id: String) -> TrafficGraphNode? { hosts[id].map { TrafficGraphNode([$0], id: id, label: $0.label, apps: apps) } }

    func node(address ip: String) -> TrafficGraphNode? {
        let own = hosts.values.filter { $0.isLAN && $0.ips.contains(ip) }
        guard let first = own.first else { return nil }
        var node = TrafficGraphNode(own, id: own.count == 1 ? first.id : ip, label: own.count == 1 ? first.label : ip, apps: apps)
        node.ips = [ip]
        return node
    }

    func node(device: LanDeviceRow) -> TrafficGraphNode {
        let own = hosts.values.filter { $0.isLAN && !$0.ips.isDisjoint(with: device.addresses) }
        var node = TrafficGraphNode(own, id: device.ip, label: device.name, apps: apps)
        node.device = device
        node.ips = device.addresses
        return node
    }
}

struct TrafficGraphNode: Identifiable, Equatable {
    let id: String
    let label: String
    var isLAN: Bool
    let total: GraphData.Share
    let apps: [String]
    var ips: [String]
    let location: String?
    let firstSeen: Date?
    let category: String
    let categoryLabel: String
    var device: LanDeviceRow?

    var bytes: UInt64 { total.bytes }
    var allowed: Int { total.allowed }
    var denied: Int { total.denied }
    var lastSeen: Date { total.last }

    init(_ hosts: [GraphData.Host], id: String, label: String, apps names: [String: AppIdentity]) {
        self.id = id; self.label = label
        isLAN = hosts.allSatisfy(\.isLAN)
        total = hosts.reduce(into: GraphData.Share()) { $0.add($1.total) }
        apps = Set(hosts.flatMap(\.apps.keys)).map { names[$0]?.name ?? $0 }.sorted()
        ips = Set(hosts.flatMap(\.ips)).sorted()
        location = hosts.lazy.compactMap(\.location).first
        firstSeen = hosts.map(\.first).min()
        let kind = hosts.first?.classification
        category = kind?.category.rawValue ?? TrafficCategory.unknown.rawValue
        categoryLabel = kind?.label ?? "Device"
    }
}
