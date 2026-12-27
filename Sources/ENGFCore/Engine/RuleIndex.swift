import Foundation

private struct PortBucket: Sendable {
    private var any: [Int] = []
    private var single: [UInt16: [Int]] = [:]
    private var ranges: [(low: UInt16, high: UInt16, position: Int)] = []

    var isEmpty: Bool { any.isEmpty && single.isEmpty && ranges.isEmpty }

    mutating func add(_ position: Int, port: PortMatcher) {
        switch port {
        case .any: any.append(position)
        case .single(let value): single[value, default: []].append(position)
        case .range(let low, let high): ranges.append((min(low, high), max(low, high), position))
        case .group: break
        }
    }

    func gather(port: UInt16, into positions: inout [Int]) {
        positions += any
        if let found = single[port] { positions += found }
        for entry in ranges where entry.low <= port && port <= entry.high { positions.append(entry.position) }
    }
}

struct RuleIndex: Sendable {
    let allRules: [Rule]
    private var hosts: [String: PortBucket] = [:]
    private var domains: [String: PortBucket] = [:]
    private var ranges: [Int: [Int: [[UInt8]: PortBucket]]] = [:]
    private var prefixes: [Int: [Int]] = [:]
    private var applications: [String: PortBucket] = [:]
    private var teams: [String: PortBucket] = [:]
    private var appleServices = PortBucket()
    private var remainder = PortBucket()

    init(rules all: [Rule], activeGroupIDs: Set<UUID>) {
        let isKept = { (rule: Rule) in rule.isEnabled && activeGroupIDs.contains(rule.groupID) }
        let kept = all.allSatisfy(isKept) ? all : all.filter(isKept)
        allRules = kept
        for (position, rule) in kept.enumerated() {
            let port = rule.condition.port
            switch rule.condition.server {
            case .host(let host): hosts[DomainName.normalize(host), default: PortBucket()].add(position, port: port)
            case .domain(let domain): domains[DomainName.normalize(domain), default: PortBucket()].add(position, port: port)
            case .cidr(let range):
                let family = range.network.bytes.count
                ranges[family, default: [:]][range.prefixLength, default: [:]][range.network.bytes, default: PortBucket()].add(position, port: port)
            case .unsupported: break
            case .any, .group, .network, .regex:
                switch rule.condition.app {
                case .app(let ref):
                    if let key = Self.key(of: ref) { applications[key, default: PortBucket()].add(position, port: port) }
                    else { remainder.add(position, port: port) }
                case .developer(let developer): teams[developer.teamID, default: PortBucket()].add(position, port: port)
                case .appleServices: appleServices.add(position, port: port)
                case .any, .group, .tag: remainder.add(position, port: port)
                }
            }
        }
        for (family, byLength) in ranges { prefixes[family] = byLength.keys.sorted(by: >) }
    }

    private static func key(of ref: AppRef) -> String? {
        switch ref.identifyBy {
        case .signature: ref.bundleID.map { "b:" + $0 }
        case .path: ref.path.map { "p:" + $0 }
        }
    }

    private static func masked(_ bytes: [UInt8], to length: Int) -> [UInt8] {
        bytes.enumerated().map { index, byte in
            let bits = min(max(length - index * 8, 0), 8)
            return byte & UInt8(truncatingIfNeeded: 0xff << (8 - bits))
        }
    }

    func candidates(for request: ConnectionRequest) -> [Rule] {
        let port = request.servicePort
        var positions: [Int] = []
        remainder.gather(port: port, into: &positions)
        if let host = request.host {
            let name = DomainName.normalize(host)
            hosts[name]?.gather(port: port, into: &positions)
            var rest = Substring(name)
            while true {
                domains[String(rest)]?.gather(port: port, into: &positions)
                guard let dot = rest.firstIndex(of: ".") else { break }
                rest = rest[rest.index(after: dot)...]
            }
        }
        if !ranges.isEmpty, let asked = request.ip.flatMap(IPAddress.init) {
            for address in [asked, asked.behindNAT64].compactMap(\.self) {
                guard let lengths = prefixes[address.bytes.count], let byLength = ranges[address.bytes.count] else { continue }
                for length in lengths {
                    byLength[length]?[Self.masked(address.bytes, to: length)]?.gather(port: port, into: &positions)
                }
            }
        }
        if !applications.isEmpty { gatherApplications(for: request, port: port, into: &positions) }
        if let team = request.app.signing.teamID { teams[team]?.gather(port: port, into: &positions) }
        if !appleServices.isEmpty, AppleServices.contains(request.app) { appleServices.gather(port: port, into: &positions) }
        positions.sort()
        return positions.map { allRules[$0] }
    }

    private func gatherApplications(for request: ConnectionRequest, port: UInt16, into positions: inout [Int]) {
        var keys = Set<String>()
        let ids: [String?] = [request.app.bundleID, request.app.helperBundleID, request.app.containerBundleID]
        for id in ids {
            if let id { keys.insert("b:" + id) }
        }
        keys.insert("p:" + request.app.path)
        if let pattern = VersionedPath.pattern(for: request.app.path) { keys.insert("p:" + pattern) }
        if let starter = request.app.responsible {
            if let id = starter.bundleID { keys.insert("b:" + id) }
            if let id = starter.containerBundleID { keys.insert("b:" + id) }
            keys.insert("p:" + starter.path)
            if let pattern = VersionedPath.pattern(for: starter.path) { keys.insert("p:" + pattern) }
        }
        for key in keys { applications[key]?.gather(port: port, into: &positions) }
    }
}
