import Foundation

struct RuleIndex: Sendable {
    private let rules: [Rule]
    private var hosts: [String: [Int]] = [:]
    private var domains: [String: [Int]] = [:]
    private var ranges: [(range: CIDR, position: Int)] = []
    private var applications: [String: [Int]] = [:]
    private var remainder: [Int] = []

    init(rules all: [Rule], activeGroupIDs: Set<UUID>) {
        let kept = all.filter { $0.isEnabled && activeGroupIDs.contains($0.groupID) }
        rules = kept
        for (position, rule) in kept.enumerated() {
            switch rule.condition.server {
            case .host(let host): hosts[DomainName.normalize(host), default: []].append(position)
            case .domain(let domain): domains[DomainName.normalize(domain), default: []].append(position)
            case .cidr(let range): ranges.append((range, position))
            case .unsupported: break
            case .any, .group, .network:
                if case .app(let ref) = rule.condition.app, let key = Self.key(of: ref) {
                    applications[key, default: []].append(position)
                } else {
                    remainder.append(position)
                }
            }
        }
    }

    private static func key(of ref: AppRef) -> String? {
        switch ref.identifyBy {
        case .signature: ref.bundleID.map { "b:" + $0 }
        case .path: ref.path.map { "p:" + $0 }
        }
    }

    func candidates(for request: ConnectionRequest) -> [Rule] {
        var positions = remainder
        if let host = request.host {
            let name = DomainName.normalize(host)
            positions += hosts[name] ?? []
            var rest = Substring(name)
            while true {
                positions += domains[String(rest)] ?? []
                guard let dot = rest.firstIndex(of: ".") else { break }
                rest = rest[rest.index(after: dot)...]
            }
        }
        if !ranges.isEmpty, let address = request.ip.flatMap(IPAddress.init) {
            for entry in ranges where entry.range.contains(address) { positions.append(entry.position) }
        }
        if !applications.isEmpty {
            var keys = Set<String>()
            let ids: [String?] = [request.app.bundleID, request.app.helperBundleID, request.app.containerBundleID]
            for id in ids {
                if let id { keys.insert("b:" + id) }
            }
            keys.insert("p:" + request.app.path)
            if let pattern = VersionedPath.pattern(for: request.app.path) { keys.insert("p:" + pattern) }
            if let starter = request.app.responsible {
                if let id = starter.bundleID { keys.insert("b:" + id) }
                keys.insert("p:" + starter.path)
                if let pattern = VersionedPath.pattern(for: starter.path) { keys.insert("p:" + pattern) }
            }
            for key in keys { positions += applications[key] ?? [] }
        }
        positions.sort()
        return positions.map { rules[$0] }
    }
}
