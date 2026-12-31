import Foundation
@testable import ENGFCore

extension FilterReading {
    static func swiftBlocks(_ c: FilterConfiguration, isStrict: Bool) -> (rules: [UInt8], routes: [UInt8]) {
        func ordered(_ block: [UInt8], _ write: (inout RuleWire, Bool) -> Void) -> [UInt8] {
            var swift = RuleWire(), rust = RuleWire()
            write(&swift, false); write(&rust, true)
            guard swift.bytes != rust.bytes else { return block }
            let place = block.indices.first { block[$0...].starts(with: swift.bytes) }!
            return Array(block[..<place]) + rust.bytes + block[(place + swift.bytes.count)...]
        }
        func sorted(_ ids: Set<UUID>) -> [UUID] { ids.sorted { $0.uuidString < $1.uuidString } }
        let used = Set(c.rules.compactMap { if case .regex(let pattern) = $0.condition.server { pattern } else { nil } }).sorted()
        let patterned = c.hostGroups.map { $0.kind == .application && (1...BytePattern.maximumPerObject).contains($0.patterns.count) && $0.patterns.allSatisfy { $0.problem == nil } }
        var rules = RuleWire(), routes = RuleWire()
        rules.configuration(c, RulePlaces(c, patterns: used), patterned: patterned, isStrict: isStrict)
        routes.routes(c)
        let block = ordered(rules.bytes) { w, isRust in
            guard let profile = c.profile else { return }
            for ids in [profile.enabledGroupIDs, profile.enabledBlocklistIDs] { w.list(isRust ? sorted(ids) : Array(ids)) { $0.identifier($1) } }
        }
        return (block, ordered(routes.bytes) { w, isRust in
            let networks = isRust ? sorted(Set(c.routeNetworks.keys)).map { ($0, c.routeNetworks[$0]!) } : c.routeNetworks.map { ($0.key, $0.value) }
            w.list(networks) { w, item in
                w.identifier(item.0)
                w.list(isRust ? item.1.sorted { "\($0.gatewayMAC) \($0.subnet)" < "\($1.gatewayMAC) \($1.subnet)" } : Array(item.1)) { $0.network($1) }
            }
        })
    }
}
