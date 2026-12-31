import Foundation
import ENGFCore

nonisolated extension MonitorRow.Fields {
    private var program: AppIdentity? { shared?.connection.app ?? listening?.app }
    var application: String { program?.name ?? "" }
    var address: String { shared?.connection.endpoint.ip ?? listening?.address ?? "" }
    var protocolName: String { shared?.connection.endpoint.transport.title ?? (listening == nil ? "" : "TCP") }
    var applicationProtocol: String { (shared?.connection.identifiedProtocol?.title).map(shown) ?? "" }
    var direction: DirectionMatcher? { shared?.connection.direction.matcher ?? (listening == nil ? nil : .incoming) }
    var directionName: String { direction?.title ?? "" }
    var localPort: Int { Int(connection?.endpoint.localPort ?? listening?.port ?? 0) }
    var interfaceName: String { shared?.connection.interface.displayName ?? "" }
    var stateName: String { 
        switch shared?.connection.state {
        case .established: tr("Established")
        case .closed: tr("Closed")
        case .blocked: tr("Blocked##connection")
        case .datagram: tr("Datagram")
        case nil: listening == nil ? "" : tr("Listen")
        }
    }
    var connections: Int { moved?.opened ?? shared?.connection.connectionCount ?? servers.reduce(0) { $0 + $1.connections } }
    var total: UInt64 { sent &+ received }
    var firstSeen: Date { shared?.connection.firstSeen ?? servers.filter { $0.listening == nil }.map(\.firstSeen).min() ?? .distantPast }
    var decidedBy: String { 
        guard let connection = shared?.connection else { return "" }
        return [shown(connection.verdict.reason), connection.route.map { shown($0.text) }].compactMap { $0 }.joined(separator: ", ")
    }
    var pid: Int { Int(connection?.pid ?? listening?.pid ?? 0) }
    var userName: String {
        guard let id = program?.userID else { return "" }
        return getpwuid(id).map { String(cString: $0.pointee.pw_name) } ?? String(id)
    }
    var bundleID: String { program?.bundleID ?? "" }
    var signature: String { program?.signing.summary ?? "" }
    var path: String { program?.path ?? "" }
    var totalRate: Double { rate.up + rate.down }
    var historyTotal: Double { history.reduce(0) { $0 + $1.up + $1.down } }
    var ruleID: UUID? {
        if let shared { return shared.connection.verdict.matchedRuleID }
        let first = servers.first?.ruleID
        return servers.allSatisfy { $0.ruleID == first } ? first : nil
    }
    var ruleIDText: String { ruleID.map { String($0.uuidString.prefix(8)) } ?? "" }
    var reputationText: String { reputation.map(VirusTotalVerdict.title) ?? "" }
    var reputationRank: Int {
        switch reputation {
        case .malicious: 3
        case .suspicious: 2
        case .clean: 1
        case .error, nil: 0
        }
    }
}
