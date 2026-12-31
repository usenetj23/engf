import Foundation
@testable import ENGFCore

func movedConnection(_ ip: String, port: UInt16 = 443, count: Int = 1, sent: UInt64 = 0, app: String = "/Applications/Tool.app",
                     direction: TrafficDirection = .outgoing, at date: Date) -> Connection {
    Connection(id: UUID().uuidString, app: AppIdentity(name: "Tool", path: app, signing: CodeSigning(kind: .unsigned)),
               endpoint: Endpoint(host: nil, ip: ip, port: direction == .incoming ? 50_000 : port, transport: .tcp, localPort: port),
               direction: direction, bytesSent: sent, connectionCount: count, firstSeen: date, lastSeen: date,
               verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
}

extension PatternEngine {
    func take(_ connections: Connection..., now: Date? = nil) -> [ThreatPattern] {
        pass(ConnectionMoves(ConnectionList(connections.reversed())), now: now ?? connections.last?.lastSeen ?? Date()).new.map(\.pattern)
    }
}

extension ConnectionRateTracker {
    mutating func observe(app: String, ip: String, port: UInt16, count: Int = 1, at time: Date) {
        guard count > 0 else { return }
        _ = feed(ConnectionMoves([movedConnection(ip, port: port, count: count, app: app, at: time)]), seconds: 60)
    }
}
