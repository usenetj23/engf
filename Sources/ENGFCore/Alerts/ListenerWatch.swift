import ENGFRust
import Foundation

public struct ListenerWatch: Sendable, Codable, Equatable {
    struct Port: Sendable, Codable, Equatable {
        var number: UInt32
        var first: Date
        var day: Date
        var isNew: Bool
    }

    struct Program: Sendable, Codable, Equatable {
        var id: String
        var name: String
        var isUnidentified: Bool
        var ports: [Port]
    }

    static let learningLooks = Int(engf_detect_learning_looks())

    private(set) var programs: [Program] = []
    var looks = 0

    public init() {}

    static func key(_ app: AppIdentity) -> String {
        let isIdentified = !isUnidentified(app)
        let place = isIdentified && app.bundleID != nil ? app.id : VersionedPath.pattern(for: app.path) ?? app.path
        return "\(app.signing.teamID ?? app.signing.kind.rawValue)|\(place)"
    }

    static func isUnidentified(_ app: AppIdentity) -> Bool { app.signing.kind == .adHoc || app.signing.kind == .unsigned }

    public mutating func observe(_ sockets: [ListeningSocket], now: Date) -> Bool {
        let open = sockets.filter { !$0.isLoopback && !$0.app.path.isEmpty && !SharedInfrastructure.isOwnTraffic($0.app) }
        var w = RuleWire(reserving: 1_024 + programs.count * 160 + open.count * 80)
        w.time(now)
        w.count(looks)
        w.list(programs) { $0.program($1) }
        w.list(open) { w, socket in
            w.text(Self.key(socket.app)); w.text(socket.app.name); w.flag(Self.isUnidentified(socket.app)); w.number(UInt32(socket.port))
        }
        guard let answer = engf_detect_listeners(0, w.bytes, w.bytes.count) else { return false }
        var block = PcapBlock(answer)
        let isChanged = block.flag()
        looks = Int(block.number(UInt32.self))
        programs = block.list { $0.listeningProgram() }
        return isChanged
    }

    public func findings(now: Date) -> [SecurityAlert] {
        guard programs.contains(where: { $0.ports.contains(where: \.isNew) }) else { return [] }
        var w = RuleWire(reserving: 1_024 + programs.count * 160)
        w.time(now)
        w.list(programs) { $0.program($1) }
        guard let answer = engf_detect_listeners(1, w.bytes, w.bytes.count) else { return [] }
        var block = PcapBlock(answer)
        return block.list { block in
            let name = block.text(), isUnidentified = block.flag(), latest = block.time()
            let ports = block.list { String($0.number(UInt32.self)) }.joined(separator: ", ")
            return SecurityAlert(kind: .newListeningPort, severity: isUnidentified ? .warning : .info,
                                 message: stored("\(name) started to accept connections from the network. TCP port: \(ports)"),
                                 entity: "app:\(name)", appNames: [name], occurredAt: latest)
        }
    }
}

extension RuleWire {
    mutating func program(_ program: ListenerWatch.Program) {
        text(program.id); text(program.name); flag(program.isUnidentified)
        list(program.ports) { $0.number($1.number); $0.time($1.first); $0.time($1.day); $0.flag($1.isNew) }
    }
}

extension PcapBlock {
    mutating func listeningProgram() -> ListenerWatch.Program {
        ListenerWatch.Program(id: text(), name: text(), isUnidentified: flag(),
                              ports: list { ListenerWatch.Port(number: $0.number(), first: $0.time(), day: $0.time(), isNew: $0.flag()) })
    }
}
