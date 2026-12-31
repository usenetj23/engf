import ENGFRust
import Foundation

public struct IndustrialWatch: Sendable, Codable, Equatable {
    struct Use: Sendable, Codable, Equatable {
        var line: UInt32
        var first: Date
        var day: Date
        var isNew: Bool
    }

    struct Program: Sendable, Codable, Equatable {
        var id: String
        var uses: [Use]
    }

    private struct Contact {
        let connection: Connection, line: UInt32, isSeen: Bool
    }

    private(set) var programs: [Program] = []
    public private(set) var isLearned = false

    public init() {}

    private static func contacts(_ connections: [Connection], isLearning: Bool) -> [Contact] {
        let outgoing = connections.filter { $0.direction == .outgoing && $0.endpoint.transport == .tcp && !$0.isDenied && $0.attemptsLetThrough > 0 && !$0.app.path.isEmpty }
        var w = RuleWire(reserving: 8 + outgoing.count * 4)
        w.flag(isLearning)
        w.list(outgoing) { w, c in
            let kind: UInt8 = switch c.identifiedProtocol?.kind {
            case nil: 0
            case .s7comm: 1
            case .modbus: 2
            case .opcUA: 3
            case .rdp, .unknown: 4
            default: 5
            }
            w.byte(kind); w.number(c.endpoint.port); w.flag(c.bytesSent > 0 || c.bytesReceived > 0)
        }
        guard let answer = engf_detect_listeners(2, w.bytes, w.bytes.count) else { return [] }
        var block = PcapBlock(answer)
        return block.list { Contact(connection: outgoing[Int($0.number(UInt32.self))], line: $0.number(), isSeen: $0.flag()) }
            .filter { !AlertCalibration.isOwnTraffic($0.connection) }
    }

    public mutating func observe(_ connections: [Connection], now: Date) -> Bool {
        let seen = Self.contacts(connections, isLearning: !isLearned)
        guard !seen.isEmpty || !programs.isEmpty || !isLearned else { return false }
        var w = RuleWire(reserving: 256 + programs.count * 160 + seen.count * 80)
        w.time(now)
        w.flag(!isLearned)
        write(to: &w)
        w.list(seen) { $0.text(ListenerWatch.key($1.connection.app)); $0.number($1.line) }
        guard let answer = engf_detect_listeners(3, w.bytes, w.bytes.count) else { return false }
        var block = PcapBlock(answer)
        let isChanged = block.flag()
        programs = block.list { block in
            let program = block.listeningProgram()
            return Program(id: program.id, uses: program.ports.map { Use(line: $0.number, first: $0.first, day: $0.day, isNew: $0.isNew) })
        }
        isLearned = true
        return isChanged
    }

    public func findings(connections: [Connection], now: Date) -> [SecurityAlert] {
        guard programs.contains(where: { $0.uses.contains { $0.isNew && now.timeIntervalSince($0.first) <= 86_400 } }) else { return [] }
        let contacts = Self.contacts(connections, isLearning: false)
        var w = RuleWire(reserving: 256 + programs.count * 160 + contacts.count * 100)
        w.time(now)
        write(to: &w)
        w.list(contacts) { w, contact in
            let c = contact.connection
            w.text(ListenerWatch.key(c.app)); w.text(c.app.name); w.number(contact.line); w.flag(contact.isSeen); w.time(c.firstSeen)
            w.flag(ListenerWatch.isUnidentified(c.app))
        }
        guard let answer = engf_detect_listeners(4, w.bytes, w.bytes.count) else { return [] }
        var block = PcapBlock(answer)
        return block.list { block in
            let name = block.text(), isUnidentified = block.flag(), latest = block.time(), isSeen = block.flag()
            let words = block.list { contacts[Int($0.number(UInt32.self))] }.map { contact in
                let c = contact.connection
                return "\(contact.isSeen ? c.identifiedProtocol?.title ?? "" : "TCP \(c.endpoint.port)"): \(c.endpoint.displayHost)"
            }.joined(separator: ", ")
            return SecurityAlert(kind: .industrialProtocol, severity: isUnidentified ? .warning : .info,
                                 message: isSeen ? stored("\(name) used an industrial protocol for the first time. \(words)")
                                    : stored("\(name) used a port of industrial controllers for the first time, the content was not read. \(words)"),
                                 entity: "app:\(name)", appNames: [name], occurredAt: latest)
        }
    }

    private func write(to w: inout RuleWire) {
        w.list(programs) { w, program in
            w.program(ListenerWatch.Program(id: program.id, name: "", isUnidentified: false, ports: program.uses.map {
                ListenerWatch.Port(number: $0.line, first: $0.first, day: $0.day, isNew: $0.isNew)
            }))
        }
    }
}
