import ENGFRust
import Foundation

public struct LocalModel: Sendable, Hashable, Identifiable {
    public enum Offer: UInt8, Sendable {
        case program, script
        case shared
        case moving
    }

    public enum Reach: UInt8, Sendable {
        case started
        case unsure
        case itself
    }

    public var name: String
    public var id: String
    public var place: String
    public var script: String?
    public var offer: Offer
    public var isFile: Bool
    public var isExact: Bool
    public var isListening: Bool
    public var reach: Reach
    var isApplication: Bool
    public var app: AppIdentity?
}

public struct LocalModels: Sendable {
    public struct Program: Sendable {
        public var app: AppIdentity
        public var command: String?
        public var isListening: Bool

        public init(_ app: AppIdentity, command: String? = nil, isListening: Bool = false) {
            (self.app, self.command, self.isListening) = (app, command, isListening)
        }
    }

    public enum Role: UInt8, Sendable {
        case own
        case started
    }

    struct Member: Sendable, Equatable { var model: UInt32; var role: UInt8 }
    static let nobody = Member(model: .max, role: .max)

    public private(set) var models: [LocalModel]
    let members: [Member]

    public init(among programs: [Program]) {
        let question = RuleWire.written { w in
            w.list(programs) { w, program in
                let app = program.app
                w.exactText(app.path)
                w.optionalExactText(VersionedPath.pattern(for: app.path))
                w.optionalExactText(app.bundleID)
                w.optionalExactText(app.containerBundleID)
                w.optionalExactText(app.script?.path)
                w.flag(app.script.map { VersionedPath.pattern(for: $0.path) != nil } ?? false)
                w.optionalExactText(program.command)
                w.list(([app.responsible?.path] + (app.ancestors ?? []).map(\.path) + [app.startedByPath]).compactMap(\.self)) { $0.exactText($1) }
                w.flag(program.isListening)
            }
        }
        var answer = WireReader(WireReader.filled { out, room in question.read { engf_models_find($0, $1, out, room) } })
        models = answer.list { r -> LocalModel? in
            guard let name = r.text(), let id = r.text(), let place = r.text(), let script = r.optionalText(),
                  let offer = r.number(UInt8.self).flatMap(LocalModel.Offer.init), let isFile = r.flag(), let isExact = r.flag(), let isListening = r.flag(),
                  let reach = r.number(UInt8.self).flatMap(LocalModel.Reach.init), let isApplication = r.flag(), let sample = r.number(UInt32.self) else { return nil }
            return LocalModel(name: name, id: id, place: place, script: script, offer: offer, isFile: isFile, isExact: isExact, isListening: isListening,
                              reach: reach, isApplication: isApplication, app: Int(sample) < programs.count ? programs[Int(sample)].app : nil)
        } ?? []
        members = answer.list { r in
            guard let model = r.number(UInt32.self), let role = r.number(UInt8.self) else { return nil }
            return Member(model: model, role: role)
        } ?? []
    }

    public func model(ofProgram place: Int) -> (model: Int, role: Role)? {
        guard members.indices.contains(place), let role = Role(rawValue: members[place].role) else { return nil }
        return (Int(members[place].model), role)
    }

    public mutating func readPrograms(_ resolver: AppIdentityResolver) {
        for i in models.indices {
            let place = models[i].place
            if models[i].isApplication {
                guard let main = Bundle(path: place)?.executablePath else { continue }
                models[i].app = resolver.identity(executablePath: main)
            } else if models[i].app == nil, FileManager.default.isExecutableFile(atPath: place) {
                models[i].app = resolver.identity(executablePath: place)
            }
        }
    }


    public struct Listener: Sendable {
        public var program: Int
        public var port: UInt16
        public var isOpen: Bool
        public var clients: [Int]

        public init(program: Int, port: UInt16, isOpen: Bool, clients: [Int]) {
            (self.program, self.port, self.isOpen, self.clients) = (program, port, isOpen, clients)
        }
    }

    public struct Port: Sendable, Hashable {
        public var number: UInt16
        public var isOpen: Bool
    }

    public struct Links: Sendable, Equatable {
        public var ports: [Port] = []
        public var clients: [Int] = [], servers: [Int] = []
    }

    public func links(_ listeners: [Listener]) -> [Int: Links] {
        let question = RuleWire.written { w in
            w.list(members) { $0.number($1.model) }
            w.list(listeners) { w, listener in
                w.number(UInt32(clamping: listener.program)); w.number(listener.port); w.flag(listener.isOpen)
                w.list(listener.clients) { $0.number(UInt32(clamping: $1)) }
            }
        }
        var answer = WireReader(WireReader.filled { out, room in question.read { engf_models_links($0, $1, out, room) } })
        let found = answer.list { r -> (Int, Links)? in
            guard let model = r.number(UInt32.self),
                  let ports = r.list({ r in r.number(UInt16.self).flatMap { number in r.flag().map { Port(number: number, isOpen: $0) } } }),
                  let clients = r.list({ $0.number(UInt32.self).map(Int.init) }), let servers = r.list({ $0.number(UInt32.self).map(Int.init) }) else { return nil }
            return (Int(model), Links(ports: ports, clients: clients, servers: servers))
        } ?? []
        return Dictionary(uniqueKeysWithValues: found)
    }


    public static func programs(of list: ConnectionList) -> (programs: [Program], places: [Int]) {
        var known: [ObjectIdentifier: Int] = [:], programs: [Program] = []
        let places = list.map { connection in
            let app = connection.app
            if let place = known[app.sharedID] { return place }
            programs.append(Program(app))
            known[app.sharedID] = programs.count - 1
            return programs.count - 1
        }
        return (programs, places)
    }

    public struct Server: Sendable {
        public var sample: Connection
        public var role: Role
        public var isLocal: Bool
        public var isOutgoing: Bool
        public var lastSeen: Date
        public var sent: UInt64, received: UInt64
        public var connections: Int, blocked: Int
        public var isAllowed: Bool
        public var isAtLeast: Bool
        public var isOpen: Bool
    }

    public struct Total: Sendable, Equatable {
        public var lastSeen: Date
        public var sent: UInt64, received: UInt64
        public var startedSent: UInt64, startedReceived: UInt64
        public var localSent: UInt64, localReceived: UInt64
        public var blocked: Int
        public var isAtLeast: Bool
        public var servers: Int, localServers: Int
    }

    static func traffic(_ sums: ConnectionSums, owners: [Member]) -> (servers: [Int: [Server]], totals: [Int: Total]) {
        let list = sums.list
        let question = RuleWire.written { w in
            w.list(Array(zip(list.indices, owners))) { w, item in
                let connection = list.shared(at: item.0).connection
                w.number(item.1.model); w.byte(item.1.role)
                w.exactText(connection.endpoint.ip)
                w.flag(connection.endpoint.onLocalSubnet == true)
                w.flag(connection.interface.kind == .loopback)
                w.flag(connection.wasRefused)
            }
        }
        let room = list.count
        let servers = [EngfModelServer](unsafeUninitializedCapacity: room) { buffer, filled in
            filled = min(room, question.read { engf_models_servers(sums.selection, $0, $1, buffer.baseAddress, room) })
        }
        let totals = [EngfModelTotal](unsafeUninitializedCapacity: room) { buffer, filled in
            filled = min(room, question.read { engf_models_totals(sums.selection, $0, $1, buffer.baseAddress, room) })
        }
        let shown = servers.map { s in
            (Int(s.model), Server(sample: list[list.startIndex + Int(s.sample)], role: Role(rawValue: s.role) ?? .own, isLocal: s.scope == 1, isOutgoing: s.outgoing,
                                  lastSeen: Date(timeIntervalSinceReferenceDate: s.last), sent: s.sent, received: s.received,
                                  connections: Int(clamping: s.count), blocked: Int(clamping: s.blocked), isAllowed: s.is_allowed, isAtLeast: s.at_least, isOpen: s.is_open))
        }
        return (Dictionary(grouping: shown, by: \.0).mapValues { $0.map(\.1) },
                Dictionary(totals.map { t in
                    (Int(t.model), Total(lastSeen: Date(timeIntervalSinceReferenceDate: t.last), sent: t.sent, received: t.received,
                                         startedSent: t.started_sent, startedReceived: t.started_received, localSent: t.local_sent, localReceived: t.local_received,
                                         blocked: Int(clamping: t.blocked), isAtLeast: t.at_least, servers: Int(t.servers), localServers: Int(t.local_servers)))
                }, uniquingKeysWith: { first, _ in first }))
    }

    public struct Share: Sendable {
        public var list: ConnectionList
        let owners: [Member]
    }

    public func share(of list: ConnectionList, places: [Int]) -> Share {
        let owners = places.map { members.indices.contains($0) ? members[$0] : Self.nobody }
        var kept: [Member] = []
        var place = 0
        let theirs = list.narrowed { _ in
            defer { place += 1 }
            guard owners[place] != Self.nobody else { return false }
            kept.append(owners[place])
            return true
        }
        return Share(list: theirs, owners: kept)
    }

    public static func share(ofApplications order: [String], in list: ConnectionList) -> Share {
        let numbers = Dictionary(zip(order, UInt32(0)...), uniquingKeysWith: { first, _ in first })
        guard !numbers.isEmpty else { return Share(list: ConnectionList([]), owners: []) }
        let theirs = list.narrowed { numbers[$0.app.id] != nil }
        return Share(list: theirs, owners: theirs.map { Member(model: numbers[$0.app.id] ?? .max, role: Role.own.rawValue) })
    }

    public static func traffic(_ share: Share, _ sums: ConnectionSums) -> (servers: [Int: [Server]], totals: [Int: Total]) {
        share.list.isEmpty ? ([:], [:]) : traffic(sums, owners: share.owners)
    }
}
