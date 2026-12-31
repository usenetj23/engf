import Foundation
import ENGFRust

public struct NewAppWatch: Codable, Sendable, Hashable, Identifiable {
    public var app: AppIdentity
    public var started: Date
    public var ends: Date
    public var ruleID: UUID?
    public var isReady = false
    public var before: [String: Counts]?
    public var signerChanged: Bool?
    public var waitsSince: Date?
    public var id: String { app.id }

    public struct Counts: Codable, Sendable, Hashable {
        var sent: UInt64, received: UInt64, connections: Int
        var refused: Int?
        public init(_ c: Connection) { (sent, received, connections, refused) = (c.bytesSent, c.bytesReceived, c.connectionCount, c.attemptsRefused) }
    }

    func sinceStart(_ c: Connection) -> Connection {
        guard let known = before?[c.id] else { return c }
        var c = c
        if c.bytesSent >= known.sent { c.bytesSent -= known.sent }
        if c.bytesReceived >= known.received { c.bytesReceived -= known.received }
        if c.connectionCount >= known.connections { c.leaveOut(attempts: known.connections, refused: known.refused) }
        return c
    }

    public init(app: AppIdentity, started: Date, days: Int) {
        self.app = app
        self.started = started
        ends = started.addingTimeInterval(Double(days) * 86_400)
    }
}

public struct NewAppLedger: Codable, Sendable, Equatable {
    public static let days = [1, 3, 7]
    public static let group = RuleGroup(id: UUID(uuidString: "E46F0000-0000-4000-8000-00000000A011")!, name: stored("New Applications"), color: .orange, sortOrder: 0)

    public private(set) var historyBegan: Date?
    public private(set) var watches: [NewAppWatch] = []

    public init() {}

    public subscript(id: String) -> NewAppWatch? { watches.first { $0.id == id } }

    public mutating func historyBegins(at now: Date, keeping kept: Set<String> = []) {
        historyBegan = now
        watches.removeAll { !kept.contains($0.id) }
    }

    public mutating func settle(at now: Date) -> Bool {
        guard let began = historyBegan, Due.isAhead(began, now: now) else { return false }
        historyBegan = now
        return true
    }

    public func isNew(at now: Date, installed: () -> Date?) -> Bool {
        let began = historyBegan?.timeIntervalSinceReferenceDate ?? .nan, now = now.timeIntervalSinceReferenceDate
        return engf_new_app_is_new(began, .nan, now) || engf_new_app_is_new(began, installed()?.timeIntervalSinceReferenceDate ?? .nan, now)
    }

    public mutating func watch(_ app: AppIdentity, from start: Date, days: Int) -> Bool {
        guard self[app.id] == nil, engf_new_app_has_room(watches.count { !$0.isReady }) else { return false }
        watches.append(NewAppWatch(app: app, started: start, days: days))
        return true
    }

    public mutating func hold(_ app: AppIdentity, since: Date, ruleID: UUID) {
        if self[app.id] == nil { watches.append(NewAppWatch(app: app, started: since, days: 0)) }
        update(app.id) { $0.isReady = true; $0.ruleID = ruleID }
    }

    public mutating func update(_ id: String, _ change: (inout NewAppWatch) -> Void) {
        guard let index = watches.firstIndex(where: { $0.id == id }) else { return }
        change(&watches[index])
    }

    public mutating func remove(_ id: String) { watches.removeAll { $0.id == id } }

    public func due(at now: Date) -> [NewAppWatch] { watches.filter { Self.stage($0, now) == 1 } }

    public mutating func dropOld(at now: Date) -> Bool {
        let count = watches.count
        watches.removeAll { Self.stage($0, now) == 2 }
        return watches.count < count
    }

    public static func isReported(isHeld: Bool, isUsed: Bool, isHere: Bool) -> Bool { engf_new_app_is_reported(isHeld, isUsed, isHere) }

    private static func stage(_ watch: NewAppWatch, _ now: Date) -> UInt8 {
        engf_new_app_stage(watch.isReady, watch.ends.timeIntervalSinceReferenceDate, watch.waitsSince?.timeIntervalSinceReferenceDate ?? .nan, watch.ruleID != nil,
                           now.timeIntervalSinceReferenceDate)
    }

    public static func installed(_ app: AppIdentity) -> Date? {
        var url = URL(fileURLWithPath: app.path)
        if let bundle = app.path.range(of: ".app/") { url = URL(fileURLWithPath: String(app.path[..<bundle.lowerBound]) + ".app") }
        let values = try? url.resourceValues(forKeys: [.addedToDirectoryDateKey, .creationDateKey])
        return values?.addedToDirectoryDate ?? values?.creationDate
    }
}

public struct NewAppReport: Sendable {
    public enum Advice: UInt8, Sendable, Comparable, CaseIterable {
        case allow, ask, block
        public static func < (a: Advice, b: Advice) -> Bool { a.rawValue < b.rawValue }
        public var action: RuleAction {
            switch self { case .allow: .allow; case .ask: .ask; case .block: .deny }
        }
    }

    public struct ProgramFacts: OptionSet, Sendable {
        public let rawValue: UInt32
        public init(rawValue: UInt32) { self.rawValue = rawValue }
        public static let hostile = Self(rawValue: 1), unsigned = Self(rawValue: 1 << 1), suspicious = Self(rawValue: 1 << 2)
    }

    public struct ServerFacts: OptionSet, Sendable {
        public let rawValue: UInt32
        public init(rawValue: UInt32) { self.rawValue = rawValue }
        public static let malicious = Self(rawValue: 1), listed = Self(rawValue: 1 << 1), tracker = Self(rawValue: 1 << 2)
        public static let telemetry = Self(rawValue: 1 << 3), suspicious = Self(rawValue: 1 << 4), finding = Self(rawValue: 1 << 5)
        public static let nameless = Self(rawValue: 1 << 6), plaintext = Self(rawValue: 1 << 7), incoming = Self(rawValue: 1 << 8)
        public static let watchedCountry = Self(rawValue: 1 << 9), local = Self(rawValue: 1 << 10)
    }

    public struct Known: Sendable {
        public var facts: ServerFacts
        public var reasons: [String]
        public init(facts: ServerFacts = [], reasons: [String] = []) { self.facts = facts; self.reasons = reasons }
    }

    public struct Server: Sendable, Identifiable {
        public var matcher: ServerMatcher
        public var direction: TrafficDirection
        public var title: String
        public var advice: Advice
        public var reasons: [String]
        public var connections: [Connection]
        public var id: String

        public var bytesSent: UInt64 { connections.reduce(0) { $0 &+ $1.bytesSent } }
        public var bytesReceived: UInt64 { connections.reduce(0) { $0 &+ $1.bytesReceived } }
        public var connectionCount: Int { connections.reduce(0) { $0 + $1.connectionCount } }
        public var countryCodes: [String] { Set(connections.compactMap { $0.endpoint.geo?.countryCode }).sorted() }
        public var deniedCount: Int { connections.reduce(0) { $0 + $1.attemptsRefused } }
        public var isDeniedAtLeast: Bool { connections.contains(where: \.isRefusedAtLeast) }
        public var lastSeen: Date { connections.map(\.lastSeen).max() ?? .distantPast }
    }

    public var watch: NewAppWatch
    public var facts: ProgramFacts
    public var reasons: [String]
    public var servers: [Server]
    public var rest: Advice

    public var advice: Advice { facts.contains(.hostile) ? .block : facts.isEmpty ? .allow : .ask }
    public func count(_ advice: Advice) -> Int { servers.count { $0.advice == advice } }
    public var bytesSent: UInt64 { servers.reduce(0) { $0 &+ $1.bytesSent } }
    public var bytesReceived: UInt64 { servers.reduce(0) { $0 &+ $1.bytesReceived } }
    public var countryCodes: [String] { Set(servers.flatMap(\.countryCodes)).sorted() }

    private struct Gathered {
        var id: String
        var matcher: ServerMatcher
        var title: String
        var facts: ServerFacts = []
        var reasons: [String] = []
        var connections: [Connection] = []
    }

    public init(watch: NewAppWatch, connections: some Sequence<Connection>, trackers: TrackerCatalog, facts: ProgramFacts = [],
                reasons: [String] = [], known: (Connection) -> Known = { _ in Known() }) {
        var facts = facts, reasons = reasons
        let signing = watch.app.signing
        if signing.isVerified {
            reasons.insert(Localization.inEnglish { signing.summary }, at: 0)
        } else {
            facts.insert(.unsigned)
            reasons.insert(stored("Not signed by a verified developer"), at: 0)
        }
        var gathered: [String: Gathered] = [:]
        for c in connections where c.app.id == watch.app.id && c.lastSeen >= watch.started {
            guard let (place, name, own) = Self.place(c, app: watch.app, trackers: trackers) else { continue }
            var matcher = place, title = name
            let known = known(c)
            var kind = ""
            if !known.facts.isDisjoint(with: Self.aboutOneHost), own.facts.isDisjoint(with: [.tracker, .telemetry]), c.direction == .outgoing,
               let host = c.endpoint.host, IPAddress(host) == nil {
                (matcher, title, kind) = (.host(host), host, "host ")
            }
            let id = "\(c.direction.rawValue)|\(kind)\(title)"
            var server = gathered[id] ?? Gathered(id: id, matcher: matcher, title: title)
            server.facts.formUnion(own.facts.union(known.facts))
            for reason in own.reasons + known.reasons where !server.reasons.contains(reason) { server.reasons.append(reason) }
            server.connections.append(watch.sinceStart(c))
            gathered[id] = server
        }
        let program = facts
        servers = gathered.values.map { server in
            let advice = Advice(rawValue: engf_detect_advise(program.rawValue, server.facts.rawValue)) ?? .ask
            let connections = server.connections.sorted { ($0.connectionCount, $0.lastSeen) > ($1.connectionCount, $1.lastSeen) }
            return Server(matcher: server.matcher, direction: connections.first?.direction ?? .outgoing, title: server.title, advice: advice,
                          reasons: server.reasons, connections: connections, id: server.id)
        }.sorted { ($0.advice, $0.connectionCount, $1.title) > ($1.advice, $1.connectionCount, $0.title) }
        self.watch = watch
        self.facts = facts
        self.reasons = reasons
        rest = facts.contains(.hostile) ? .block : facts.isEmpty && KnownBrowsers.isBrowser(watch.app) ? .allow : .ask
    }

    private static let aboutOneHost: ServerFacts = [.malicious, .listed, .suspicious, .finding]

    private static func place(_ c: Connection, app: AppIdentity, trackers: TrackerCatalog) -> (ServerMatcher, String, Known)? {
        let endpoint = c.endpoint
        var known = Known()
        if endpoint.isOnLocalNetwork { known.facts.insert(.local) }
        if let service = SecurityAlertEngine.cleartextPorts[c.servicePort], !endpoint.isOnLocalNetwork, c.direction == .outgoing {
            known.facts.insert(.plaintext)
            known.reasons.append(stored("Not encrypted: \(service)"))
        }
        if let geo = endpoint.geo, !geo.isLocal, SecurityAlertEngine.watchlistCountries.contains(geo.countryCode) {
            known.facts.insert(.watchedCountry)
            known.reasons.append(stored("In a country on the watchlist: \(geo.country)"))
        }
        guard c.direction == .outgoing else {
            known.facts.insert(.incoming)
            if endpoint.isOnLocalNetwork { return (.network(.localNetwork), stored("Incoming from the local network"), known) }
            known.reasons.append(stored("Other computers on the internet reach it"))
            return (.any, stored("Incoming from the internet"), known)
        }
        guard let host = endpoint.host, IPAddress(host) == nil else {
            guard !endpoint.isAddressUnknown, let address = CIDR(endpoint.ip) else { return nil }
            known.facts.insert(.nameless)
            if !endpoint.isOnLocalNetwork { known.reasons.append(stored("An address without a name")) }
            return (.cidr(address), endpoint.ip, known)
        }
        if let match = trackers.match(host: host) {
            if match.tracker.isNeeded {
                known.reasons.append(stored("Used for \(match.tracker.name) (\(match.tracker.company)), which apps need"))
            } else {
                known.facts.insert(.tracker)
                known.reasons.append(stored("Known tracker: \(match.tracker.name) (\(match.tracker.company))"))
            }
            return (.domain(match.domain), match.domain, known)
        }
        if let (service, matcher, title) = telemetry(host, app: app) {
            known.facts.insert(.telemetry)
            known.reasons.append(stored("Telemetry: \(service.name)"))
            return (matcher, title, known)
        }
        let domain = DomainName.baseDomain(of: host)
        return (.domain(domain), domain, known)
    }

    private static func telemetry(_ host: String, app: AppIdentity) -> (InternetService, ServerMatcher, String)? {
        for service in ServiceCatalog.all where service.category == .telemetry && service.developer?.matches(app) != false {
            if service.hosts.contains(host) { return (service, .host(host), host) }
            if let domain = service.domains.first(where: { host == $0 || host.hasSuffix("." + $0) }) { return (service, .domain(domain), domain) }
        }
        return nil
    }
}
