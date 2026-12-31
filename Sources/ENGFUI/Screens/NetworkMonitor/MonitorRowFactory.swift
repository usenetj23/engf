import SwiftUI
import ENGFCore

final class MonitorRowFactory {
    private(set) var cache = MonitorRowCache()
    private var baseDomains: [String: String] = [:]
    private var resolvedHosts: [String: String] = [:]
    private var reputations: [String: ThreatIntelVerdict.Status] = [:]
    private var owners: [String: String] = [:]
    private var ownersRevision = 0

    func forgetRows() { cache.reset() }

    func prepare(for model: AppModel) -> Bool {
        if baseDomains.count > 50_000 { baseDomains.removeAll(keepingCapacity: true) }
        if cache.groups.values.count > 50_000 { cache.reset() }
        if owners.count > 50_000 { owners.removeAll(keepingCapacity: true) }
        let revision = model.ownerDatabase.revision
        if ownersRevision != revision { owners.removeAll(); cache.reset() }
        ownersRevision = revision
        let reputations = model.reputationAnswers.compactMapValues { byProvider in
            [ThreatIntelVerdict.Status.malicious, .suspicious, .clean].first { status in byProvider.values.contains { $0.status == status } }
        }
        let resolved = model.resolvedHosts
        let haveNamesChanged = resolved != resolvedHosts || reputations != self.reputations
        (resolvedHosts, self.reputations) = (resolved, reputations)
        return haveNamesChanged
    }

    func rows(of contents: Contents, grouping: ConnectionGrouping, sortOrder: [KeyPathComparator<MonitorRow>],
              owners database: NetworkOwnerDatabase) -> [MonitorRow] {
        cache.beginPass()
        defer { cache.finishPass() }
        return arrange(contents, grouping: grouping, sortOrder: sortOrder, owners: database)
    }

    private static func location(of socket: ListeningSocket) -> String {
        socket.address == "*" ? tr("All interfaces") : (socket.isLoopback ? tr("This Mac only") : tr("One interface"))
    }

    private static func location(of geo: GeoLocation?) -> String {
        geo.map { $0.isLocal ? tr("Local network") : $0.shortName } ?? tr("Unknown")
    }

    static func location(of row: MonitorRow) -> String {
        if let socket = row.listening { return location(of: socket) }
        return row.shared.map { location(of: $0.connection.endpoint.geo) } ?? row.location
    }

    private static func listeningRow(_ socket: ListeningSocket, grouping: ConnectionGrouping) -> MonitorRow {
        MonitorRow(.init(
            id: socket.id, kind: .server, grouping: grouping,
            title: "\(socket.address.contains(":") ? "[\(socket.address)]" : socket.address):\(socket.port)",
            subtitle: grouping == .apps ? nil : socket.app.name, app: socket.app, countryCode: nil, verdict: .allowed,
            location: location(of: socket),
            port: Int(socket.port), portText: PortServices.display(socket.port, transport: "TCP"), sent: 0, received: 0,
            lastSeen: .distantPast, isLive: false, isIncoming: true, childCount: 0, listening: socket))
    }

    struct Contents {
        var connections: ConnectionList
        var listening: [ListeningSocket]
        var undecided: Set<UInt64>
        var moved: [UInt64: MonitorRow.Moved]
        var rates: [UInt64: RuleRate]
        var history: [UInt64: [RuleRate]]
        var gone: Set<UInt64>
        var new: Set<UInt64>
        var haveNamesChanged: Bool
    }

    private func groupKey(_ c: SharedConnection, title: String, grouping: ConnectionGrouping) -> String {
        let connection = c.connection
        switch grouping {
        case .flat: return ""
        case .apps: return connection.app.id
        case .countries: return connection.endpoint.geo?.countryCode ?? "??"
        case .direction: return connection.direction.rawValue
        case .network: return ConnectionGrouping.networkKey(connection.endpoint)
        case .helper: return ConnectionGrouping.helperKey(connection.app)
        case .domains:
            if let known = baseDomains[title] { return known }
            let base = DomainName.baseDomain(of: title)
            baseDomains[title] = base
            return base
        }
    }

    private func arrange(_ contents: Contents, grouping: ConnectionGrouping, sortOrder: [KeyPathComparator<MonitorRow>],
                            owners database: NetworkOwnerDatabase) -> [MonitorRow] {
        let connections = contents.connections
        var rows: [MonitorRow] = [], numbers: [RowArrangement.Row] = []
        var groupHistories: [UInt32: [[RuleRate]]] = [:]
        rows.reserveCapacity(connections.count + contents.listening.count)
        numbers.reserveCapacity(rows.capacity)
        for i in connections.indices {
            let shared = connections.shared(at: i), key = shared.key
            let isUndecided = contents.undecided.contains(key)
            let rate = contents.rates[key] ?? RuleRate(), history = contents.history[key] ?? []
            let isGone = !contents.gone.isEmpty && contents.gone.contains(key), isNew = !contents.new.isEmpty && contents.new.contains(key)
            let moved = contents.moved[key]
            let entry = cache.entry(key) { row in
                guard let known = row.shared, known.isSame(as: shared), row.isUndecided == isUndecided, row.rate == rate, row.history == history, row.moved == moved,
                      row.isGone == isGone, row.isNew == isNew else { return false }
                return !contents.haveNamesChanged || row.title == displayName(shared) && row.reputation == reputations[shared.connection.endpoint.ip]
            } build: { cache in
                let title = displayName(shared), ip = shared.connection.endpoint.ip
                let owner = owners[ip] ?? database.owner(ip: ip)?.organization ?? ""
                owners[ip] = owner
                var fields = Self.serverRow(shared, title: title, grouping: grouping)
                fields.isUndecided = isUndecided
                if let moved { (fields.moved, fields.sent, fields.received) = (moved, moved.sent, moved.received) }
                (fields.owner, fields.reputation) = (owner, reputations[ip])
                (fields.rate, fields.history) = (rate, history)
                (fields.isGone, fields.isNew) = (isGone, isNew)
                return .init(row: MonitorRow(fields), numbers: cache.numbers(of: shared, group: groupKey(shared, title: title, grouping: grouping),
                                                                             isUndecided: isUndecided, rate: rate, moved: moved))
            }
            rows.append(entry.row)
            numbers.append(entry.numbers)
            if !history.isEmpty { groupHistories[entry.numbers.group, default: []].append(history) }
        }
        for socket in contents.listening {
            let row = Self.listeningRow(socket, grouping: grouping)
            rows.append(row)
            numbers.append(RowArrangement.Row(key: FlowTraffic.key(row.id), value: 0, last: 0, sent: 0, received: 0, up: 0, down: 0,
                                              group: cache.number(ofGroup: grouping == .flat ? "" : socket.app.id),
                                              country: RowArrangement.none, place: RowArrangement.none, flags: 0))
        }
        for (i, value) in MonitorRowOrder.values(rows, using: sortOrder).enumerated() { numbers[i].value = value }
        let (order, groups) = RowArrangement.arrange(numbers, groupCount: cache.groups.values.count)
        if grouping == .flat { return order.map { rows[Int($0)] } }
        let grouped = groups.map { group in
            let start = Int(group.start)
            return groupRow(group, rows: rows, servers: order[start..<start + Int(group.count)].map { rows[Int($0)] },
                            history: FlowHistory.sum(groupHistories[group.number] ?? []), grouping: grouping)
        }
        return MonitorRowOrder.sorted(grouped, using: sortOrder)
    }

    private func groupRow(_ group: RowArrangement.Group, rows: [MonitorRow], servers: [MonitorRow], history: [RuleRate], grouping: ConnectionGrouping) -> MonitorRow {
        let key = cache.groups.values[Int(group.number)], first = rows[Int(group.first)]
        let app = first.app, geo = first.shared?.connection.endpoint.geo
        let title = switch grouping {
        case .apps, .flat: app?.name ?? ""
        case .domains: key
        case .countries: geo?.countryTitle ?? tr("Unknown Location")
        case .direction: first.shared?.connection.direction.title ?? ""
        case .network: ConnectionGrouping.networkTitle(key)
        case .helper: app.map(ConnectionGrouping.helperTitle) ?? ""
        }
        let place = group.first_located == RowArrangement.none ? nil : rows[Int(group.first_located)].shared?.connection.endpoint.geo
        let location = group.connections == 0 ? "" : GroupLocation.text(
            connections: Int(group.connections), located: Int(group.located), countries: Int(group.countries), places: Int(group.places),
            cities: Int(group.cities), first: place, groupedByCountry: grouping == .countries)
        return MonitorRow(.init(
            id: "\(grouping.rawValue):\(key)", kind: .group, grouping: grouping, title: title, subtitle: nil,
            app: grouping == .apps ? app : nil, countryCode: grouping == .countries ? key : nil,
            verdict: group.denied == 0 ? (group.would_deny ? .wouldDeny : .allowed) : (group.denied == group.connections ? .denied : .mixed), location: location,
            port: 0, portText: "", sent: group.sent, received: group.received,
            lastSeen: group.connections == 0 ? .distantPast : Date(timeIntervalSinceReferenceDate: group.last), isLive: group.live, isIncoming: false,
            childCount: servers.count, servers: servers, undecidedCount: Int(group.undecided),
            countryCodes: [group.flags.0, group.flags.1, group.flags.2].compactMap(RowArrangement.country),
            rate: RuleRate(up: group.up, down: group.down), history: history))
    }

    private func displayName(_ c: SharedConnection) -> String {
        if let host = c.connection.endpoint.host { return host }
        if let name = resolvedHosts[c.connection.endpoint.ip], !name.isEmpty { return name }
        return c.connection.endpoint.ip
    }

    private static func serverRow(_ shared: SharedConnection, title: String, grouping: ConnectionGrouping) -> MonitorRow.Fields {
        let c = shared.connection, geo = c.endpoint.geo
        var row = MonitorRow.Fields(
            id: c.id, kind: .server, grouping: grouping, title: title,
            subtitle: grouping == .apps ? nil : c.app.name, app: c.app, countryCode: geo?.countryCode,
            verdict: c.isDenied ? .denied : (c.verdict.wouldHave == .deny ? .wouldDeny : .allowed),
            location: location(of: geo),
            port: Int(c.servicePort), portText: PortServices.display(c.servicePort, transport: c.endpoint.transport.title), sent: c.bytesSent, received: c.bytesReceived,
            lastSeen: c.lastSeen, isLive: c.isLive, isIncoming: c.direction == .incoming, childCount: 0, shared: shared)
        if let geo, !geo.isLocal, geo.countryCode != "??" { row.countryCodes = [geo.countryCode] }
        return row
    }
}
