import Foundation
import ENGFCore

extension AppModel {
    public func shortcutConnections(app query: String?, liveOnly: Bool, limit: Int) throws -> [String] {
        let wanted = try shortcutAppIDs(query)
        return connections
            .filter { (wanted?.contains($0.app.id) ?? true) && (!liveOnly || $0.isLive) }
            .sorted { $0.lastSeen > $1.lastSeen }
            .prefix(max(0, limit))
            .map { describe($0) }
    }

    public func shortcutBlocked(app query: String?, minutes: Int, limit: Int) throws -> [String] {
        let wanted = try shortcutAppIDs(query)
        return recentlyBlocked(within: TimeInterval(max(1, minutes)) * 60)
            .filter { wanted?.contains($0.app.id) ?? true }
            .sorted { $0.lastSeen > $1.lastSeen }
            .prefix(max(0, limit))
            .map { describe($0, isRefusal: true) }
    }

    public func shortcutStatistics(app query: String?, range: TrafficRange) throws -> [String] {
        let wanted = try shortcutAppIDs(query)
        let totals: [TrafficTotals] = wanted.map { ids in ids.map { trafficReport(range: range, appID: $0).totals } }
            ?? [trafficReport(range: range).totals]
        var lines = [
            range.title,
            tr("Received: \(Formatting.bytes(totals.reduce(0) { $0 + $1.bytesIn }))"),
            tr("Sent: \(Formatting.bytes(totals.reduce(0) { $0 + $1.bytesOut }))"),
            tr("Connections: \(totals.reduce(0) { $0 + $1.connections })"),
            tr("Denied: \(totals.reduce(0) { $0 + $1.denied })"),
        ]
        if wanted == nil {
            lines += allApplicationTraffic(range: range, appID: nil).prefix(5)
                .map { "\($0.app.name): \(Formatting.bytes($0.total))" }
        }
        return lines
    }

    @discardableResult
    public func shortcutDeny(app query: String, _ span: TemporarySpan) throws -> String {
        try requireUnlocked()
        try requireReading()
        let matches = knownApps(matching: query, exactly: true)
        guard !matches.isEmpty else { throw ShortcutError.unknownApplication }
        for app in matches { decideTemporarily(.deny, forApp: app, span) }
        auditShortcut("deny \(query) \(span.title)")
        let names = matches.map(\.name).joined(separator: ", ")
        return switch span {
        case .fiveMinutes: tr("Denied \(names), for 5 minutes")
        case .untilLogout: tr("Denied \(names), until logout")
        }
    }

    private func shortcutAppIDs(_ query: String?) throws -> Set<String>? {
        guard settings.shortcutsMayReadConnections, !isContentHidden else { throw ShortcutError.readingNotAllowed }
        guard let query, !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        var matches = knownApps(matching: query, exactly: true)
        if matches.isEmpty { matches = knownApps(matching: query, exactly: false) }
        guard !matches.isEmpty else { throw ShortcutError.unknownApplication }
        return Set(matches.map(\.id))
    }

    func knownApps(matching query: String, exactly: Bool) -> [AppIdentity] {
        let wanted = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !wanted.isEmpty else { return [] }
        let apps = Dictionary(connections.map { ($0.app.id, $0.app) }, uniquingKeysWith: { first, _ in first }).values
        return apps.filter { app in
            exactly ? app.name.lowercased() == wanted || app.bundleID?.lowercased() == wanted : app.name.lowercased().contains(wanted)
        }
        .sorted { $0.name < $1.name }
    }

    private func describe(_ c: Connection, isRefusal: Bool = false) -> String {
        let state = isRefusal || c.wasRefused && !c.isLive ? tr("blocked##connection") : c.isLive ? tr("live") : tr("closed")
        return [c.app.name, "\(c.endpoint.displayHost):\(c.endpoint.port)", c.endpoint.transport.wireProtocol.title,
                c.direction == .incoming ? tr("incoming") : tr("outgoing"), state,
                tr("sent \(Formatting.bytes(c.bytesSent))"), tr("received \(Formatting.bytes(c.bytesReceived))")].joined(separator: ", ")
    }
}
