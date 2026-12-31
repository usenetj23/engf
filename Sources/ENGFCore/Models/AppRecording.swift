import Foundation

public struct AppRecording: Sendable, Equatable {
    public static let durations: [TimeInterval] = [300, 900, 3_600]

    struct Baseline: Sendable, Equatable { var bytesSent: UInt64; var bytesReceived: UInt64; var count: Int; var wasLive: Bool }

    public let app: AppIdentity
    public let started: Date
    public let duration: TimeInterval
    let baseline: [String: Baseline]

    public init(app: AppIdentity, started: Date, duration: TimeInterval, connections: [Connection]) {
        self.app = app; self.started = started; self.duration = duration
        baseline = connections.filter { $0.app.id == app.id }
            .reduce(into: [:]) { $0[$1.id] = Baseline(bytesSent: $1.bytesSent, bytesReceived: $1.bytesReceived, count: $1.connectionCount,
                                                       wasLive: $1.isLive) }
    }

    public var endsAt: Date { started.addingTimeInterval(duration) }
    public func isDue(at now: Date) -> Bool { now >= endsAt || now < started }
    public func remaining(at now: Date) -> TimeInterval { max(0, min(duration, endsAt.timeIntervalSince(now))) }

    public func report(connections: [Connection], ended: Date, activity: [String: Date] = [:]) -> AppRecordingReport {
        let entries = connections.filter { $0.app.id == app.id && $0.lastSeen >= started }.compactMap { c -> AppRecordingReport.Entry? in
            let before = baseline[c.id]
            let sent = c.bytesSent >= (before?.bytesSent ?? 0) ? c.bytesSent - (before?.bytesSent ?? 0) : c.bytesSent
            let received = c.bytesReceived >= (before?.bytesReceived ?? 0) ? c.bytesReceived - (before?.bytesReceived ?? 0) : c.bytesReceived
            let count = max(0, c.connectionCount - (before?.count ?? 0))
            if before != nil, sent == 0, received == 0, count == 0, !c.isLive { return nil }
            return AppRecordingReport.Entry(
                host: c.endpoint.host, address: c.endpoint.ip, port: c.servicePort, transport: c.endpoint.transport.title,
                direction: c.direction.storedTitle, countryCode: c.endpoint.geo?.countryCode, country: c.endpoint.geo?.country,
                verdict: c.verdict.action.storedTitle, reason: c.verdict.reason, connections: max(count, before == nil ? 1 : 0),
                bytesSent: sent, bytesReceived: received, firstSeen: firstSeen(c, before: before, activity: activity[c.id]),
                lastSeen: c.lastSeen)
        }.sorted { ($0.bytesSent + $0.bytesReceived, $1.address) > ($1.bytesSent + $1.bytesReceived, $0.address) }
        return AppRecordingReport(appName: app.name, appID: app.id, bundleID: app.bundleID, path: app.path,
                                  started: started, ended: min(ended, endsAt), entries: entries)
    }

    func firstSeen(_ c: Connection, before: Baseline?, activity: Date?) -> Date {
        let floor = max(c.firstSeen, started)
        if before?.wasLive == true { return floor }
        guard let activity else { return floor }
        return min(max(activity, floor), max(c.lastSeen, floor))
    }

    public func firstActivity(_ known: Date?, at: Date) -> Date? {
        guard at >= started, at <= endsAt else { return known }
        return known.map { min($0, at) } ?? at
    }
}

public struct AppRecordingReport: Sendable, Equatable, Codable, Identifiable {
    public struct Entry: Sendable, Equatable, Codable {
        public var host: String?
        public var address: String
        public var port: UInt16
        public var transport: String
        public var direction: String
        public var countryCode: String?
        public var country: String?
        public var verdict: String
        public var reason: String
        public var connections: Int
        public var bytesSent: UInt64
        public var bytesReceived: UInt64
        public var firstSeen: Date
        public var lastSeen: Date
    }

    public var id: Date { started }
    public var appName: String
    public var appID: String
    public var bundleID: String?
    public var path: String
    public var started: Date
    public var ended: Date
    public var entries: [Entry]
    public var advice: [String] = []

    public var hosts: Set<String> { Set(entries.map { $0.host ?? $0.address }) }
    public var countries: [String] { Set(entries.compactMap { $0.countryCode ?? $0.country }).sorted() }
    public var bytesSent: UInt64 { entries.reduce(0) { $0 + $1.bytesSent } }
    public var bytesReceived: UInt64 { entries.reduce(0) { $0 + $1.bytesReceived } }

    public var suggestedName: String {
        let stamp = DateFormatter()
        stamp.locale = Locale(identifier: "en_US_POSIX")
        stamp.dateFormat = "yyyy-MM-dd HHmm"
        let safe = appName.map { $0.isLetter || $0.isNumber || $0 == " " || $0 == "." || $0 == "-" ? $0 : "_" }
        return "eNGF recording \(String(safe)) \(stamp.string(from: started))"
    }

    public func json() throws -> Data {
        struct Document: Encodable {
            var application: [String: String?]
            var started: Date, ended: Date
            var summary: Summary
            var connections: [Entry]
            var suggestions: [String]?
        }
        struct Summary: Encodable { var hosts: Int; var countries: [String]; var bytesSent: UInt64; var bytesReceived: UInt64 }
        let document = Document(application: ["name": appName, "id": appID, "bundleID": bundleID, "path": path],
                                started: started, ended: ended,
                                summary: Summary(hosts: hosts.count, countries: countries, bytesSent: bytesSent, bytesReceived: bytesReceived),
                                connections: entries, suggestions: advice.isEmpty ? nil : advice)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(document)
    }

    public func markdown() -> String {
        let stamp = ISO8601DateFormatter()
        func cell(_ text: String) -> String { text.replacingOccurrences(of: "|", with: "\\|").replacingOccurrences(of: "\n", with: " ") }
        var lines = ["# eNGF recording: \(appName)", "",
                     "- Application: \(appName) (\(bundleID ?? appID))",
                     "- Path: \(path)",
                     "- From: \(stamp.string(from: started))",
                     "- To: \(stamp.string(from: ended))",
                     "- Hosts: \(hosts.count)",
                     "- Countries: \(countries.isEmpty ? "none" : countries.joined(separator: ", "))",
                     "- Sent: \(Formatting.bytes(bytesSent)), received: \(Formatting.bytes(bytesReceived))", ""]
        if !advice.isEmpty { lines += ["## Suggested", ""] + advice.map { "- \(cell($0))" } + [""] }
        if entries.isEmpty {
            lines.append("The application made no connections in this time.")
        } else {
            lines += ["| Host | Address | Port | Protocol | Direction | Country | Verdict | Connections | Sent | Received | First seen | Last seen |",
                      "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
            for e in entries {
                lines.append("| " + [cell(e.host ?? ""), cell(e.address), String(e.port), e.transport, e.direction,
                                      cell(e.countryCode ?? e.country ?? ""), e.verdict, String(e.connections),
                                      Formatting.bytes(e.bytesSent), Formatting.bytes(e.bytesReceived),
                                      stamp.string(from: e.firstSeen), stamp.string(from: e.lastSeen)].joined(separator: " | ") + " |")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }
}
