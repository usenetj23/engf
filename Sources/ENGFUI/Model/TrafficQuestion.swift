import Foundation
import ENGFCore

nonisolated struct TrafficLookup: Equatable {
    enum Subject: String, CaseIterable { case applications, servers, countries, total }
    enum Order: String, CaseIterable { case data, received, sent, connections }

    var subject: Subject
    var range = TrafficRange.h24
    var order = Order.data
    var app: String?
    var server: String?
    var country: String?
    var onlyBlocked = false

    static let instructions = """
        You turn a question, in any language, about the network traffic of a Mac into one lookup. You do not answer the question. \
        Reply with one JSON object and nothing else.
        "show" (required): "applications", "servers", "countries" or "total", for what the question wants listed; "total" for one sum.
        "range": "h1" (last hour), "h24", "d7", "d30" or "m12" (last 12 months). "h24" when the question names no time.
        "order": "data", "received", "sent" or "connections", for what counts as most.
        "app": only this application, by the name the question gives it, in its basic form.
        "server": only this domain and its subdomains, written in full, such as "google.com", or this IP address.
        "country": only this country, as a two letter code.
        "blocked": true for only blocked connections.
        Leave out what the question does not ask for. If no such lookup can answer it, reply with {"unclear": "a short question to the user"}.
        """

    private static let fields: Set<String> = ["show", "range", "order", "app", "server", "country", "blocked"]

    init(reply: String) throws {
        guard let object = ModelReply.json(in: reply) as? [String: Any] else { throw RulePaste.Failure(tr("The model gave no lookup. Try other words.")) }
        if let question = object["unclear"] as? String { throw RulePaste.Failure(tr("The model asks: \(String(question.prefix(300)))")) }
        if let other = object.keys.filter({ !Self.fields.contains($0) }).min() { throw RulePaste.Failure(tr("The model used the unknown field “\(other)”.")) }
        func value<T>(_ field: String, _ read: (Any) -> T?) throws -> T? {
            guard let written = object[field] else { return nil }
            guard let value = read(written) else { throw RulePaste.Failure(tr("The model gave a wrong value for “\(field)”.")) }
            return value
        }
        func name(_ written: Any) -> String? {
            guard let text = written as? String, text.count <= 100, !text.contains(where: { $0 == "\"" || $0 == "\\" || $0.isNewline }) else { return nil }
            let trimmed = text.trimmingCharacters(in: .whitespaces)
            return trimmed.isEmpty ? nil : trimmed
        }
        guard let subject = try value("show", { ($0 as? String).flatMap(Subject.init) }) else {
            throw RulePaste.Failure(tr("The model did not say what to show. Try other words."))
        }
        self.subject = subject
        range = try value("range") { ($0 as? String).flatMap(TrafficRange.init).flatMap { [.h1, .h24, .d7, .d30, .m12].contains($0) ? $0 : nil } } ?? .h24
        order = try value("order") { ($0 as? String).flatMap(Order.init) } ?? .data
        app = try value("app", name)
        server = try value("server") { name($0).flatMap { host in
            if IPAddress(host) != nil { return host }
            let labels = DomainName.normalize(host).split(separator: ".", omittingEmptySubsequences: false)
            let isDomain = labels.count > 1 && labels.allSatisfy { !$0.isEmpty && $0.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" } }
            return isDomain ? labels.joined(separator: ".") : nil
        } }
        country = try value("country") { name($0).flatMap { $0.count == 2 && $0.allSatisfy { $0.isASCII && $0.isLetter } ? $0.uppercased() : nil } }
        onlyBlocked = try value("blocked") { $0 as? Bool } ?? false
        if onlyBlocked { order = .connections }
    }

    var search: String {
        [server.map { (IPAddress($0) == nil ? "host" : "ip") + ":\"\($0)\"" }, country.map { "country:\"\($0)\"" }, onlyBlocked ? "verdict:deny" : nil]
            .compactMap(\.self).joined(separator: " ")
    }

    func title(app: String?, filter: String?) -> String {
        let what = switch (subject, order) {
        case (.total, _): tr("Total")
        case (.applications, .data): tr("Applications by data")
        case (.applications, .received): tr("Applications by data received")
        case (.applications, .sent): tr("Applications by data sent")
        case (.applications, .connections): tr("Applications by connections")
        case (.servers, .data): tr("Servers by data")
        case (.servers, .received): tr("Servers by data received")
        case (.servers, .sent): tr("Servers by data sent")
        case (.servers, .connections): tr("Servers by connections")
        case (.countries, .data): tr("Countries by data")
        case (.countries, .received): tr("Countries by data received")
        case (.countries, .sent): tr("Countries by data sent")
        case (.countries, .connections): tr("Countries by connections")
        }
        let only = [app, server, country.map(CountryCatalog.name(of:)), onlyBlocked ? tr("blocked") : nil].compactMap(\.self)
        return ([what] + only + [range.phrase] + (filter.map { [tr("filtered: \($0)")] } ?? [])).joined(separator: ", ")
    }
}

nonisolated struct TrafficAnswer: Equatable {
    struct Row: Equatable, Identifiable {
        let id: Int
        let name: String
        let received: UInt64
        let sent: UInt64
        let connections: Int
        let blocked: Int
    }

    let lookup: TrafficLookup
    let app: AppIdentity?
    let title: String
    let rows: [Row]
    let count: Int
    let keptDays: Int?
}

extension AppModel {
    static let trafficAnswerRows = 10

    func answer(trafficQuestion question: String) async throws -> TrafficAnswer {
        let reply = try await askModel(question, instructions: TrafficLookup.instructions)
        return try answer(TrafficLookup(reply: reply))
    }

    func answer(_ lookup: TrafficLookup) throws -> TrafficAnswer {
        if lookup.country != nil || lookup.subject == .countries, !settings.showLocations {
            throw RulePaste.Failure(tr("Countries are not shown: locations are off in Settings."))
        }
        var list = connectionsSince(Date().addingTimeInterval(-lookup.range.duration))
        let scope = viewScope
        if scope.isActive { list = list.narrowed { scope.matches($0) } }
        if settings.monitorHidesLoopback { list = list.narrowed { !ListeningSocket.isLoopback($0.endpoint.ip) } }
        let app = try lookup.app.map { try Self.application(called: $0, among: ConnectionSums(list, in: connectionTotals).by(.app).map(\.sample.app)) }
        if let ref = app?.ref() { list = list.narrowed { MonitorViewModel.matchesFocus(ref, $0.app) } }
        list = searched(list, by: ConnectionQuery.parse(lookup.search))
        let sums = sums(of: list, in: lookup.range)
        let found: [(name: String, sum: ConnectionSums.Sum)] = switch lookup.subject {
        case .applications: sums.by(.app).map { ($0.sample.app.name, $0) }
        case .servers: sums.by(.peer).map { ($0.sample.endpoint.displayHost, $0) }
        case .countries: sums.by(.country).map { ($0.sample.endpoint.geo.map { CountryCatalog.name(of: $0.countryCode) } ?? tr("Unknown"), $0) }
        case .total: sums.by(.all).map { (tr("Total"), $0) }
        }
        func amount(_ sum: ConnectionSums.Sum) -> UInt64 {
            switch lookup.order {
            case .data: sum.bytesReceived &+ sum.bytesSent
            case .received: sum.bytesReceived
            case .sent: sum.bytesSent
            case .connections: UInt64(max(0, sum.connections))
            }
        }
        let ranked = found.sorted { (amount($1.sum), $0.name) < (amount($0.sum), $1.name) }
        let rows = ranked.prefix(Self.trafficAnswerRows).enumerated().map { index, item in
            TrafficAnswer.Row(id: index, name: item.name, received: item.sum.bytesReceived, sent: item.sum.bytesSent,
                              connections: item.sum.connections, blocked: item.sum.denied)
        }
        let kept = settings.historyRetentionDays
        return TrafficAnswer(lookup: lookup, app: app, title: lookup.title(app: app?.name, filter: scope.isActive ? scope.summary : nil), rows: rows, count: ranked.count, keptDays: Double(kept) * 86_400 < lookup.range.duration ? kept : nil)
    }

    private static func application(called name: String, among apps: [AppIdentity]) throws -> AppIdentity {
        let exact = apps.filter { $0.name.localizedCaseInsensitiveCompare(name) == .orderedSame || $0.path == name || $0.bundleID == name }
        let found = exact.isEmpty ? apps.filter { $0.name.lowercased().split(separator: " ").contains(Substring(name.lowercased())) } : exact
        guard let app = found.first else { throw RulePaste.Failure(tr("No application called “\(name)” has traffic in this period.")) }
        guard found.count == 1 else {
            let names = exact.isEmpty ? found.map(\.name) : found.map(\.path)
            throw RulePaste.Failure(tr("More than one application matches “\(name)”: \(names.prefix(5).joined(separator: ", ")). Ask with one of them."))
        }
        return app
    }

    func showInMonitor(_ answer: TrafficAnswer) {
        monitorSpan = nil
        monitorRange = answer.lookup.range
        monitorFilter = MonitorFilter()
        navigate(to: .networkMonitor, search: answer.lookup.search)
        searchText = answer.lookup.search
        monitorFocusApp = answer.app?.ref()
    }
}
