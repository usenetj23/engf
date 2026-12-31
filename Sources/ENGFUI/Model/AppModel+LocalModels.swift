import Foundation
import ENGFCore

extension AppModel {
    func refreshLocalModels(_ range: TrafficRange) async {
        localModels = await localModelReport(range)
    }

    private struct Search: Sendable {
        var models: LocalModels
        var programs: [LocalModels.Program]
        var links: [Int: LocalModels.Links]
        var rules: [Int: [UUID]]
        var share: LocalModels.Share
        var end: ConnectionList
    }

    func localModelReport(_ range: TrafficRange, identify: @escaping @Sendable (Int32) -> AppIdentity? = AppModel.runningProgram) async -> LocalModelReport {
        let list = connections, now = clock()
        let ruled = rules.filter { $0.mark == .limitedModel }.compactMap { rule in
            rule.appRef.map { (rule.id, LocalModels.Program($0.program(running: rule.condition.script))) }
        }
        let search = await Self.findLocalModels(in: list, since: now.addingTimeInterval(-range.duration), ruled: ruled, services: localServices, identify: identify)
        noteLinks(search, now: now)
        let others = Set(modelLinks.values.flatMap { [$0.clients.keys, $0.servers.keys] }.joined()).sorted()
        let theirs = await Self.share(of: others, in: search.end)
        let (servers, totals, own) = await Self.addUp(search.share, sums(of: search.share.list, in: range), theirs, sums(of: theirs.list, in: range))
        let traffic = Dictionary(zip(others, own), uniquingKeysWith: { first, _ in first })
        let series = ledger.series(range, now: now)
        let rows = search.models.models.enumerated().map { place, found in
            let links = modelLinks[found.id] ?? .init()
            func shown(_ programs: [String: LocalModelReport.Client]) -> [LocalModelReport.Client] {
                programs.values.map { client in
                    var client = client
                    client.total = traffic[client.id] ?? nil
                    return client
                }.sorted { ($0.app.name, $0.id) < ($1.app.name, $1.id) }
            }
            return LocalModelReport.Row(model: found, total: totals[place], servers: servers[place] ?? [], ports: search.links[place]?.ports ?? [],
                                        clients: shown(links.clients), localServers: shown(links.servers), rules: search.rules[place] ?? [])
        }
        return LocalModelReport(range: range, rows: rows.sorted { ($0.model.name, $0.id) < ($1.model.name, $1.id) },
                                recorded: series.count { $0.connections > 0 || $0.bytesIn > 0 || $0.bytesOut > 0 }, parts: series.count,
                                since: flowTrafficSince.flatMap { since in series.first.flatMap { since > $0.bucketStart ? since : nil } },
                                bytesSince: flowTrafficSince)
    }

    private func noteLinks(_ search: Search, now: Date) {
        var next = modelLinks.filter { id, _ in search.models.models.contains { $0.id == id } }
        for (place, links) in search.links where search.models.models.indices.contains(place) {
            let id = search.models.models[place].id
            func seen(_ programs: [Int]) -> [LocalModelReport.Client] { programs.filter(search.programs.indices.contains).map { .init(app: search.programs[$0].app, lastSeen: now) } }
            next[id, default: .init()].note(clients: seen(links.clients), servers: seen(links.servers))
        }
        modelLinks = next
    }

    nonisolated private static let resolver = AppIdentityResolver()

    nonisolated static func runningProgram(_ pid: Int32) -> AppIdentity? {
        guard let path = AppIdentityResolver.executablePath(pid: pid) else { return nil }
        var app = resolver.identity(executablePath: path)
        app.script = InterpreterScript.shared.script(pid: pid, executable: path)
        return app
    }

    @concurrent private static func findLocalModels(in list: ConnectionList, since: Date, ruled: [(UUID, LocalModels.Program)], services: [LocalService],
                                                       identify: @Sendable (Int32) -> AppIdentity?) async -> Search {
        let (seen, places) = LocalModels.programs(of: list)
        var programs = seen + ruled.map(\.1), known: [Int32: Int] = [:]
        func place(_ pid: Int32, _ service: LocalService? = nil) -> Int? {
            if service == nil, let place = known[pid] { return place }
            guard let app = identify(pid) else { return nil }
            programs.append(.init(app, command: service?.command, isListening: service != nil))
            known[pid] = programs.count - 1
            return programs.count - 1
        }
        let listening = services.compactMap { service in place(service.pid, service).map { (service, $0) } }
        let listeners = listening.map { service, program in
            LocalModels.Listener(program: program, port: service.port, isOpen: service.reachableFromNetwork,
                                 clients: Set(service.clients.compactMap(\.pid)).sorted().compactMap { place($0) })
        }
        var models = LocalModels(among: programs)
        models.readPrograms(resolver)
        let rules = Dictionary(grouping: ruled.indices.compactMap { i in models.model(ofProgram: seen.count + i).map { ($0.model, ruled[i].0) } }, by: \.0)
        let end = list[..<list.partitionPoint { $0.lastSeen < since }]
        return Search(models: models, programs: programs, links: models.links(listeners), rules: rules.mapValues { $0.map(\.1) },
                      share: models.share(of: end, places: Array(places.prefix(end.count))), end: end)
    }

    @concurrent private static func share(of applications: [String], in list: ConnectionList) async -> LocalModels.Share {
        LocalModels.share(ofApplications: applications, in: list)
    }

    @concurrent private static func addUp(_ share: LocalModels.Share, _ sums: ConnectionSums, _ others: LocalModels.Share, _ otherSums: ConnectionSums) async
        -> (servers: [Int: [LocalModels.Server]], totals: [Int: LocalModels.Total], others: [LocalModels.Total?]) {
        let (servers, totals) = LocalModels.traffic(share, sums), theirs = LocalModels.traffic(others, otherSums).totals
        return (servers, totals, (0..<((theirs.keys.max() ?? -1) + 1)).map { theirs[$0] })
    }


    func controlLocalModels(_ call: ControlCall) async throws -> String {
        guard let range = TrafficRange(rawValue: call.option("range") ?? TrafficRange.d7.rawValue) else {
            throw ControlFailure.usage("--range is one of \(TrafficRange.allCases.map(\.rawValue).joined(separator: ", ")).")
        }
        let report = await localModelReport(range), switches = localModelSwitches(report.rows)
        func amount(_ row: LocalModelReport.Row, _ value: (LocalModels.Total) -> UInt64, isSeen: (LocalModels.Total) -> Bool) -> ControlValue {
            guard row.model.isExact else { return .none }
            guard let total = row.total, isSeen(total) else { return call.json ? .none : .text("nothing seen") }
            return .number(Int64(clamping: value(total)))
        }
        return ControlOutput.table(columns: ["model", "program", "script", "told-apart", "sent", "received", "local-sent", "local-received", "blocked", "blocked-at-least",
                                             "outgoing-blocked", "started-programs", "not-blocked-because", "recorded", "period", "bytes-recorded-since"], rows: report.rows.map { row in
            [.text(row.model.name), .text(row.model.place), row.model.script.map { .text($0) } ?? .none, .flag(row.model.isExact),
             amount(row, \.sent) { $0.servers > 0 }, amount(row, \.received) { $0.servers > 0 },
             amount(row, \.localSent) { $0.localServers > 0 }, amount(row, \.localReceived) { $0.localServers > 0 },
             amount(row, { UInt64($0.blocked) }) { $0.blocked > 0 }, .flag(row.total?.isAtLeast == true),
             .flag(switches[row.id]?.isHeld == true), .text(row.model.reach.code),
             switches[row.id]?.decision.reason.code.map { .text($0) } ?? .none, .number(Int64(report.recorded)), .number(Int64(report.parts)),
             report.bytesSince.map { .text($0.formatted(.iso8601)) } ?? .none]
        }, json: call.json)
    }
}

private extension LocalModelLimit.Reason {
    var code: String? {
        switch self {
        case .none: nil
        case .sharedProgram: "shared-program"
        case .movingScript: "moving-script"
        case .noProgram: "no-program"
        case .noGroup: "no-group"
        case .notFiltering: "not-filtering"
        case .otherMac: "other-mac"
        case .sectionOff: "section-off"
        case .groupOff: "group-off"
        case .profile: "not-in-profile"
        case .notApplied: "not-applied"
        case .oldProgram: "program-changed"
        case .stillAllowed: "another-rule-first"
        case .stillOpen: "still-open"
        }
    }
}

private extension LocalModel.Reach {
    var code: String {
        switch self {
        case .started: "covered"
        case .unsure: "not-always-covered"
        case .itself: "not-covered"
        }
    }
}

private extension AppRef {
    func program(running script: ScriptRef?) -> AppIdentity {
        let kind: CodeSigning.Kind = identifyBy == .path ? .adHoc : teamID == nil ? .appleSystem : .developerID
        var app = AppIdentity(name: name, letter: letter, tileHex: tileHex, bundleID: bundleID, path: path ?? "", signing: CodeSigning(kind: kind, teamID: teamID))
        app.script = script
        return app
    }
}
