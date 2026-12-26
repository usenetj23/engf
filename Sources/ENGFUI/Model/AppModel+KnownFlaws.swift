import Foundation
import ENGFCore

public nonisolated struct ProgramFlaws: Sendable, Hashable {
    public var program: ProgramVersion
    public var report: FlawReport?

    public var isWarning: Bool { report?.isWarning == true }
    public var updateCommand: String? {
        guard let report, report.branch == nil ? report.isWarning : report.isBehind else { return nil }
        return program.updateCommand(for: report.branch)
    }

    public var note: String? { report?.headline.map { "\(program.title): \($0)" } }
}

extension AppModel {
    func knownFlaws(of app: AppIdentity) async -> ProgramFlaws? {
        await Self.read(app, lists: settings.checksKnownFlaws ? flawLists : FlawLists(), day: clock())
    }

    @concurrent private static func read(_ app: AppIdentity, lists: FlawLists, day: Date) async -> ProgramFlaws? {
        ProgramVersion.read(app).map { ProgramFlaws(program: $0, report: lists.report(on: $0, day: day)) }
    }


    func knownFlawsSettingChanged() {
        guard isLoaded else { return }
        if settings.checksKnownFlaws { refreshFlawListsIfDue() }
        serviceFlaws = [:]
        refreshNewServerWatches()
    }

    func refreshFlawListsIfDue(now: Date = Date()) {
        refreshFlawLists(FlawFeed.allCases.filter { flawLists.isDue($0, now: now) }, now: now)
    }

    func updateFlawLists() { refreshFlawLists(FlawFeed.allCases, now: Date()) }

    private func refreshFlawLists(_ due: [FlawFeed], now: Date) {
        guard isLoaded, settings.checksKnownFlaws, !isRefreshingFlawLists, !due.isEmpty else { return }
        isRefreshingFlawLists = true
        let fetch = fetchFlawList
        let known = due.map { feed in (feed, flawLists[feed].flatMap { $0.kept == nil || $0.validators.isEmpty ? nil : $0.validators }) }
        Task { [weak self] in
            var results: [(FlawFeed, Result<(Data, BlocklistDownload.Validators), Error>)] = []
            for (feed, validators) in known {
                guard self?.settings.checksKnownFlaws == true else { break }
                do { results.append((feed, .success(try await fetch(feed, validators)))) } catch { results.append((feed, .failure(error))) }
            }
            self?.applyFlawLists(results, at: now)
        }
    }

    func applyFlawLists(_ results: [(FlawFeed, Result<(Data, BlocklistDownload.Validators), Error>)], at now: Date) {
        isRefreshingFlawLists = false
        var lists = flawLists
        for (feed, result) in results { lists.record(feed, result, at: now) }
        for failure in lists.failures { log.error("known flaws list failed: \(failure, privacy: .public)") }
        flawLists = lists
        if let data = try? JSONEncoder().encode(lists) { persist(.setting(StoreKey.flawLists, String(decoding: data, as: UTF8.self))) }
        serviceFlaws = [:]
        refreshNewServerWatches()
    }


    func refreshServiceFlaws() async {
        let paths = Dictionary(localServices.map { ($0.id, $0.pid) }, uniquingKeysWith: { first, _ in first })
        let lists = settings.checksKnownFlaws ? flawLists : FlawLists()
        let (byService, found) = await Self.read(paths, known: serviceFlaws, lists: lists, day: clock())
        guard !Task.isCancelled, lists == (settings.checksKnownFlaws ? flawLists : FlawLists()) else { return }
        if servicePaths != byService { servicePaths = byService }
        if serviceFlaws != found { serviceFlaws = found }
    }

    @concurrent private static func read(_ services: [LocalService.ID: Int32], known: [String: ProgramFlaws], lists: FlawLists,
                                         day: Date) async -> ([LocalService.ID: String], [String: ProgramFlaws]) {
        let paths = services.compactMapValues { AppIdentityResolver.executablePath(pid: $0) }
        var found: [String: ProgramFlaws] = [:]
        for path in Set(paths.values) {
            if let kept = known[path] { found[path] = kept; continue }
            guard !ProgramVersion.isInAppleFolder(path) else { continue }
            found[path] = await read(AppIdentity(name: "", path: path, signing: CodeSigning(kind: .unsigned)), lists: lists, day: day)
        }
        return (paths, found)
    }

    func flaws(of service: LocalService) -> ProgramFlaws? { servicePaths[service.id].flatMap { serviceFlaws[$0] } }


    func refreshNewServerWatches() {
        guard isLoaded else { return }
        newServerWatchTask?.cancel()
        guard asksAboutNewServers else { return applyNewServerWatches([]) }
        newServerWatchTask = Task { [weak self] in
            guard let self, let watches = await self.currentServerWatches(), !Task.isCancelled, self.asksAboutNewServers else { return }
            self.applyNewServerWatches(watches)
        }
    }

    private var asksAboutNewServers: Bool { settings.checksKnownFlaws && settings.asksNewServersOfFlawed && !flawLists.isEmpty }

    func currentServerWatches() async -> [ServerWatch]? {
        guard asksAboutNewServers else { return [] }
        let seen = Dictionary((flows.values.map(\.app) + ledger.apps.values).map { ($0.path, $0) }, uniquingKeysWith: { first, _ in first })
        var watches: [ServerWatch] = []
        for app in await Self.exploited(among: Array(seen.values), lists: flawLists, day: clock()) {
            guard let known = await serversUsed(by: app) else { return nil }
            watches.append(ServerWatch(path: app.path, known: known))
        }
        return watches
    }

    private func serversUsed(by app: AppIdentity) async -> [String]? {
        do {
            let logged = try await store.allowedServers(of: app.id, path: app.path)
            let recent = flows.values.lazy.filter { $0.app.path == app.path && $0.direction == .outgoing && $0.verdict.action == .allow }
            return recent.flatMap { [$0.endpoint.displayHost, $0.endpoint.ip] } + logged
        } catch {
            log.error("servers of a program with a flaw not read: \(error.localizedDescription, privacy: .public)")
            return nil
        }
    }

    @concurrent private static func exploited(among apps: [AppIdentity], lists: FlawLists, day: Date) async -> [AppIdentity] {
        apps.filter { app in
            ProgramVersion.read(app).flatMap { lists.report(on: $0, day: day) }?.exploited.isEmpty == false
        }.sorted { $0.path < $1.path }
    }

    private func applyNewServerWatches(_ watches: [ServerWatch]) {
        guard watches != newServerWatches else { return }
        newServerWatches = watches
        pushConfiguration()
    }
}
