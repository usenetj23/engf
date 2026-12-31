import ENGFCore
import Foundation

public nonisolated struct NVDRecord: Codable, Sendable, Hashable {
    static let maximumAnswers = 100, maximumProducts = 500

    var products: [String: NVDProduct] = [:]
    var answers: [String: OnlineFlaws] = [:]

    mutating func add(_ answer: OnlineFlaws.Answer, _ key: String) {
        answers[key, default: OnlineFlaws()].add(answer)
        while answers.count > Self.maximumAnswers, let oldest = answers.min(by: { $0.value.checkedAt < $1.value.checkedAt }) { answers[oldest.key] = nil }
    }

    mutating func choose(_ product: NVDProduct?, for release: ProgramRelease) {
        if product != nil, products[release.key] == nil, products.count >= Self.maximumProducts, let any = products.keys.first { products[any] = nil }
        products[release.key] = product
    }

    func product(of release: ProgramRelease) -> NVDProduct? { release.product ?? products[release.key] }

    static func key(_ release: ProgramRelease) -> String { "\(release.key) \(release.version ?? "")" }
    static func key(_ engine: ProgramRelease.Engine) -> String { "engine \(engine.title)" }

    func answer(for release: ProgramRelease) -> OnlineFlaws? { answers[Self.key(release)] }
    func answer(for engine: ProgramRelease.Engine) -> OnlineFlaws? { answers[Self.key(engine)] }
}

public nonisolated struct ProgramCheck: Sendable, Hashable {
    public var flaws: ProgramFlaws?
    public var release: ProgramRelease?

    var asked: ProgramRelease? { release.flatMap { isSame && flaws?.report?.hasList == true ? nil : $0 } }
    var isRepeated: Bool { isSame && flaws?.report?.hasList != true }
    private var isSame: Bool { flaws != nil && flaws?.program.product.nvd == release?.product }
}

public nonisolated struct ProgramMark: Sendable, Hashable {
    public var count: Int
    public var isExploited: Bool

    init?(_ check: ProgramCheck, record: NVDRecord) {
        let answers = check.asked.map { [record.answer(for: $0), $0.engine.flatMap(record.answer(for:))].compactMap(\.self) } ?? []
        count = answers.reduce(check.flaws?.report?.flaws.count { !$0.mayApply } ?? 0) { $0 + $1.count }
        isExploited = check.flaws?.report?.exploited.isEmpty == false || answers.contains(where: \.hasExploited)
        if count == 0 { return nil }
    }
}

extension AppModel {
    func programCheck(of app: AppIdentity) async -> ProgramCheck {
        await Self.check(app, lists: settings.checksKnownFlaws ? flawLists : FlawLists(), day: clock())
    }

    @concurrent private static func check(_ app: AppIdentity, lists: FlawLists, day: Date) async -> ProgramCheck {
        ProgramCheck(flaws: ProgramVersion.read(app).map { ProgramFlaws(program: $0, report: lists.report(on: $0, day: day)) }, release: ProgramRelease.read(app))
    }

    func checkOnline(_ release: ProgramRelease) async {
        let key = release.key
        if let until = nvdPausedUntil, clock() < until {
            nvdProblems[key] = tr("The databases take no more questions until \(until.formatted(date: .omitted, time: .standard))")
            return
        }
        guard release.isPublic, nvdBusy.insert(key).inserted else { return }
        defer { nvdBusy.remove(key) }
        nvdProblems[key] = nil
        let round = nvdRound
        if let version = release.version {
            let product = await noting(key) { try await nvdProduct(of: release) } ?? nil
            guard round == nvdRound else { return }
            await ask(product, release.package, version, for: key, keptUnder: NVDRecord.key(release))
        }
        if round == nvdRound, let engine = release.engine, nvdPausedUntil.map({ clock() >= $0 }) ?? true {
            await ask(engine.product, engine.package, engine.version, for: key, keptUnder: NVDRecord.key(engine))
        }
    }

    func chooseNVDProduct(_ product: NVDProduct?, for release: ProgramRelease) async {
        nvd.choose(product, for: release)
        nvd.answers[NVDRecord.key(release)] = nil
        saveNVD()
        if product == nil { nvdCandidates[release.key] = nil }
        await checkOnline(release)
    }

    private func nvdProduct(of release: ProgramRelease) async throws -> NVDProduct? {
        if let known = nvd.product(of: release) { return known }
        let name = release.package == release.name ? release.name.split(separator: "/").last.map(String.init) ?? release.name : release.name
        let round = nvdRound, found = try await threatIntelFetcher.nvdCandidates(name: name, bundleID: release.bundleID)
        guard round == nvdRound else { return nil }
        nvdCandidates[release.key] = found
        if let sure = found.sure {
            nvd.choose(sure, for: release)
            saveNVD()
        }
        return found.sure
    }

    private func ask(_ product: NVDProduct?, _ package: String?, _ version: String, for key: String, keptUnder answerKey: String) async {
        var answers: [OnlineFlaws.Answer] = []
        let fetcher = threatIntelFetcher, round = nvdRound
        if let product, let page = await noting(key, { try await fetcher.nvdFlaws(of: product, version: version) }) { answers.append(.init(.nvd, checkedAt: clock(), flaws: page.flaws, isPart: page.isPart)) }
        if let package, let page = await noting(key, { try await fetcher.osvFlaws(of: package, version: version) }) { answers.append(.init(.osv, checkedAt: clock(), flaws: page.flaws, isPart: page.isPart)) }
        guard round == nvdRound, !answers.isEmpty else { return }
        answers.forEach { nvd.add($0, answerKey) }
        saveNVD()
    }

    private func noting<Value>(_ key: String, _ work: () async throws -> Value) async -> Value? {
        let round = nvdRound
        do { return try await work() } catch {
            guard round == nvdRound else { return nil }
            let failure = error as? VirusTotalFailure
            if let wait = failure?.retryAfter { nvdPausedUntil = clock().addingTimeInterval(wait) }
            let text = failure?.message ?? String(error.localizedDescription.prefix(200))
            nvdProblems[key] = [nvdProblems[key], text].compactMap(\.self).joined(separator: "\n")
            return nil
        }
    }

    func forgetOnlineFlaws() {
        nvdRound += 1
        (nvd, nvdCandidates, nvdProblems, programMarks) = (NVDRecord(), [:], [:], [:])
        saveNVD()
    }

    private func saveNVD() {
        nvdRevision += 1
        if let data = try? JSONEncoder().encode(nvd) { persist(.setting(StoreKey.nvd, String(decoding: data, as: UTF8.self))) }
    }

    struct MarksBasis: Hashable { let lists: Date?, isOn: Bool, hour: Int }
    static let marksPerStep = 20

    func refreshProgramMarks(of apps: [AppIdentity]) async {
        let basis = MarksBasis(lists: flawLists.updatedAt, isOn: settings.checksKnownFlaws, hour: cellMinute / 60)
        if basis != programChecksBasis { (programChecks, programChecksBasis) = ([:], basis) }
        let lists = settings.checksKnownFlaws ? flawLists : FlawLists(), day = clock()
        var left = Dictionary(apps.map { ($0.path, $0) }) { first, _ in first }.values.filter { programChecks[$0.path] == nil }
        while !left.isEmpty, !Task.isCancelled {
            let found = await Self.checks(of: Array(left.prefix(Self.marksPerStep)), lists: lists, day: day)
            guard basis == programChecksBasis else { return }
            programChecks.merge(found) { $1 }
            left.removeFirst(min(Self.marksPerStep, left.count))
        }
        let marks = programChecks.compactMapValues { ProgramMark($0, record: nvd) }
        if marks != programMarks { programMarks = marks }
    }

    @concurrent private static func checks(of apps: [AppIdentity], lists: FlawLists, day: Date) async -> [String: ProgramCheck] {
        var checks: [String: ProgramCheck] = [:]
        for app in apps { checks[app.path] = await check(app, lists: lists, day: day) }
        return checks
    }
}
