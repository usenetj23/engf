import Foundation
import Synchronization
import Testing
@testable import ENGFCore
@testable import ENGFUI

private final class Databases: URLProtocol {
    static let asked = Mutex<[String]>([])

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let url = request.url!, query = url.query(percentEncoded: false) ?? ""
        Self.asked.withLock { $0.append(url.host()! + " " + query) }
        var status = 200, body = #"{"totalResults":0,"vulnerabilities":[]}"#
        if url.host() == "api.osv.dev" { status = 500 } else if url.path().hasSuffix("cpes/2.0") {
            let names = query.contains("Two") ? ["a:two", "b:two"] : query.contains("Quiet") ? ["quiet:quiet"] : []
            body = #"{"products":[\#(names.map { #"{"cpe":{"deprecated":false,"cpeName":"cpe:2.3:a:\#($0):1.0:*:*:*:*:*:*:*"}}"# }.joined(separator: ","))]}"#
        } else if let name = ["maker:thing", "b:two", "quiet:quiet"].first(where: { query.contains($0) }) {
            body = #"{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-1001","cisaExploitAdd":"2026-01-01","descriptions":[{"lang":"en","value":"Bad."}],"metrics":{},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:\#(name):*:*:*:*:*:*:*:*","versionEndExcluding":"2.0"}]}]}]}}]}"#
        } else if query.contains("limited") { status = 429 }
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: [:])!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
}

@MainActor
@Suite("Known flaws of any program, asked online") struct OnlineFlawsModelTests {
    private func model(_ store: Store? = nil) throws -> AppModel {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [Databases.self]
        let model = AppModel(store: try store ?? Store(location: .memory))
        model.threatIntelFetcher = ThreatIntelFetcher(session: URLSession(configuration: configuration))
        model.isLoaded = true
        return model
    }

    @Test func showingAProgramSendsNothingAndAClickKeepsTheAnswer() async throws {
        let store = try Store(location: .memory), model = try model(store)
        let app = AppIdentity(name: "Quiet", path: "/opt/Quiet/versions/1.0/Quiet", signing: CodeSigning(kind: .unsigned))
        let release = try #require(await model.programCheck(of: app).asked)
        await model.refreshProgramMarks(of: [app])
        #expect(!Databases.asked.withLock { $0.contains { $0.lowercased().contains("quiet") } } && model.programMarks.isEmpty)
        await model.checkOnline(release)
        #expect(model.nvd.answer(for: release)?.flaws.map(\.id) == ["CVE-2026-1001"] && model.nvdProblems.isEmpty)
        await model.refreshProgramMarks(of: [app])
        #expect(model.programMarks[app.path]?.count == 1 && model.programMarks[app.path]?.isExploited == true)
        var saved: NVDRecord?
        for _ in 0..<200 where saved != model.nvd {
            saved = try await store.setting(StoreKey.nvd).map { try JSONDecoder().decode(NVDRecord.self, from: Data($0.utf8)) }
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(saved == model.nvd)
        let newer = ProgramRelease(name: release.name, version: "3.0")
        #expect(model.nvd.answer(for: newer) == nil)
        model.clearHistory()
        #expect(model.nvd == NVDRecord() && model.programMarks.isEmpty, "the answers name programs of the history")
    }

    @Test func severalProductsWaitForAChoice() async throws {
        let model = try model(), release = ProgramRelease(name: "Two", version: "1.0")
        await model.checkOnline(release)
        #expect(model.nvd.answer(for: release) == nil && model.nvdCandidates["Two"]?.all.count == 2)
        await model.chooseNVDProduct(NVDProduct(vendor: "b", product: "two"), for: release)
        #expect(model.nvd.answer(for: release)?.count == 1)
    }

    @Test func anUnknownProgramGetsNoAnswerInsteadOfNone() async throws {
        let model = try model(), release = ProgramRelease(name: "Nobody", version: "1.0")
        await model.checkOnline(release)
        #expect(model.nvd.answer(for: release) == nil && model.nvdCandidates["Nobody"]?.all.isEmpty == true)
    }

    @Test func oneDatabaseThatFailsLeavesTheOther() async throws {
        let model = try model()
        let release = ProgramRelease(name: "Thing", version: "1.0", product: NVDProduct(vendor: "maker", product: "thing"), package: "thing")
        await model.checkOnline(release)
        #expect(model.nvd.answer(for: release)?.sources == [.nvd] && model.nvdProblems["Thing"] == "OSV could not answer (HTTP 500)")
    }

    @Test func aRefusalPausesTheNextQuestions() async throws {
        let model = try model(), release = ProgramRelease(name: "limited", version: "1", product: NVDProduct(vendor: "m", product: "limited"))
        await model.checkOnline(release)
        #expect(model.nvdPausedUntil != nil && model.nvd.answers.isEmpty)
        let before = Databases.asked.withLock { $0.count { $0.contains("m:limited") } }
        await model.checkOnline(release)
        #expect(Databases.asked.withLock { $0.count { $0.contains("m:limited") } } == before)
        #expect(model.nvdProblems["limited"]?.hasPrefix("The databases take no more questions until") == true && model.nvdBusy.isEmpty)
    }

    @Test func anAnswerStaysWhenItsDatabaseFailsLater() async throws {
        let model = try model()
        let release = ProgramRelease(name: "Thing", version: "1.0", product: NVDProduct(vendor: "maker", product: "thing"), package: "thing")
        let only = FlawReport.Flaw(id: "GHSA-9", summary: "Only at OSV", severity: .high)
        model.nvd.add(.init(.osv, checkedAt: .distantPast, flaws: [only]), NVDRecord.key(release))
        await model.checkOnline(release)
        #expect(model.nvd.answer(for: release)?.flaws.map(\.id) == ["CVE-2026-1001", "GHSA-9"])
    }

    @Test func clearingTheHistoryDropsAnAnswerOnItsWay() async throws {
        let model = try model(), release = ProgramRelease(name: "Slow", version: "1.0", product: NVDProduct(vendor: "maker", product: "thing"))
        let question = Task { await model.checkOnline(release) }
        while model.nvdBusy.isEmpty { await Task.yield() }
        model.forgetOnlineFlaws()
        await question.value
        #expect(model.nvd == NVDRecord() && model.nvdProblems.isEmpty && model.nvdBusy.isEmpty)
    }

    @Test func aPrivateProgramIsNeverAskedAbout() async throws {
        let model = try model()
        var release = ProgramRelease(name: "@firm/hidden-tool", version: "1.0")
        release.isPublic = false
        await model.checkOnline(release)
        #expect(!Databases.asked.withLock { $0.contains { $0.contains("hidden-tool") } })
    }

    @Test func aProgramOfTheListsIsNotAskedAboutTwice() {
        let python = ProgramVersion(product: .python, version: "3.14.9"), release = ProgramRelease(name: "Python", version: "3.14.9", product: python.product.nvd)
        #expect(ProgramCheck(flaws: ProgramFlaws(program: python, report: FlawReport(hasList: true)), release: release).asked == nil)
        #expect(ProgramCheck(flaws: ProgramFlaws(program: python, report: nil), release: release).asked == release)
        let host = ProgramRelease(name: "Splash", version: "3.0", bundleID: "com.example.splash")
        #expect(ProgramCheck(flaws: ProgramFlaws(program: python, report: FlawReport(hasList: true)), release: host).asked == host)
    }
}
