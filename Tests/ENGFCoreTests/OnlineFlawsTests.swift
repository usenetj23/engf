import Foundation
import Synchronization
import Testing
@testable import ENGFCore

final class FlawDatabases: URLProtocol {
    static let asked = Mutex<[String]>([])

    static var fetcher: ThreatIntelFetcher {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [FlawDatabases.self]
        return ThreatIntelFetcher(session: URLSession(configuration: configuration))
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    private static func cve(_ id: String, before end: String) -> String {
        #"{"cve":{"id":"\#(id)","descriptions":[{"lang":"en","value":"Bad."}],"metrics":{},"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:maker:thing:*:*:*:*:*:*:*:*","versionEndExcluding":"\#(end)"}]}]}]}}"#
    }

    override func startLoading() {
        let url = request.url!, items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func value(_ name: String) -> String { items.first { $0.name == name }?.value ?? "" }
        var sent = Data()
        if let stream = request.httpBodyStream {
            stream.open()
            var buffer = [UInt8](repeating: 0, count: 4_096)
            while case let count = stream.read(&buffer, maxLength: buffer.count), count > 0 { sent.append(contentsOf: buffer.prefix(count)) }
        }
        let question = String(decoding: sent, as: UTF8.self)
        Self.asked.withLock { $0.append((url.query(percentEncoded: true) ?? "") + question) }
        var status = 200, body = "{}"
        if url.host() == "api.osv.dev" {
            if question.contains("broken") { status = 500 } else if question.contains("thing") {
                body = #"{"vulns":[{"id":"GHSA-1","aliases":["CVE-2026-1001"],"summary":"Same","affected":[{"package":{"name":"thing"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]},{"id":"GHSA-2","summary":"Only here","affected":[{"package":{"name":"thing"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}]}"#
            }
        } else if url.path().hasSuffix("cpes/2.0") {
            let known = value("keywordSearch") == "Thing"
            body = #"{"products":[\#(known ? #"{"cpe":{"deprecated":false,"cpeName":"cpe:2.3:a:maker:thing:1.0:*:*:*:*:*:*:*"}}"# : "")]}"#
        } else if value("cpeName").contains(":limited:") {
            status = 403
        } else if value("cpeName").contains(":moved:") {
            status = 302
        } else {
            let first = value("startIndex") == "0"
            body = #"{"totalResults":2,"vulnerabilities":[\#(first ? Self.cve("CVE-2026-1001", before: "2.0") : Self.cve("CVE-2026-1002", before: "0.5"))]}"#
        }
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: status == 302 ? ["Location": "https://elsewhere.example/"] : [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
}

@Suite("Flaws from the public databases") struct OnlineFlawsTests {
    private let thing = NVDProduct(vendor: "maker", product: "thing")

    @Test func readsEveryPageAndChecksTheVersionAgain() async throws {
        let found = try await FlawDatabases.fetcher.nvdFlaws(of: thing, version: "1.0")
        #expect(found.flaws.map(\.id) == ["CVE-2026-1001"] && found.flaws.first?.fixedIn == "2.0" && !found.isPart)
    }

    @Test func aPlusSignStaysOne() async throws {
        _ = try? await FlawDatabases.fetcher.nvdCandidates(name: "Notes++ & more", bundleID: nil)
        #expect(FlawDatabases.asked.withLock { $0.contains { $0.contains("keywordSearch=Notes%2B%2B%20%26%20more") } })
    }

    @Test func aRefusalSaysWhenToAskAgainAndARedirectIsNotFollowed() async throws {
        let limited = await #expect(throws: VirusTotalFailure.self) { try await FlawDatabases.fetcher.nvdFlaws(of: NVDProduct(vendor: "maker", product: "limited"), version: "1") }
        #expect(limited?.retryAfter == 30)
        await #expect(throws: VirusTotalFailure.self) { try await FlawDatabases.fetcher.nvdFlaws(of: NVDProduct(vendor: "maker", product: "moved"), version: "1") }
        #expect(!FlawDatabases.asked.withLock { $0.contains { $0.contains("elsewhere") } })
    }

    @Test func osvAnswersForPackagesAndLinksItsOwnPage() async throws {
        let found = try await FlawDatabases.fetcher.osvFlaws(of: "thing", version: "1.0.0").flaws
        #expect(found.map(\.id) == ["CVE-2026-1001", "GHSA-2"])
        #expect(found.last?.page?.absoluteString == "https://osv.dev/vulnerability/GHSA-2")
        #expect(try await FlawDatabases.fetcher.osvFlaws(of: "nothing-known", version: "1.0.0").flaws.isEmpty == true)
    }

    @Test func severalAnswersNameEachFlawOnceAndAnOldOneStays() {
        let a = FlawReport.Flaw(id: "CVE-1", summary: "a", severity: .low, isExploited: true), b = FlawReport.Flaw(id: "CVE-1", summary: "b", severity: .high)
        let c = FlawReport.Flaw(id: "CVE-2", summary: "c", severity: .critical, mayApply: true)
        var all = OnlineFlaws([.init(.osv, checkedAt: .now, flaws: [b, c]), .init(.nvd, checkedAt: .now, flaws: [a], isPart: true)])
        #expect(all.flaws == [a, c] && all.count == 1 && all.open == 1 && all.isPart && all.hasExploited)
        all.add(.init(.osv, checkedAt: .now, flaws: []))
        #expect(all.flaws == [a] && all.hasExploited, "only the answer of the database asked again changes")
    }

    @Test func openSSHIsAskedAboutWithItsUpdate() async throws {
        _ = try await FlawDatabases.fetcher.nvdFlaws(of: ProgramVersion.Product.openSSH.nvd, version: "10.3p1")
        #expect(FlawDatabases.asked.withLock { $0.contains { $0.contains("openbsd:openssh:10.3:p1:*") } })
    }
}
