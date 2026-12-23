import Foundation
import Testing
@testable import ENGFCore

private final class OpenHashTransport: URLProtocol {
    static let known = String(repeating: "a", count: 64), busy = String(repeating: "b", count: 64)
    static let limited = String(repeating: "c", count: 64), other = String(repeating: "d", count: 64), moved = String(repeating: "e", count: 64)

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let url = request.url!, hash = String(url.query()!.dropFirst("sha256=".count))
        var status = 200, headers: [String: String] = [:]
        let token = request.value(forHTTPHeaderField: "Authorization") ?? "none"
        var body = #"{"sha256":"\#(hash)","severity":"benign","reason":"\#(token)","analyzed_at":"1970-01-02T00:00:00Z","status":"analyzed"}"#
        switch hash {
        case Self.busy: body = #"{"sha256":"\#(hash)","status":"unavailable","cause":"saturated"}"#
        case Self.limited: (status, headers, body) = (429, ["Retry-After": "90"], "{}")
        case Self.other: body = #"{"sha256":"\#(Self.known)","severity":"benign","status":"analyzed"}"#
        case Self.moved: (status, headers) = (302, ["Location": "https://elsewhere.example/"])
        default: break
        }
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
}

struct OpenHashTests {
    private let fetcher: ThreatIntelFetcher = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [OpenHashTransport.self]
        return ThreatIntelFetcher(session: URLSession(configuration: configuration))
    }()

    @Test func readsEveryFieldTheLibraryWrites() throws {
        let hash = OpenHashTransport.known
        let json = #"{"sha256":"\#(hash)","severity":"hostile","label":"dual-use","reason":"Żółw","purl":"pkg:brew/x","findings":[{"id":"a"},{"desc":"b"}],"analyzed_at":"1970-01-02T00:00:00Z","status":"analyzed"}"#
        let report = try #require(OpenHashReport(Data(json.utf8), sha256: hash))
        #expect(report.verdict == .dualUse && report.isReviewed && report.isWarning && report.reason == "Żółw")
        #expect(report.package == "pkg:brew/x" && report.findings == ["a", "b"])
        #expect(report.analyzedAt == Date(timeIntervalSince1970: 86_400))
        #expect(report.summary.contains("Findings: a; b") && report.pageURL?.absoluteString == "https://sha256.is/\(hash)")
        #expect(OpenHashReport(Data("nonsense".utf8), sha256: hash) == nil && OpenHashReport(Data(), sha256: hash) == nil)
    }

    @Test func noRecordIsNeverClean() throws {
        let hash = OpenHashTransport.known
        let report = try #require(OpenHashReport(Data(#"{"sha256":"\#(hash)","severity":"benign","status":"unanalyzed"}"#.utf8), sha256: hash))
        #expect(report.verdict == .noRecord && report.title == "No record" && report.summary.contains("says nothing about its safety"))
    }

    @Test func sendsTheTokenOnlyWhenThereIsOne() async throws {
        #expect(try await fetcher.openHash(sha256: OpenHashTransport.known, token: "").reason == "none")
        #expect(try await fetcher.openHash(sha256: OpenHashTransport.known.uppercased(), token: "t0k").reason == "Bearer t0k")
    }

    @Test func aRefusalSaysHowLongToWait() async {
        let failure = await #expect(throws: VirusTotalFailure.self) { try await fetcher.openHash(sha256: OpenHashTransport.limited, token: "") }
        #expect(failure?.retryAfter == 90)
    }

    @Test func whatIsNoAnswerAboutTheFileIsAFailure() async {
        for hash in [OpenHashTransport.busy, OpenHashTransport.other, OpenHashTransport.moved, "abc", "a&sha256=b"] {
            await #expect(throws: VirusTotalFailure.self, "\(hash)") { try await fetcher.openHash(sha256: hash, token: "") }
        }
    }
}

struct VirusTotalFileTests {
    private let hash = String(repeating: "0a", count: 32)

    @Test func aSha256NamesAFile() {
        #expect(VirusTotalReport.Target.detect(" \(hash.uppercased()) ") == .file(hash))
        #expect(VirusTotalReport.Target.file(hash).path == "files/\(hash)")
        #expect(VirusTotalReport.Target.detect(String(hash.dropLast())) == nil && VirusTotalReport.Target.detect(String(hash.dropLast()) + "g") == nil)
    }

    @Test func readsTheNameAndTheLabelOfAFile() throws {
        let json = Data(#"{"data":{"attributes":{"last_analysis_stats":{"malicious":5,"suspicious":0,"harmless":0,"undetected":60},"meaningful_name":"tool","creation_date":1,"popular_threat_classification":{"suggested_threat_label":"trojan.x/y"}}}}"#.utf8)
        let report = try #require(ThreatIntelFetcher.virusTotalReport(json, target: .file(hash)))
        #expect(report.fileName == "tool" && report.threatLabel == "trojan.x/y" && report.created == nil && report.status == .malicious)
        #expect(report.summary.contains("Threat label: trojan.x/y"))
    }
}
