import Foundation
import Testing
@testable import ENGFCore

final class ConditionalListTransport: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var success = 200
    static func answer(_ status: Int) { lock.withLock { success = status } }
    nonisolated(unsafe) private static var current = (etag: "\"v1\"", modified: "Wed, 01 Jan 2026 00:00:00 GMT", body: "ads.example\n")
    nonisolated(unsafe) private static var requests: [URLRequest] = []

    static func publish(etag: String, modified: String, body: String) { lock.withLock { current = (etag, modified, body) } }
    static func reset() { lock.withLock { requests = [] } }
    static var seen: [URLRequest] { lock.withLock { requests } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        let (state, success) = Self.lock.withLock { () -> ((etag: String, modified: String, body: String), Int) in
            Self.requests.append(request)
            return (Self.current, Self.success)
        }
        let matches = request.value(forHTTPHeaderField: "If-None-Match") == state.etag
            || request.value(forHTTPHeaderField: "If-Modified-Since") == state.modified
        let headers = ["ETag": state.etag, "Last-Modified": state.modified]
        let response = HTTPURLResponse(url: request.url!, statusCode: matches ? 304 : success, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if !matches { client?.urlProtocol(self, didLoad: Data(state.body.utf8)) }
        client?.urlProtocolDidFinishLoading(self)
    }
}

@Suite("Conditional list downloads", .serialized) struct ConditionalGetTests {
    private let url = URL(string: "https://lists.test/conditional.txt")!

    private func fetch(_ validators: BlocklistDownload.Validators?) async throws -> BlocklistParser.Result {
        try await BlocklistDownload.fetch(url, auth: nil, csvColumn: nil, validators: validators,
                                          protocolClasses: [ConditionalListTransport.self])
    }

    @Test func firstDownloadCarriesTheValidatorsAndSendsNoCondition() async throws {
        ConditionalListTransport.reset()
        ConditionalListTransport.publish(etag: "\"v1\"", modified: "Wed, 01 Jan 2026 00:00:00 GMT", body: "ads.example\n")
        let result = try await fetch(nil)
        #expect(result.etag == "\"v1\"" && result.lastModified == "Wed, 01 Jan 2026 00:00:00 GMT")
        #expect(result.entries.count == 1)
        #expect(ConditionalListTransport.seen.last?.value(forHTTPHeaderField: "If-None-Match") == nil)
    }

    @Test func aPartOfAListIsNoList() async throws {
        ConditionalListTransport.publish(etag: "\"v1\"", modified: "Wed, 01 Jan 2026 00:00:00 GMT", body: "ads.example\n")
        ConditionalListTransport.answer(206)
        defer { ConditionalListTransport.answer(200) }
        await #expect(throws: BlocklistDownload.Failure.http(206)) { try await fetch(nil) }
    }

    @Test func anUnchangedListAnswers304AndIsReportedAsNotModified() async throws {
        ConditionalListTransport.reset()
        ConditionalListTransport.publish(etag: "\"v1\"", modified: "Wed, 01 Jan 2026 00:00:00 GMT", body: "ads.example\n")
        let first = try await fetch(nil)
        let validators = BlocklistDownload.Validators(etag: first.etag, lastModified: first.lastModified)
        await #expect(throws: BlocklistDownload.Failure.notModified) { try await fetch(validators) }
        let sent = try #require(ConditionalListTransport.seen.last)
        #expect(sent.value(forHTTPHeaderField: "If-None-Match") == "\"v1\"")
        #expect(sent.value(forHTTPHeaderField: "If-Modified-Since") == "Wed, 01 Jan 2026 00:00:00 GMT")
    }

    @Test func aChangedListIsDownloadedAgainWithNewValidators() async throws {
        ConditionalListTransport.reset()
        ConditionalListTransport.publish(etag: "\"v2\"", modified: "Thu, 02 Jan 2026 00:00:00 GMT", body: "ads.example\ntracker.example\n")
        let stale = BlocklistDownload.Validators(etag: "\"v1\"", lastModified: "Wed, 01 Jan 2026 00:00:00 GMT")
        let result = try await fetch(stale)
        #expect(result.entries.count == 2 && result.etag == "\"v2\"")
    }

    @Test func storedListsWithoutValidatorsStillDecode() throws {
        let list = Blocklist(name: "Old", source: .remote(url: url))
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(list)) as? [String: Any])
        json["etag"] = nil; json["lastModified"] = nil
        let decoded = try JSONDecoder().decode(Blocklist.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(decoded.etag == nil && decoded.lastModified == nil)
        let doh = try JSONDecoder().decode(DoHList.self, from: Data(#"{"domains":["a.example"],"updatedAt":0,"checkedAt":0}"#.utf8))
        #expect(doh.validators.isEmpty)
    }
}
