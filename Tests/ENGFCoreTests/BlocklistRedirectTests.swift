import Foundation
import Testing
@testable import ENGFCore

final class RedirectingListTransport: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var requests: [URLRequest] = []

    static func reset() { lock.withLock { requests = [] } }
    static var seen: [URLRequest] { lock.withLock { requests } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        Self.lock.withLock { Self.requests.append(request) }
        guard let url = request.url else { return }
        switch url.path() {
        case "/to-http": redirect(to: "http://lists.test/list.txt")
        case "/to-other": redirect(to: "https://other.test/list.txt")
        case "/to-inside": redirect(to: "https://192.168.1.1/list.txt")
        case "/to-same": redirect(to: "https://lists.test/list.txt")
        case "/slow":
            reply(200, url: url)
            client?.urlProtocol(self, didLoad: Data("first.example\n".utf8))
        default:
            reply(200, url: url)
            client?.urlProtocol(self, didLoad: Data("ads.example\n".utf8))
            client?.urlProtocolDidFinishLoading(self)
        }
    }

    private func reply(_ status: Int, url: URL, headers: [String: String] = [:]) {
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    }

    private func redirect(to target: String) {
        guard let from = request.url, let to = URL(string: target) else { return }
        let response = HTTPURLResponse(url: from, statusCode: 302, httpVersion: "HTTP/1.1", headerFields: ["Location": target])!
        var next = request
        next.url = to
        client?.urlProtocol(self, wasRedirectedTo: next, redirectResponse: response)
        client?.urlProtocol(self, didFailWithError: CocoaError(.userCancelled))
    }
}

@Suite("Blocklist download redirects and cancel", .serialized) struct BlocklistRedirectTests {
    private let auth = FeedAuth(username: "user", apiKey: "secret")

    private func fetch(_ path: String, auth: FeedAuth? = nil) async throws -> BlocklistParser.Result {
        try await BlocklistDownload.fetch(URL(string: "https://lists.test\(path)")!, auth: auth, csvColumn: nil, validators: nil,
                                          protocolClasses: [RedirectingListTransport.self])
    }

    @Test func aRedirectToPlainHTTPFails() async {
        RedirectingListTransport.reset()
        await #expect(throws: BlocklistDownload.Failure.notHTTPS) { try await fetch("/to-http") }
        #expect(!RedirectingListTransport.seen.contains { $0.url?.scheme == "http" })
    }

    @Test func aRedirectToTheOwnNetworkFails() async {
        RedirectingListTransport.reset()
        await #expect(throws: BlocklistDownload.Failure.leadsInside) { try await fetch("/to-inside") }
        #expect(!RedirectingListTransport.seen.contains { $0.url?.host() == "192.168.1.1" })
    }

    @Test func aRedirectToAnotherHostDropsTheCredentials() async throws {
        RedirectingListTransport.reset()
        let result = try await fetch("/to-other", auth: auth)
        #expect(result.entries.map(\.value) == ["ads.example"])
        let first = try #require(RedirectingListTransport.seen.first { $0.url?.host() == "lists.test" })
        #expect(first.value(forHTTPHeaderField: "Authorization") == auth.authorizationHeader)
        let other = try #require(RedirectingListTransport.seen.first { $0.url?.host() == "other.test" })
        #expect(other.value(forHTTPHeaderField: "Authorization") == nil)
    }

    @Test func aRedirectWithinTheHostKeepsTheCredentials() async throws {
        RedirectingListTransport.reset()
        _ = try await fetch("/to-same", auth: auth)
        let followed = try #require(RedirectingListTransport.seen.first { $0.url?.path() == "/list.txt" })
        #expect(followed.value(forHTTPHeaderField: "Authorization") == auth.authorizationHeader)
    }

    @Test func cancellingStopsADownloadUnderWay() async throws {
        RedirectingListTransport.reset()
        let download = Task { try await fetch("/slow") }
        for _ in 0..<200 where RedirectingListTransport.seen.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        #expect(!RedirectingListTransport.seen.isEmpty)
        download.cancel()
        let outcome = await download.result
        guard case .failure(let error) = outcome else { Issue.record("the cancelled download returned a list"); return }
        #expect(error is CancellationError || (error as? URLError)?.code == .cancelled)
    }
}
