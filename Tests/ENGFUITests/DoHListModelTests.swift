import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("DNS over HTTPS list in the model")
struct DoHListModelTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func parsed(_ text: String) -> BlocklistParser.Result {
        var result = BlocklistParser.parse(text)
        result.refreshInterval = BlocklistSubscription.refreshInterval(from: text)
        return result
    }

    @Test func aDownloadIsKeptAndAFailureKeepsTheLastGoodList() async throws {
        let store = try Store(location: .memory)
        let model = AppModel(store: store)
        model.applyDoHList(.success(parsed("# Expires: 8 hours\ndns.example\nresolver.example\n")), at: now)
        #expect(model.dohListDomains == ["dns.example", "resolver.example"])
        #expect(model.dohList?.refreshInterval == 8 * 3600 && model.dohList?.updatedAt == now)

        model.applyDoHList(.failure(URLError(.notConnectedToInternet)), at: now.addingTimeInterval(60))
        #expect(model.dohListDomains == ["dns.example", "resolver.example"])
        #expect(model.dohList?.lastError != nil && model.dohList?.updatedAt == now)

        let restored = AppModel(store: store)
        let encoded = try #require(model.dohList.flatMap { try? JSONEncoder().encode($0) })
        restored.restoreDoHList(String(decoding: encoded, as: UTF8.self))
        #expect(restored.dohListDomains == model.dohListDomains)
    }

    @Test func anUnchangedAnswerOnlyMovesTheCheckTime() async throws {
        let model = AppModel(store: try Store(location: .memory))
        var first = parsed("dns.example\n")
        first.etag = "\"v1\""
        model.applyDoHList(.success(first), at: now)
        model.applyDoHList(.failure(URLError(.notConnectedToInternet)), at: now.addingTimeInterval(30))
        model.applyDoHList(.failure(BlocklistDownload.Failure.notModified), at: now.addingTimeInterval(60))
        #expect(model.dohList?.checkedAt == now.addingTimeInterval(60) && model.dohList?.updatedAt == now)
        #expect(model.dohList?.lastError == nil && model.dohList?.etag == "\"v1\"")
        #expect(model.dohListDomains == ["dns.example"])
    }

    @Test func turningUpdatesOnDownloadsAtOnceAndOffStopsDownloading() async throws {
        let model = AppModel(store: try Store(location: .memory))
        let asked = Asked()
        model.fetchDoHList = { url, _ in
            asked.add(url)
            return BlocklistParser.parse("doh.example-resolver.net\n")
        }
        model.updateSettings(by: .user) { $0.updatesDoHList = true }
        for _ in 0..<50 where model.dohList == nil { try await Task.sleep(for: .milliseconds(20)) }
        #expect(asked.all == [AppDoH.listURL])
        #expect(model.dohListDomains == ["doh.example-resolver.net"])

        model.updateSettings(by: .user) { $0.updatesDoHList = false }
        model.refreshDoHListIfDue(now: Date().addingTimeInterval(86_400 * 2))
        #expect(asked.all.count == 1)
    }
}

private final class Asked: @unchecked Sendable {
    private let lock = NSLock()
    private var urls: [URL] = []
    var all: [URL] { lock.withLock { urls } }
    func add(_ url: URL) { lock.withLock { urls.append(url) } }
}
