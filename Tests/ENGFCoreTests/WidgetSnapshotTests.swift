import Foundation
import Testing
@testable import ENGFCore

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func bump() { lock.withLock { value += 1 } }
    var count: Int { lock.withLock { value } }
}

private func directory() throws -> URL {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("engf-widget-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

private let start = Date(timeIntervalSince1970: 1_800_000_000)

private func snapshot(at date: Date = start, status: FilterStatus = .active, hidden: Bool = false) -> WidgetSnapshot {
    WidgetSnapshot(writtenAt: date, statusText: status.text, isFilterActive: status == .active, modeTitle: "Alert", lockdown: false,
                   profileName: hidden ? nil : "Home", isContentHidden: hidden, deniedLast24h: hidden ? nil : 12,
                   topApps: [.init(name: "Safari", bytes: 5_000)], finding: .init(title: "Port Scan", at: date))
}

@Suite("Widget snapshot") struct WidgetSnapshotTests {
    @Test func codecRoundTrips() throws {
        let original = snapshot()
        let decoded = try #require(WidgetSnapshotCodec.decode(WidgetSnapshotCodec.encode(original)))
        #expect(decoded == original)
    }

    @Test func statusTextIsKeptVerbatim() throws {
        for status in [FilterStatus.off, .monitoringOnly, .unavailable(reason: "Filter extension not installed"), .active] {
            let decoded = try #require(WidgetSnapshotCodec.decode(WidgetSnapshotCodec.encode(snapshot(status: status))))
            #expect(decoded.statusText == status.text)
            #expect(decoded.isFilterActive == (status == .active))
        }
    }

    @Test func unreadableDataIsNoSnapshot() throws {
        #expect(WidgetSnapshotCodec.decode(Data()) == nil)
        #expect(WidgetSnapshotCodec.decode(Data("{\"a\":1}".utf8)) == nil)
        #expect(WidgetSnapshotCodec.decode(Data(repeating: 0x20, count: WidgetSnapshotCodec.maximumBytes + 1)) == nil)
        var future = snapshot()
        future.version = WidgetSnapshot.currentVersion + 1
        #expect(WidgetSnapshotCodec.decode(try JSONEncoder().encode(future)) == nil)
    }

    @Test func listsAndTextsAreBounded() throws {
        let many = (0..<20).map { WidgetSnapshot.AppUse(name: String(repeating: "x", count: 500) + "\($0)", bytes: UInt64($0)) }
        let points = (0..<200).map { WidgetSnapshot.RatePoint(at: start.addingTimeInterval(Double($0)), bytesIn: 1, bytesOut: 2) }
        var big = snapshot()
        big.topApps = many; big.history = points
        let decoded = try #require(WidgetSnapshotCodec.decode(WidgetSnapshotCodec.encode(big)))
        #expect(decoded.topApps.count == WidgetSnapshot.maximumApps)
        #expect(decoded.topApps.allSatisfy { $0.name.count <= 80 })
        #expect(decoded.history.count == WidgetSnapshot.maximumHistory)
    }

    @Test func historyDropsOldAndFuturePoints() {
        let old = WidgetSnapshot.RatePoint(at: start.addingTimeInterval(-7_200), bytesIn: 1, bytesOut: 1)
        let recent = WidgetSnapshot.RatePoint(at: start.addingTimeInterval(-60), bytesIn: 2, bytesOut: 2)
        let future = WidgetSnapshot.RatePoint(at: start.addingTimeInterval(86_400), bytesIn: 3, bytesOut: 3)
        let now = WidgetSnapshot.RatePoint(at: start, bytesIn: 4, bytesOut: 4)
        #expect(WidgetSnapshot.history([old, recent, future], adding: now, now: start) == [recent, now])
    }

    @Test func storeWritesAtomicallyForThisUserOnly() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(WidgetSnapshotStore.read(from: dir) == nil)
        try WidgetSnapshotStore.write(snapshot(), to: dir)
        #expect(WidgetSnapshotStore.read(from: dir) == snapshot())
        let mode = try FileManager.default.attributesOfItem(atPath: WidgetSnapshotStore.fileURL(in: dir).path)[.posixPermissions] as? Int
        #expect(mode == 0o600)
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == [WidgetSnapshotStore.fileName])
        WidgetSnapshotStore.remove(from: dir)
        #expect(WidgetSnapshotStore.read(from: dir) == nil)
    }

    @Test func removingTheSnapshotLeavesEverythingElseInTheContainer() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(WidgetSnapshotStore.remove(from: dir))
        try WidgetSnapshotStore.write(snapshot(), to: dir)
        let other = dir.appendingPathComponent("Library", isDirectory: true)
        try FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
        #expect(WidgetSnapshotStore.remove(from: dir))
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == ["Library"])
    }

    @Test func aDamagedFileIsTheEmptyState() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        try Data("not json".utf8).write(to: WidgetSnapshotStore.fileURL(in: dir))
        #expect(WidgetSnapshotStore.read(from: dir) == nil)
    }

    @Test func onlyATeamPrefixedGroupIsAsked() {
        #expect(WidgetSnapshotStore.isTeamPrefixed("ABCDE12345.io.github.example.engf.app"))
        #expect(!WidgetSnapshotStore.isTeamPrefixed("io.github.example.engf.app"))
        #expect(!WidgetSnapshotStore.isTeamPrefixed(".io.github.example.engf.app"))
        #expect(WidgetSnapshotStore.containerURL(infoDictionary: nil) == nil)
        #expect(WidgetSnapshotStore.containerURL(infoDictionary: [WidgetSnapshotStore.groupInfoKey: "io.github.example.engf.app"]) == nil)
    }
}

@Suite("Widget publishing") struct WidgetPublishingTests {
    @Test func throttleAllowsOneWriteEvery30Seconds() {
        var throttle = WidgetPublishThrottle()
        do { let due = throttle.shouldPublish(now: start, key: "a"); #expect(due) }
        throttle.didWrite(at: start)
        do { let due = throttle.shouldPublish(now: start.addingTimeInterval(10), key: "a"); #expect(!due) }
        do { let due = throttle.shouldPublish(now: start.addingTimeInterval(29), key: "a"); #expect(!due) }
        do { let due = throttle.shouldPublish(now: start.addingTimeInterval(30), key: "a"); #expect(due) }
    }

    @Test func aChangeOfModeWritesAtOnce() {
        var throttle = WidgetPublishThrottle()
        _ = throttle.shouldPublish(now: start, key: "alert")
        throttle.didWrite(at: start)
        do { let due = throttle.shouldPublish(now: start.addingTimeInterval(1), key: "silentDeny"); #expect(due) }
    }

    @Test func aClockSetBackDoesNotFreezeTheWidget() {
        var throttle = WidgetPublishThrottle()
        _ = throttle.shouldPublish(now: start, key: "a")
        throttle.didWrite(at: start)
        do { let due = throttle.shouldPublish(now: start.addingTimeInterval(-3_600), key: "a"); #expect(due) }
    }

    @Test func publisherWritesAndReloadsOnlyWhenAllowed() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let reloads = Counter()
        let publisher = WidgetPublisher(directory: dir, now: start) { reloads.bump() }
        publisher.observeRate(received: 100, sent: 50)
        #expect(publisher.publish(snapshot(), key: "k", now: start))
        let first = try #require(WidgetSnapshotStore.read(from: dir))
        #expect(first.rate?.bytesIn == 100 && first.rate?.bytesOut == 50)
        #expect(!publisher.publish(snapshot(), key: "k", now: start.addingTimeInterval(5)))
        #expect(reloads.count == 1)
        #expect(publisher.publish(snapshot(), key: "k2", now: start.addingTimeInterval(6)))
        #expect(reloads.count == 2)
    }

    @Test func rateIsAveragedAndHistoryGrowsAcrossSnapshots() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let publisher = WidgetPublisher(directory: dir, now: start) {}
        publisher.observeRate(received: 100, sent: 0)
        publisher.observeRate(received: 300, sent: 0)
        publisher.publish(snapshot(), key: "k", now: start)
        publisher.observeRate(received: 10, sent: 10)
        publisher.publish(snapshot(at: start.addingTimeInterval(30)), key: "k", now: start.addingTimeInterval(30))
        let read = try #require(WidgetSnapshotStore.read(from: dir))
        #expect(read.history.map(\.bytesIn) == [200, 10])
        let next = WidgetPublisher(directory: dir, now: start.addingTimeInterval(60)) {}
        next.observeRate(received: 1, sent: 1)
        next.publish(snapshot(), key: "k", now: start.addingTimeInterval(60))
        #expect(try #require(WidgetSnapshotStore.read(from: dir)).history.count == 3)
    }

    @Test func hiddenContentCarriesNoTrafficAtAll() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let publisher = WidgetPublisher(directory: dir, now: start) {}
        publisher.observeRate(received: 500, sent: 500)
        var hidden = snapshot(hidden: true)
        hidden.topApps = []; hidden.finding = nil
        publisher.publish(hidden, key: "k", now: start)
        let read = try #require(WidgetSnapshotStore.read(from: dir))
        #expect(read.rate == nil && read.history.isEmpty && read.deniedLast24h == nil && read.profileName == nil)
    }

    @Test func clearLeavesTheEmptyState() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let reloads = Counter()
        let publisher = WidgetPublisher(directory: dir, now: start) { reloads.bump() }
        publisher.publish(snapshot(), key: "k", now: start)
        publisher.clear()
        #expect(WidgetSnapshotStore.read(from: dir) == nil)
        #expect(reloads.count == 2)
        #expect(publisher.publish(snapshot(), key: "k", now: start.addingTimeInterval(1)))
    }
}

@Suite("Widget links") struct WidgetLinkTests {
    @Test(arguments: WidgetLink.allCases) func everyLinkRoundTrips(link: WidgetLink) {
        #expect(WidgetLink(url: link.url) == link)
    }

    @Test(arguments: [
        "engf://widget/lockdown-off", "engf://widget/lockdown-on?x=1", "engf://widget/lockdown-on#a", "engf://other/lockdown-on",
        "https://widget/lockdown-on", "engf://widget/lockdown-on/extra", "engf://widget/", "engf://widget", "engf://user@widget/lockdown-on",
        "engf://widget/pause", "engf://widget/mode",
    ])
    func anythingElseIsIgnored(text: String) throws {
        #expect(WidgetLink(url: try #require(URL(string: text))) == nil)
    }

    @Test func onlyLockdownOnTightens() {
        #expect(WidgetLink.allCases.filter(\.tightens) == [.lockdownOn])
    }
}
