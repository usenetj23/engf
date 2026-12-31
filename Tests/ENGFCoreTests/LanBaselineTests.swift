import Foundation
import Testing
@testable import ENGFCore



@Suite("LanBaseline store")
struct LanBaselineStoreTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("merge adds records, refreshes known fields, never un-blesses or drops")
    func mergeIsAdditiveAndConservative() {
        var store = LanBaselineStore()
        let first = LanDevice(ip: "192.168.1.50", mac: "AA:BB:CC:DD:EE:FF", firstSeen: t0, lastSeen: t0)
        store.merge(live: [first], now: t0)
        #expect(store.records.count == 1)
        #expect(store.records[0].blessed == false)
        #expect(store.records[0].firstSeen == t0)

        store.bless(address: "192.168.1.50")
        store.records[0].label = "the router"

        let later = LanDevice(ip: "192.168.1.50", mac: "11:22:33:44:55:66", hostname: "phone",
                              firstSeen: t0, lastSeen: t0)
        let t1 = t0.addingTimeInterval(3600)
        store.merge(live: [later], now: t1)

        let record = try! #require(store.record(for: "192.168.1.50"))
        #expect(record.blessed == true, "merge must never un-bless")
        #expect(record.label == "the router", "merge must never clear the user label")
        #expect(record.firstSeen == t0, "firstSeen must not move")
        #expect(record.lastSeen == t1, "lastSeen advances to the merge time")
        #expect(record.mac == "11:22:33:44:55:66", "known fields refresh from the live observation")
        #expect(record.hostname == "phone")

        store.merge(live: [], now: t1.addingTimeInterval(60))
        #expect(store.records.count == 1)
        #expect(store.record(for: "192.168.1.50")?.lastSeen == t1)
    }

    @Test("bless and unbless match addresses case- and zone-insensitively")
    func blessMatching() throws {
        var store = LanBaselineStore()
        store.merge(live: [LanDevice(ip: "FE80::1", firstSeen: t0)], now: t0)
        #expect(store.records.count == 1)

        store.bless(address: "fe80::1%lo0")
        #expect(store.record(for: "fe80::1")?.blessed == true)
        store.unbless(address: "FE80::1")
        #expect(store.record(for: "fe80::1")?.blessed == false)

        store.bless(address: "10.9.9.9")
        #expect(store.records.count == 1)
    }

    @Test("newUntrusted honours the window and never returns blessed records")
    func newUntrustedWindow() {
        var store = LanBaselineStore()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let old = LanDeviceRecord(address: "192.168.1.10", firstSeen: now.addingTimeInterval(-25 * 3600))
        let recent = LanDeviceRecord(address: "192.168.1.11", firstSeen: now.addingTimeInterval(-3600))
        let blessed = LanDeviceRecord(address: "192.168.1.12", blessed: true, firstSeen: now.addingTimeInterval(-60))
        store = LanBaselineStore(records: [old, recent, blessed])

        #expect(store.newUntrusted(now: now).map(\.address) == ["192.168.1.11"], "default window is 24 h")
        #expect(store.newUntrusted(now: now, window: nil).map(\.address) == ["192.168.1.10", "192.168.1.11"],
                "nil window means every un-blessed record")
        #expect(store.newUntrusted(now: now, window: 2 * 3600).map(\.address) == ["192.168.1.11"])
    }

    @Test("snapshot maps records back to LanDevice for the UI")
    func snapshotMapping() {
        let store = LanBaselineStore(records: [
            LanDeviceRecord(address: "192.168.1.1", mac: "AA:BB:CC:DD:EE:FF", hostname: "printer",
                            label: "HP laser", blessed: true, firstSeen: t0, source: "ndp"),
            LanDeviceRecord(address: "192.168.1.2", firstSeen: t0, source: "not-a-source"),
        ])
        let devices = store.snapshot()
        #expect(devices.count == 2)
        #expect(devices[0].ip == "192.168.1.1")
        #expect(devices[0].isTrusted == true)
        #expect(devices[0].userLabel == "HP laser")
        #expect(devices[0].source == .ndp)
        #expect(devices[1].source == .arp, "unknown source strings fall back to .arp")
        #expect(devices[1].isTrusted == false)
    }

    @Test("the store survives being saved")
    func savedRoundTrip() throws {
        var store = LanBaselineStore()
        store.merge(live: [LanDevice(ip: "192.168.1.50", mac: "AA:BB:CC:DD:EE:FF", hostname: "tv",
                                     source: .mdns, firstSeen: t0, lastSeen: t0)], now: t0)
        store.bless(address: "192.168.1.50")
        store.records[0].label = "living room"

        let decoded = try LanBaselineStore(saved: #require(store.saved))
        #expect(decoded.records == store.records)
        #expect(decoded.record(for: "192.168.1.50")?.blessed == true)
    }
}


@Suite("Changed hardware addresses and twins") struct SpoofDetectorTests {
    @Test func aRouterThatAnswersFromAnotherAddressIsToldOnce() {
        let detector = SpoofDetector()
        func see(_ mac: String) -> [SpoofDetector.Change] {
            detector.observe([LanDevice(ip: "192.168.1.1", source: .gateway), LanDevice(ip: "192.168.1.1", mac: mac)], trusted: [])
        }
        #expect(see("AA:BB:CC:DD:EE:FF").isEmpty && see("aa-bb-cc-dd-ee-ff").isEmpty)
        let change = SpoofDetector.Change(ip: "192.168.1.1", isRouter: true, severity: .critical, old: "AA:BB:CC:DD:EE:FF", new: "11:22:33:44:55:66")
        #expect(see("11:22:33:44:55:66") == [change] && see("11:22:33:44:55:66").isEmpty)
        detector.forgetAddresses()
        #expect(see("AA:BB:CC:DD:EE:FF").isEmpty)
    }

    @Test func anotherAccessPointForAKnownName() {
        let detector = SpoofDetector()
        #expect(detector.observe(ssid: "HomeNet", accessPoint: "AA:BB:CC:DD:EE:FF") == nil)
        let twin = SpoofDetector.Twin(ssid: "HomeNet", known: "AA:BB:CC:DD:EE:FF", observed: "11:22:33:44:55:66")
        #expect(detector.observe(ssid: "homenet", accessPoint: "11:22:33:44:55:66") == twin)
    }
}
