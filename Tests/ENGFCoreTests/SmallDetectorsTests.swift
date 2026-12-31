import Foundation
import Testing
@testable import ENGFCore

@Suite("Small detectors against the reference") struct SmallDetectorsTests {
    private let start = Date(timeIntervalSinceReferenceDate: 800_000_000.3)

    @Test("Neighbours and access points") func spoofing() {
        let ips = ["192.168.1.1", "192.168.1.2", "fe80::1", "FE80::1%en0", "2001:db8:0::5", "224.0.0.1", " 10.0.0.1", "odd"]
        let macs = ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "a:b:c:d:e:f", "0A0B0C0D0E0F", "11:22:33:44:55:66", "nonsense", nil]
        let names = ["Home", " home", "HOME ", "Café", "Cafe\u{301}", "İstanbul", "ΣΑΣ", "σας", "", " ", "x"]
        var told = 0, twins = 0
        for seed in UInt64(1)...40 {
            var random = SplitMix64(seed: seed)
            func one<T>(_ values: [T]) -> T { values[random.nextInt(below: values.count)] }
            let new = SpoofDetector(), old = ReferenceSpoofDetector()
            for _ in 0..<80 {
                let devices = (0..<random.nextInt(below: 7)).map { _ in
                    LanDevice(ip: one(ips), mac: one(macs), source: one([.arp, .arp, .ndp, .gateway]), flags: one([[], [], ["r"], ["permanent"]]))
                }
                let trusted = Set((0..<3).map { _ in LanDevices.normalize(ip: one(ips)) })
                let found = new.observe(devices, trusted: trusted)
                #expect(found.map { "\($0.ip) \($0.isRouter) \($0.severity) \($0.old) \($0.new)" } == old.neighbours(devices, trusted: trusted, now: start))
                told += found.count
                let name = one(names), point = one(["aa:bb:cc:dd:ee:ff", "A:B:C:D:E:F", "11:22:33:44:55:66", " Odd", ""])
                let twin = new.observe(ssid: name, accessPoint: point)
                #expect(twin.map { "\($0.ssid) \($0.known) \($0.observed)" } == old.wifi(ssid: name, bssid: point, now: start))
                twins += twin == nil ? 0 : 1
                if random.nextInt(below: 30) == 0 { new.forgetAddresses(); old.resetMACObservations() }
            }
        }
        #expect(told > 100 && twins > 100)
    }

    @Test("Uploads of the last hour") func uploads() {
        var met = 0
        for seed in UInt64(1)...40 {
            var random = SplitMix64(seed: seed)
            func below(_ count: Int) -> Int { random.nextInt(below: count) }
            func one<T>(_ values: [T]) -> T { values[below(values.count)] }
            var rows = (0..<12).map { number in
                Connection(id: "\(seed)-\(number)", app: AppIdentity(name: "a", path: "/a", signing: .apple), endpoint: Endpoint(host: nil, ip: "203.0.113.1", port: 443, transport: .tcp),
                           direction: number % 5 == 0 ? .incoming : .outgoing, bytesSent: UInt64(below(9_000)),
                           firstSeen: start.addingTimeInterval(-Double(below(9_000))), lastSeen: start, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test"))
            }
            let new = UploadMeter()
            var old = ReferenceUploadMeter(), time = 0.0
            new.begin(with: rows, now: start); old.begin(with: rows, now: start)
            for _ in 0..<80 {
                time += one([0, 1, 60, 60, 1_800, 3_600, 9_000, -30])
                let now = start.addingTimeInterval(time)
                for i in rows.indices where below(3) == 0 {
                    rows[i].bytesSent = one([rows[i].bytesSent, rows[i].bytesSent + UInt64(below(5_000)), 3])
                    rows[i].lastSeen = now.addingTimeInterval(one([0, -10, -4_000, 50]))
                }
                let seen = ConnectionList(rows.filter { _ in below(4) > 0 })[...]
                let sent = new.observe(seen, now: now)
                let looked = Set(seen.map(\.id))
                #expect(sent == old.observe(Array(seen), now: now).filter { looked.contains($0.key) })
                met += sent.count
                if below(10) == 0 { let gone = rows[below(rows.count)].id; new.forgetConnections([gone]); old.forget(historyCount: -1) { $0 != gone } }
            }
        }
        #expect(met > 5_000)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_FINDING_TIMES"] == "1")) func times() {
        let rows = (0..<20_000).map { number in
            Connection(id: "app\(number)", app: AppIdentity(name: "a", path: "/a", signing: .apple), endpoint: Endpoint(host: nil, ip: "203.0.113.1", port: 443, transport: .tcp),
                       bytesSent: UInt64(number), firstSeen: start, lastSeen: start, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test"))
        }
        let list = ConnectionList(rows), new = UploadMeter(), clock = ContinuousClock()
        var old = ReferenceUploadMeter()
        for pass in ["first", "next"] {
            let b = clock.measure { _ = new.observe(list[...], now: start) }, a = clock.measure { _ = old.observe(rows, now: start) }
            print("TIME uploads, \(pass) look, 20,000 connections: new \(b), old \(a)")
        }
    }

    @Test func uploadsOfConnectionsWithOneStoredKey() {
        let new = UploadMeter()
        var old = ReferenceUploadMeter(), rows = AttackCoreTests.twins.map { id in
            Connection(id: id, app: AppIdentity(name: "Tool", path: "/tool", signing: .apple), endpoint: Endpoint(host: nil, ip: "203.0.113.1", port: 443, transport: .tcp),
                       bytesSent: 500, firstSeen: start.addingTimeInterval(-9_000), lastSeen: start, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test"))
        }
        rows[1].bytesSent = 9_000_000
        for pass in 1...4 {
            let now = start.addingTimeInterval(Double(pass)), sent = new.observe(ConnectionList(rows), now: now)
            #expect(sent == old.observe(rows, now: now) && sent == (pass == 1 ? [:] : [rows[1].id: UInt64(pass - 1) * 70]))
            rows[1].bytesSent += 70; rows[1].lastSeen = now
        }
    }

    @Test("Unusual lookups") func lookups() {
        let names = ["example.com", "a.co.uk", "x.googlevideo.com", "Data.Example.ORG", "tunnel.example.", "", "żółw.example", "z.github.io"]
        var met = 0
        for seed in UInt64(1)...40 {
            var random = SplitMix64(seed: seed)
            func below(_ count: Int) -> Int { random.nextInt(below: count) }
            func one<T>(_ values: [T]) -> T { values[below(values.count)] }
            let new = DNSLookupWatch()
            var old = ReferenceDNSLookupWatch(), time = 0.0
            for round in 0..<40 {
                time += one([60, 300, 600, 700])
                let now = start.addingTimeInterval(time)
                var records: [DNSQueryRecord] = []
                for app in ["a", "b", nil, ""] {
                    let domain = one(names), type = one(["TXT", "NULL", "A", "AAAA"]), distinct = below(2) == 0
                    for number in 0..<(round > 8 && below(4) == 0 ? below(400) : below(6)) {
                        records.append(DNSQueryRecord(time: now.addingTimeInterval(-Double(below(700))), name: distinct && !domain.isEmpty ? "\(one(["c", "C"]))\(number).\(domain)" : domain,
                                                      type: type, application: app, result: .answered, resolver: nil, milliseconds: 1))
                    }
                }
                let found = new.observe(records, now: now), expected = old.observe(records, now: now)
                #expect(found.map(text) == expected.map(text))
                met += found.count
            }
        }
        #expect(met > 60)
    }

    private func text(_ f: DNSLookupWatch.Finding) -> String { "\(f.application) \(f.txtCount) \(f.usualTXT) \(f.hasManyTXT) \(f.domain ?? "-") \(f.names) \(f.occurredAt)" }
    private func text(_ f: ReferenceDNSLookupWatch.Finding) -> String {
        let hasManyTXT = f.txtCount >= ReferenceDNSLookupWatch.txtFloor && Double(f.txtCount) >= ReferenceDNSLookupWatch.factor * f.usualTXT
        return "\(f.application) \(f.txtCount) \(f.usualTXT) \(hasManyTXT) \(f.domain ?? "-") \(f.names) \(f.occurredAt)"
    }

    @Test("Notices, logins and launch items") func notices() {
        let addresses = [nil, "192.168.1.4", "127.0.0.1", "::1", "fe80::1%en0", "203.0.113.9", "64:ff9b::c0a8:101", "::ffff:10.0.0.1", "100.64.0.1", "224.0.0.1", "nas", ""]
        var random = SplitMix64(seed: 7)
        func one<T>(_ values: [T]) -> T { values[random.nextInt(below: values.count)] }
        let tally = FailedLoginTally()
        var oldTally = ReferenceFailedLoginTally(), ledger = LaunchItemLedger(), oldLedger = ReferenceLaunchItemLedger(), at = start
        for _ in 0..<6_000 {
            at += one([0, 1, 60, 200, -5])
            let notice = SystemNotice(kind: one(SystemNotice.Kind.allCases), at: at, name: one(["a", "b", "é", "e\u{301}"]), path: one([nil, "", "/a", "/ab", "/é"]), address: one(addresses),
                                      succeeded: one([true, false]), isManaged: one([true, false]), count: one([1, 1, 3]), insertedLibraries: one([nil, nil, "/x", ""]),
                                      isEnvironmentUnreadable: one([nil, false, true]))
            let failures = tally.record(notice)
            #expect(failures == oldTally.record(notice))
            #expect(SystemNoticeFindings.severity(of: notice, failures: failures) == referenceSeverity(of: notice, failures: failures), "\(notice)")
            let isNew = ledger.record(notice), wasNew = oldLedger.record(notice)
            #expect(isNew == wasNew && ledger.known == oldLedger.known)
        }
    }

    @Test("The check of eNGF's own signature") func ownSignature() {
        typealias Inputs = SelfIntegrity.Inputs
        for team in [nil, "", "T"] as [String?] {
            for app in [SelfIntegrity.Signature.valid, .invalid("why"), .invalid("")] {
                for filter in [nil, .valid, .invalid("no")] as [SelfIntegrity.Signature?] {
                    for filterTeam in [nil, "T", "U", ""] as [String?] {
                        for (running, embedded) in [(nil, nil), ("1", nil), ("2", nil), ("2", "2"), ("1", "2"), (nil, "3")] as [(String?, String?)] {
                            let inputs = Inputs(appTeamID: team, app: app, filter: filter, filterTeamID: filterTeam, runningFilterVersion: running, appVersion: "1", embeddedFilterVersion: embedded)
                            #expect(SelfIntegrity.decide(inputs) == SelfIntegrity.referenceDecide(inputs))
                        }
                    }
                }
            }
        }
    }
}
