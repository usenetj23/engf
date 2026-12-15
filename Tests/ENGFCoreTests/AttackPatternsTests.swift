import Foundation
import Testing
@testable import ENGFCore


private let mb: UInt64 = 1_024 * 1_024

private func makeConnection(host: String, ip: String, port: UInt16, sent: UInt64, received: UInt64,
                            direction: TrafficDirection, first: Date, last: Date) -> Connection {
    let appID = AppIdentity(name: "Chrome", path: "/Applications/Chrome.app",
                            signing: CodeSigning(kind: .unsigned))
    let endpoint = Endpoint(host: host, ip: ip, port: port, transport: .tcp)
    let verdict = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")
    return Connection(app: appID, endpoint: endpoint, direction: direction,
                      bytesSent: sent, bytesReceived: received,
                      firstSeen: first, lastSeen: last, verdict: verdict)
}

@Suite("AttackPatterns")
struct AttackPatternsTests {
    let t = Date(timeIntervalSince1970: 1_800_000_000)
    func at(_ offset: TimeInterval) -> Date { t.addingTimeInterval(offset) }


    @Test("Port scan fires exactly at the distinct-port threshold, not before; repeats never inflate it")
    func portScanThreshold() throws {
        var scan = PortScanDetector()
        let ip = "198.51.100.7"
        for port in 1...11 {
            let r = scan.observe(ip: ip, servicePort: UInt16(port), now: at(0))
            #expect(r == nil)
        }
        let twelfth = scan.observe(ip: ip, servicePort: 12, now: at(0))
        let pattern = try #require(twelfth)
        #expect(pattern.kind == .portScan)
        #expect(pattern.entity == ip)
        #expect(pattern.occurrences == 12)
        #expect(pattern.firstSeen == at(0))
        #expect(pattern.lastSeen == at(0))
        #expect(pattern.id == "portScan|\(ip)")
        #expect(pattern.detail.contains("12 distinct"))

        let repeatHit = scan.observe(ip: ip, servicePort: 1, now: at(5))
        let again = try #require(repeatHit)
        #expect(again.occurrences == 12)
        #expect(again.lastSeen == at(5))
    }

    @Test("Port scan window prunes: a burst older than the window no longer counts")
    func portScanWindowPrunes() throws {
        var scan = PortScanDetector(window: 60, minDistinctPorts: 12)
        let ip = "198.51.100.8"
        for port in 1...12 { _ = scan.observe(ip: ip, servicePort: UInt16(port), now: at(0)) }
        let thirteenth = scan.observe(ip: ip, servicePort: 13, now: at(0))
        #expect(thirteenth != nil)

        let stale = scan.observe(ip: ip, servicePort: 14, now: at(61))
        #expect(stale == nil)

        for port in 2...11 { _ = scan.observe(ip: ip, servicePort: UInt16(port), now: at(61)) }
        let refire = scan.observe(ip: ip, servicePort: 12, now: at(61))
        let refired = try #require(refire)
        #expect(refired.occurrences == 12)
        #expect(refired.firstSeen == at(61))
    }


    @Test("Burst counts events up to the threshold, then resets once the window passes")
    func burstResetsAfterWindow() throws {
        var burst = ConnectionBurstDetector(window: 60, minConnections: 5)
        let ip = "203.0.113.20"
        for i in 0..<4 {
            let r = burst.observe(ip: ip, now: at(Double(i)))
            #expect(r == nil)
        }
        let fifth = burst.observe(ip: ip, now: at(4))
        let hit = try #require(fifth)
        #expect(hit.kind == .connectionBurst)
        #expect(hit.occurrences == 5)

        let stale = burst.observe(ip: ip, now: at(100))
        #expect(stale == nil)
    }


    @Test("Brute force counts only configured service ports; others are ignored and never recorded")
    func bruteForcePortList() throws {
        var bf = BruteForceDetector()
        let ip = "192.0.2.44"
        for i in 0..<19 {
            let r = bf.observe(ip: ip, servicePort: 22, now: at(Double(i)))
            #expect(r == nil)
        }
        let twentieth = bf.observe(ip: ip, servicePort: 22, now: at(19))
        let hit = try #require(twentieth)
        #expect(hit.kind == .bruteForce)
        #expect(hit.occurrences == 20)
        #expect(hit.detail.contains("port 22"))

        for i in 0..<50 {
            let r = bf.observe(ip: ip, servicePort: 443, now: at(20 + Double(i)))
            #expect(r == nil)
        }
        let freshPort = bf.observe(ip: ip, servicePort: 3_306, now: at(100))
        #expect(freshPort == nil)
    }

    @Test("Brute force honours a custom port list")
    func bruteForceCustomPorts() throws {
        var custom = BruteForceDetector(ports: [8080], minAttempts: 3)
        let ip = "192.0.2.45"
        for i in 0..<10 {
            let r = custom.observe(ip: ip, servicePort: 22, now: at(Double(i)))
            #expect(r == nil)
        }
        let first = custom.observe(ip: ip, servicePort: 8080, now: at(20))
        #expect(first == nil)
        let second = custom.observe(ip: ip, servicePort: 8080, now: at(21))
        #expect(second == nil)
        let third = custom.observe(ip: ip, servicePort: 8080, now: at(22))
        let hit = try #require(third)
        #expect(hit.occurrences == 3)
    }


    @Test("Exfiltration sums outbound bytes only; inbound and zero-byte events never count")
    func exfiltrationBytesMath() throws {
        var exfil = ExfiltrationDetector()
        let ip = "198.51.100.200"
        let below = exfil.observe(ip: ip, bytes: 150 * mb, direction: .outgoing, now: at(0))
        #expect(below == nil)
        let inbound = exfil.observe(ip: ip, bytes: 1_000 * mb, direction: .incoming, now: at(1))
        #expect(inbound == nil)
        let zero = exfil.observe(ip: ip, bytes: 0, direction: .outgoing, now: at(2))
        #expect(zero == nil)

        let over = exfil.observe(ip: ip, bytes: 60 * mb, direction: .outgoing, now: at(3))
        let hit = try #require(over)
        #expect(hit.kind == .exfiltrationBurst)
        #expect(hit.occurrences == 2)
        #expect(hit.detail.contains("210 MB"))

        let staleBig = exfil.observe(ip: ip, bytes: 199 * mb, direction: .outgoing, now: at(64))
        #expect(staleBig == nil)
        let topUp = exfil.observe(ip: ip, bytes: 1 * mb, direction: .outgoing, now: at(65))
        let again = try #require(topUp)
        #expect(again.occurrences == 2)
    }


    @Test("AutoBlockRule expiry: the expiresAt instant itself counts as expired")
    func ruleExpiryBoundary() {
        let rule = AutoBlockRule(entity: "1.2.3.4", reason: "test", patternKind: .portScan,
                                 createdAt: at(0), expiresAt: at(900))
        #expect(!rule.isExpired(at: at(899)))
        #expect(rule.isExpired(at: at(900)))
        #expect(rule.isExpired(at: at(901)))
    }

    @Test("AutoBlockSet dedupes an active entity+kind by sliding its expiry and bumping the count")
    func autoBlockDedupe() throws {
        var set = AutoBlockSet()
        let policy = AutoBlockPolicy(ttlSeconds: 900)
        let ip = "203.0.113.99"
        let first = AutoBlockRule(entity: ip, reason: "first", patternKind: .portScan,
                                  createdAt: at(0), expiresAt: at(900))
        let addedFirst = set.add(first, now: at(0), policy: policy)
        #expect(addedFirst)
        #expect(set.rules.count == 1)

        let twin = AutoBlockRule(entity: ip, reason: "second", patternKind: .portScan,
                                 createdAt: at(100), expiresAt: at(1_000))
        let addedTwin = set.add(twin, now: at(100), policy: policy)
        #expect(!addedTwin)
        #expect(set.rules.count == 1)
        #expect(set.rules[0].id == first.id)
        #expect(set.rules[0].expiresAt == at(1_000))
        #expect(set.occurrenceCount(of: set.rules[0]) == 2)

        let other = AutoBlockRule(entity: ip, reason: "brute", patternKind: .bruteForce,
                                  createdAt: at(100), expiresAt: at(1_000))
        let addedOther = set.add(other, now: at(100), policy: policy)
        #expect(addedOther)
        #expect(set.rules.count == 2)

        let later = AutoBlockRule(entity: ip, reason: "again", patternKind: .portScan,
                                  createdAt: at(2_000), expiresAt: at(2_900))
        let addedLater = set.add(later, now: at(2_000), policy: policy)
        #expect(addedLater)
        #expect(set.rules.count == 3)
    }

    @Test("AutoBlockSet cap drops the oldest EXPIRED rule first, even when an active rule is older")
    func autoBlockCapDropsExpiredFirst() throws {
        var set = AutoBlockSet()
        let policy = AutoBlockPolicy(ttlSeconds: 900, maxRules: 3)
        let soonExpired = AutoBlockRule(entity: "e1", reason: "x", patternKind: .portScan,
                                        createdAt: at(50), expiresAt: at(100))
        let a = AutoBlockRule(entity: "e2", reason: "x", patternKind: .portScan,
                              createdAt: at(10), expiresAt: at(1_000))
        let b = AutoBlockRule(entity: "e3", reason: "x", patternKind: .portScan,
                              createdAt: at(20), expiresAt: at(1_000))
        let addedSoon = set.add(soonExpired, now: at(0), policy: policy)
        #expect(addedSoon)
        let addedA = set.add(a, now: at(0), policy: policy)
        #expect(addedA)
        let addedB = set.add(b, now: at(0), policy: policy)
        #expect(addedB)

        let d = AutoBlockRule(entity: "e4", reason: "x", patternKind: .connectionBurst,
                              createdAt: at(200), expiresAt: at(1_100))
        let addedD = set.add(d, now: at(200), policy: policy)
        #expect(addedD)
        #expect(set.rules.count == 3)
        #expect(!set.rules.contains { $0.id == soonExpired.id })
        #expect(set.rules.contains { $0.id == a.id })
        #expect(set.rules.contains { $0.id == b.id })
        #expect(set.rules.contains { $0.id == d.id })
    }

    @Test("AutoBlockSet cap drops the oldest ACTIVE rule when nothing has expired")
    func autoBlockCapDropsOldestActive() throws {
        var set = AutoBlockSet()
        let policy = AutoBlockPolicy(ttlSeconds: 900, maxRules: 2)
        let r1 = AutoBlockRule(entity: "e1", reason: "x", patternKind: .portScan,
                               createdAt: at(0), expiresAt: at(900))
        let r2 = AutoBlockRule(entity: "e2", reason: "x", patternKind: .portScan,
                               createdAt: at(10), expiresAt: at(910))
        let r3 = AutoBlockRule(entity: "e3", reason: "x", patternKind: .portScan,
                               createdAt: at(20), expiresAt: at(920))
        _ = set.add(r1, now: at(0), policy: policy)
        _ = set.add(r2, now: at(10), policy: policy)
        _ = set.add(r3, now: at(20), policy: policy)
        #expect(set.rules.count == 2)
        #expect(!set.rules.contains { $0.id == r1.id })
        #expect(set.rules.contains { $0.id == r2.id })
        #expect(set.rules.contains { $0.id == r3.id })
    }

    @Test("AutoBlockSet.prune removes expired rules and their occurrence metadata")
    func autoBlockPrune() throws {
        var set = AutoBlockSet()
        let policy = AutoBlockPolicy(ttlSeconds: 900)
        let gone = AutoBlockRule(entity: "e1", reason: "x", patternKind: .portScan,
                                 createdAt: at(0), expiresAt: at(100))
        let kept = AutoBlockRule(entity: "e2", reason: "x", patternKind: .bruteForce,
                                 createdAt: at(0), expiresAt: at(1_000))
        _ = set.add(gone, now: at(0), policy: policy)
        _ = set.add(kept, now: at(0), policy: policy)
        set.prune(now: at(200))
        #expect(set.rules.map(\.id) == [kept.id])
        #expect(set.occurrenceCounts[gone.id] == nil)
    }


    @Test("Engine confirms a pattern only at minOccurrences, then refreshes without re-emitting")
    func engineConfirmationGating() throws {
        var engine = PatternEngine(policy: AutoBlockPolicy(minOccurrences: 3),
                                   minDistinctPorts: 2)
        let ip = "203.0.113.9"
        let first = engine.observe(PatternFeed(ip: ip, servicePort: 80, bytes: 0,
                                               direction: .outgoing, timestamp: at(0)))
        #expect(first.isEmpty)
        let second = engine.observe(PatternFeed(ip: ip, servicePort: 443, bytes: 0,
                                                direction: .outgoing, timestamp: at(1)))
        #expect(second.isEmpty)
        let third = engine.observe(PatternFeed(ip: ip, servicePort: 8_080, bytes: 0,
                                               direction: .outgoing, timestamp: at(2)))
        #expect(third.count == 1)
        #expect(third.first?.occurrences == 3)
        #expect(engine.confirmedPatterns.count == 1)

        let fourth = engine.observe(PatternFeed(ip: ip, servicePort: 9_093, bytes: 0,
                                                direction: .outgoing, timestamp: at(3)))
        #expect(fourth.isEmpty)
        #expect(engine.confirmedPatterns.count == 1)
        #expect(engine.confirmedPatterns.first?.occurrences == 4)
    }

    @Test("Engine only feeds enabled kinds")
    func engineRespectsEnabledKinds() throws {
        var engine = PatternEngine(policy: AutoBlockPolicy(minOccurrences: 1),
                                   minAttempts: 2, enabledKinds: [.bruteForce])
        let ip = "203.0.113.10"
        let first = engine.observe(PatternFeed(ip: ip, servicePort: 80, bytes: 0,
                                               direction: .outgoing, timestamp: at(0)))
        #expect(first.isEmpty)
        let second = engine.observe(PatternFeed(ip: ip, servicePort: 443, bytes: 0,
                                                direction: .outgoing, timestamp: at(1)))
        #expect(second.isEmpty)
        let third = engine.observe(PatternFeed(ip: ip, servicePort: 22, bytes: 0,
                                               direction: .outgoing, timestamp: at(2)))
        #expect(third.isEmpty)
        let fourth = engine.observe(PatternFeed(ip: ip, servicePort: 22, bytes: 0,
                                                direction: .outgoing, timestamp: at(3)))
        #expect(fourth.count == 1)
        #expect(fourth.first?.kind == .bruteForce)
    }

    @Test("A brute force on another port to the same address is a new pattern, not a silent update")
    func bruteForceOnAnotherPortIsNew() throws {
        var engine = PatternEngine(policy: AutoBlockPolicy(minOccurrences: 1), minAttempts: 2, enabledKinds: [.bruteForce])
        let ip = "203.0.113.12"
        func feed(_ port: UInt16, _ t: Double) -> [ThreatPattern] {
            engine.observe(PatternFeed(ip: ip, servicePort: port, bytes: 0, direction: .outgoing, timestamp: at(t)))
        }
        _ = feed(22, 0)
        #expect(feed(22, 1).count == 1)
        #expect(engine.autoBlockCandidates(now: at(2)).isEmpty, "outgoing SSH is report only")
        _ = feed(3_389, 3)
        #expect(feed(3_389, 4).count == 1, "a new notification for the RDP pattern")
        #expect(engine.confirmedPatterns.count == 2)
        #expect(engine.autoBlockCandidates(now: at(5)).count == 1)
    }

    @Test("autoBlockCandidates maps confirmed patterns to TTL rules, and policy.enabled gates them")
    func engineAutoBlockCandidates() throws {
        let ip = "203.0.113.11"
        var engine = PatternEngine(policy: AutoBlockPolicy(ttlSeconds: 900, minOccurrences: 1),
                                   minDistinctPorts: 2)
        _ = engine.observe(PatternFeed(ip: ip, servicePort: 80, bytes: 0, direction: .outgoing, timestamp: at(0)))
        _ = engine.observe(PatternFeed(ip: ip, servicePort: 443, bytes: 0, direction: .outgoing, timestamp: at(1)))
        #expect(engine.confirmedPatterns.count == 1)

        let candidates = engine.autoBlockCandidates(now: at(5))
        #expect(candidates.count == 1)
        #expect(candidates[0].entity == ip)
        #expect(candidates[0].patternKind == .portScan)
        #expect(candidates[0].createdAt == at(5))
        #expect(candidates[0].expiresAt == at(905))
        #expect(candidates[0].reason.contains("Port scan"))

        var off = PatternEngine(policy: AutoBlockPolicy(enabled: false, minOccurrences: 1),
                                minDistinctPorts: 2)
        _ = off.observe(PatternFeed(ip: ip, servicePort: 80, bytes: 0, direction: .outgoing, timestamp: at(0)))
        _ = off.observe(PatternFeed(ip: ip, servicePort: 443, bytes: 0, direction: .outgoing, timestamp: at(1)))
        #expect(off.confirmedPatterns.count == 1)
        #expect(off.autoBlockCandidates(now: at(5)).isEmpty)
    }

    @Test("An outgoing connection burst is reported but never proposed for an automatic block")
    func outgoingBurstIsNotAutoBlocked() throws {
        let ip = "142.251.98.113"
        var engine = PatternEngine(policy: AutoBlockPolicy(ttlSeconds: 900, minOccurrences: 1), minConnections: 5)
        for i in 0..<6 {
            _ = engine.observe(PatternFeed(ip: ip, servicePort: 443, bytes: 0, direction: .outgoing, timestamp: at(Double(i))))
        }
        #expect(engine.confirmedPatterns.contains { $0.kind == .connectionBurst && $0.entity == ip })
        #expect(engine.autoBlockCandidates(now: at(10)).isEmpty)
    }

    @Test("Repeated outgoing SSH to one host is reported but never proposed for an automatic block")
    func outgoingBruteForceIsNotAutoBlocked() throws {
        let ip = "140.82.121.4"
        var engine = PatternEngine(policy: AutoBlockPolicy(ttlSeconds: 900, minOccurrences: 1), minAttempts: 3)
        for i in 0..<4 {
            _ = engine.observe(PatternFeed(ip: ip, servicePort: 22, bytes: 0, direction: .outgoing, timestamp: at(Double(i))))
        }
        #expect(engine.confirmedPatterns.contains { $0.kind == .bruteForce && $0.entity == ip })
        #expect(engine.autoBlockCandidates(now: at(10)).isEmpty)
    }

    @Test("Outgoing guessing on another credential port is still proposed for an automatic block")
    func outgoingRDPBruteForceIsAutoBlocked() throws {
        let ip = "198.51.100.8"
        var engine = PatternEngine(policy: AutoBlockPolicy(ttlSeconds: 900, minOccurrences: 1), minAttempts: 3)
        for i in 0..<4 {
            _ = engine.observe(PatternFeed(ip: ip, servicePort: 3_389, bytes: 0, direction: .outgoing, timestamp: at(Double(i))))
        }
        #expect(engine.autoBlockCandidates(now: at(10)).contains { $0.patternKind == .bruteForce && $0.entity == ip })
    }

    @Test("Password guessing aimed at this Mac is still proposed for an automatic block")
    func inboundBruteForceIsAutoBlocked() throws {
        let ip = "198.51.100.7"
        var engine = PatternEngine(policy: AutoBlockPolicy(ttlSeconds: 900, minOccurrences: 1), minAttempts: 3)
        for i in 0..<4 {
            _ = engine.observe(PatternFeed(ip: ip, servicePort: 22, bytes: 0, direction: .incoming, timestamp: at(Double(i))))
        }
        #expect(engine.autoBlockCandidates(now: at(10)).contains { $0.patternKind == .bruteForce && $0.entity == ip })
    }

    @Test("PatternEngine.reset clears confirmed patterns and every detector window")
    func engineReset() throws {
        var engine = PatternEngine(policy: AutoBlockPolicy(minOccurrences: 1),
                                   minDistinctPorts: 2)
        let ip = "203.0.113.12"
        _ = engine.observe(PatternFeed(ip: ip, servicePort: 80, bytes: 0, direction: .outgoing, timestamp: at(0)))
        let confirm = engine.observe(PatternFeed(ip: ip, servicePort: 443, bytes: 0, direction: .outgoing, timestamp: at(1)))
        #expect(confirm.count == 1)
        engine.reset()
        #expect(engine.confirmedPatterns.isEmpty)
        let fresh = engine.observe(PatternFeed(ip: ip, servicePort: 8_080, bytes: 0, direction: .outgoing, timestamp: at(2)))
        #expect(fresh.isEmpty)
    }

    @Test("Detector reset clears its window")
    func detectorReset() throws {
        var scan = PortScanDetector(window: 60, minDistinctPorts: 2)
        let ip = "198.51.100.30"
        _ = scan.observe(ip: ip, servicePort: 80, now: at(0))
        let fired = scan.observe(ip: ip, servicePort: 443, now: at(1))
        #expect(fired != nil)
        scan.reset()
        let afterReset = scan.observe(ip: ip, servicePort: 8_080, now: at(2))
        #expect(afterReset == nil)
    }


    @Test("PatternFeed maps a Connection's ip, port, sent bytes, direction and lastSeen")
    func patternFeedMapsConnection() throws {
        let conn = makeConnection(host: "example.com", ip: "93.184.216.34", port: 443,
                                  sent: 1_000, received: 5_000, direction: .outgoing,
                                  first: at(-100), last: at(0))
        let feed = PatternFeed(conn)
        #expect(feed.ip == "93.184.216.34")
        #expect(feed.servicePort == 443)
        #expect(!feed.isLocalPeer)
        #expect(feed.bytes == 1_000)
        #expect(feed.direction == .outgoing)
        #expect(feed.timestamp == at(0))
    }

    @Test("Flood kinds are documented as NOT flow-detectable; the rest are")
    func floodKindsNeedRawPackets() {
        #expect(ThreatPatternKind.portScan.isDetectableFromFlows)
        #expect(ThreatPatternKind.connectionBurst.isDetectableFromFlows)
        #expect(ThreatPatternKind.bruteForce.isDetectableFromFlows)
        #expect(ThreatPatternKind.exfiltrationBurst.isDetectableFromFlows)
        #expect(!ThreatPatternKind.synFlood.isDetectableFromFlows)
        #expect(!ThreatPatternKind.icmpFlood.isDetectableFromFlows)
    }
}