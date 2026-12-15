import Foundation
import Testing
@testable import ENGFCore

private func killAlert(_ kind: SecurityAlertKind, app: String? = "badapp",
                       entity: String = "evil.example", at: Date,
                       message: String? = nil) -> SecurityAlert {
    SecurityAlert(kind: kind, severity: .warning,
                  message: message ?? "test \(kind.title) on \(entity)",
                  entity: entity, appNames: app.map { [$0] } ?? [], occurredAt: at)
}

private func isHHMM(_ s: some StringProtocol) -> Bool {
    let c = Array(s)
    return c.count == 5 && c[0].isNumber && c[1].isNumber && c[2] == ":" && c[3].isNumber && c[4].isNumber
}

@Suite("KillChain")
struct KillChainTests {
    let t = Date(timeIntervalSince1970: 1_800_000_000)
    func at(_ offset: TimeInterval) -> Date { t.addingTimeInterval(offset) }

    @Test("Three distinct families on one entity fire exactly one chain; cooldown suppresses the next within 3600 s")
    func firesOnceThenCoolsDown() throws {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.dnsTunnel, at: at(420)), now: at(420)) == nil)
        let outcome = c.observeChain(killAlert(.uploadSpike, at: at(600)), now: at(600))
        let chain = try #require(outcome)
        #expect(chain.entityKey == "proc:badapp")
        #expect(chain.entity == "badapp")
        #expect(chain.families == ["c2", "dns", "exfil"])
        #expect(chain.steps.count == 3)

        #expect(c.observeChain(killAlert(.portScan, entity: "scanner.example", at: at(700)), now: at(700)) == nil)
        #expect(c.observeChain(killAlert(.cleartext, at: at(750)), now: at(750)) == nil)
        #expect(c.observeChain(killAlert(.repeatedBlock, at: at(800)), now: at(800)) == nil)

        #expect(c.observeChain(killAlert(.portScan, at: at(4300)), now: at(4300)) == nil)
        #expect(c.observeChain(killAlert(.cleartext, at: at(4350)), now: at(4350)) == nil)
        #expect(c.observeChain(killAlert(.threatHit, at: at(4400)), now: at(4400)) != nil)
        #expect(c.chainsFired == 1)
    }

    @Test("Cleartext, ML anomaly and a retried block (three curl tests) do not chain, even all at warning")
    func curlTestsDoNotChain() {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.cleartext, app: "curl", at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.mlAnomaly, app: "curl", at: at(60)), now: at(60)) == nil)
        #expect(c.observeChain(killAlert(.repeatedBlock, app: "curl", at: at(120)), now: at(120)) == nil)
        #expect(c.chainsFired == 0)
        #expect(c.observeChain(killAlert(.threatHit, app: "curl", at: at(180)), now: at(180)) != nil)
    }

    @Test("Generated domain, DNS tunnel and upload spike (all warning) fire without a strong step")
    func mediumChainFires() {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.dga, at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.dnsTunnel, at: at(60)), now: at(60)) == nil)
        #expect(c.observeChain(killAlert(.uploadSpike, at: at(120)), now: at(120)) != nil)
    }

    @Test("One medium finding with weak ones does not fire")
    func oneMediumIsNotEnough() {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.cleartext, app: "curl", at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.uploadSpike, app: "curl", at: at(60)), now: at(60)) == nil)
        #expect(c.observeChain(killAlert(.repeatedBlock, app: "curl", at: at(120)), now: at(120)) == nil)
    }

    @Test("Info findings never count, and a chain needs a strong step")
    func infoAndWeakSteps() {
        var c = KillChainCorrelator()
        func info(_ kind: SecurityAlertKind, _ off: TimeInterval) -> SecurityAlert {
            SecurityAlert(kind: kind, severity: .info, message: "x", entity: "h.example", appNames: ["app"], occurredAt: at(off))
        }
        #expect(c.observeChain(info(.threatHit, 0), now: at(0)) == nil)
        #expect(c.observeChain(info(.beacon, 10), now: at(10)) == nil)
        #expect(c.observeChain(killAlert(.cleartext, app: "app", at: at(20)), now: at(20)) == nil)
        #expect(c.observeChain(killAlert(.mlAnomaly, app: "app", at: at(30)), now: at(30)) == nil)
        #expect(c.observeChain(killAlert(.suspiciousPort, app: "app", at: at(40)), now: at(40)) == nil)
        let critical = SecurityAlert(kind: .suspiciousPort, severity: .critical, message: "x", entity: "h", appNames: ["app"], occurredAt: at(50))
        #expect(c.observeChain(critical, now: at(50)) != nil)
    }

    @Test("A real chain (beacon, DNS tunnel, exfiltration burst) still fires")
    func realChainFires() {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.dnsTunnel, at: at(60)), now: at(60)) == nil)
        #expect(c.observeChain(killAlert(.exfiltrationBurst, at: at(120)), now: at(120)) != nil)
    }

    @Test("Three events of the SAME family never chain (grouping bounds false positives)")
    func sameFamilyNeverChains() {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.dga, at: at(100)), now: at(100)) == nil)
        #expect(c.observeChain(killAlert(.threatHit, at: at(200)), now: at(200)) == nil)
        #expect(c.chainsFired == 0)
    }

    @Test("newHost and watchlistHit map to no family and never count")
    func noiseKindsNeverCount() {
        var c = KillChainCorrelator()
        let feed: [(SecurityAlertKind, TimeInterval)] = [(.newHost, 0), (.watchlistHit, 100), (.beacon, 200), (.dga, 300)]
        for (kind, off) in feed {
            #expect(c.observeChain(killAlert(kind, at: at(off)), now: at(off)) == nil)
        }
        #expect(c.chainsFired == 0)
    }

    @Test("Entity key prefers process over host: one app across hosts chains; many apps on one host do not")
    func processPreferredOverHost() throws {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.beacon, entity: "a.example", at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.dnsTunnel, entity: "b.example", at: at(100)), now: at(100)) == nil)
        let outcome = c.observeChain(killAlert(.uploadSpike, entity: "c.example", at: at(200)), now: at(200))
        let chain = try #require(outcome)
        #expect(chain.entityKey == "proc:badapp")
        #expect(chain.steps.count == 3)

        var d = KillChainCorrelator()
        #expect(d.observeChain(killAlert(.beacon, app: "alpha", at: at(0)), now: at(0)) == nil)
        #expect(d.observeChain(killAlert(.dnsTunnel, app: "beta", at: at(100)), now: at(100)) == nil)
        #expect(d.observeChain(killAlert(.uploadSpike, app: "gamma", at: at(200)), now: at(200)) == nil)
        #expect(d.chainsFired == 0)
        #expect(d.trackedEntities == 3)

        var h = KillChainCorrelator()
        #expect(h.observeChain(killAlert(.beacon, app: nil, entity: "93.184.216.34", at: at(0)), now: at(0)) == nil)
        #expect(h.observeChain(killAlert(.dnsTunnel, app: nil, entity: "93.184.216.34", at: at(100)), now: at(100)) == nil)
        let ipOutcome = h.observeChain(killAlert(.uploadSpike, app: nil, entity: "93.184.216.34", at: at(200)), now: at(200))
        let ipChain = try #require(ipOutcome)
        #expect(ipChain.entityKey == "ip:93.184.216.34")
        #expect(h.observeChain(killAlert(.cleartext, app: nil, entity: "", at: at(300)), now: at(300)) == nil)
    }

    @Test("Events older than the sliding window are dropped before firing")
    func windowExpiry() {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(c.observeChain(killAlert(.dnsTunnel, at: at(500)), now: at(500)) == nil)
        #expect(c.observeChain(killAlert(.uploadSpike, at: at(1300)), now: at(1300)) == nil)
        #expect(c.chainsFired == 0)

        var d = KillChainCorrelator()
        #expect(d.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(d.observeChain(killAlert(.dnsTunnel, at: at(500)), now: at(500)) == nil)
        #expect(d.observeChain(killAlert(.uploadSpike, at: at(800)), now: at(800)) != nil)
    }

    @Test("Message is a Wiretap-style summary plus a readable HH:mm family/kind timeline")
    func timelineIsReadable() throws {
        var c = KillChainCorrelator()
        #expect(c.observeChain(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        let long = String(repeating: "x", count: 200)
        #expect(c.observeChain(killAlert(.dnsTunnel, at: at(420), message: long), now: at(420)) == nil)
        let outcome = c.observeChain(killAlert(.uploadSpike, at: at(600)), now: at(600))
        let chain = try #require(outcome)
        let lines = chain.message.components(separatedBy: "\n")
        #expect(lines.count == 4)
        #expect(lines[0] == "Correlated attack chain on badapp: 3 independent signal families "
                           + "(c2, dns, exfil) inside 15 min (treat as an active incident)")
        for line in lines.dropFirst() {
            #expect(isHHMM(line.prefix(5)), "each step line starts with HH:mm: \(line)")
            #expect(line.contains(": "), "step line carries family/kind: message: \(line)")
        }
        #expect(lines[1].contains("c2/Beaconing"))
        #expect(lines[2].contains(String(repeating: "x", count: 80) + "…"))
        #expect(lines[3].contains("exfil/Upload Spike"))
        #expect(chain.steps.map(\.family) == ["c2", "dns", "exfil"])
        #expect(chain.steps.map(\.kind) == [.beacon, .dnsTunnel, .uploadSpike])
    }

    @Test("observe() yields a SecurityAlert exactly when the taxonomy carries a killchain kind")
    func observeKindGating() {
        let hasChainKind = SecurityAlertKind(rawValue: KillChainCorrelator.chainKindRawValue) != nil
        var c = KillChainCorrelator()
        #expect(c.observe(killAlert(.beacon, at: at(0)), now: at(0)) == nil)
        #expect(c.observe(killAlert(.dnsTunnel, at: at(420)), now: at(420)) == nil)
        let fired = c.observe(killAlert(.uploadSpike, at: at(600)), now: at(600))
        if hasChainKind {
            #expect(fired?.severity == .critical)
            #expect(fired?.kind.rawValue == "killchain")
            #expect(fired?.entity == "badapp")
        } else {
            #expect(fired == nil)
            #expect(c.chainsFired == 1)
        }
    }
}
