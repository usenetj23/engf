import Foundation
import Testing
@testable import ENGFCore

@Suite("Model decisions") struct ModelDecisionTests {
    private static let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test func volumeIsJudgedAsSwiftDid() {
        var random = SeededGenerator(5), raised = 0
        for _ in 0..<300 {
            var known: [String: ReferenceBaseline] = [:], toldBefore: Set<String> = [], baselines: [String: TrafficBaseline] = [:], told: Set<String> = []
            for _ in 0..<6 {
                let minutes = (0..<Int.random(in: 1...15, using: &random)).map { _ in
                    var moved: [String: Double] = [:]
                    for id in ["a", "b", "c", "zażółć"] where Int.random(in: 0..<10, using: &random) < 6 {
                        moved[id] = [0, 0.5, 900, 1_000, 1_100, 60_000, 9e9].randomElement(using: &random)!
                    }
                    return moved
                }
                var wanted: [String] = []
                for (minute, moved) in minutes.enumerated() {
                    for id in Set(known.keys).union(moved.keys).sorted() {
                        var baseline = known[id] ?? ReferenceBaseline(known: TrafficBaseline())
                        let bytes = moved[id] ?? 0
                        if let far = baseline.deviation(bytes: bytes) {
                            if toldBefore.insert(id).inserted { wanted.append("\(id) \(minute) \(bytes) \(far) \(baseline.known.mean)") }
                        } else { toldBefore.remove(id) }
                        baseline.observe(bytes: bytes)
                        known[id] = baseline
                    }
                }
                known = known.filter { $0.value.known.mean >= 1 }
                let pass = VolumePass(minutes: minutes, baselines: baselines, told: told)
                (baselines, told) = (pass.baselines, pass.told)
                #expect(pass.raised.map { "\($0.appID) \($0.minute) \($0.bytes) \($0.deviation) \($0.usual)" } == wanted)
                #expect(told == toldBefore)
                #expect(baselines.mapValues { "\($0)" } == known.mapValues { "\($0.known)" })
                raised += wanted.count
            }
        }
        #expect(raised > 300)
    }

    @Test func anAnswerIsSuggestedAsSwiftDid() {
        var random = SeededGenerator(6), suggested: [RuleAction?: Int] = [:]
        func pick<T>(_ values: [T]) -> T { values.randomElement(using: &random)! }
        let names = ["App", "Zażółć", "app.x"], bundles = ["app.x", "app.y", nil], paths = ["/x", "", "app.x", nil]
        let hosts = ["www.example.com", "API.Example.com.", "a.b.co.uk", "c.b.co.uk", "x.github.io", "y.github.io", "203.0.113.4", "2001:db8::1", "com", "a..b"]
        for _ in 0..<4_000 {
            let rules = (0..<pick([0, 1, 4, 40])).map { _ in
                let app: AppMatcher = pick([.any, .appleServices, .app(AppRef(name: pick(names), bundleID: pick(bundles), path: pick(paths)))])
                let host = pick(hosts)
                return Rule(name: pick(["", "", "Auto-block x"]), action: pick([.allow, .allow, .deny, .ask, .pass]),
                            condition: RuleCondition(app: app, server: pick([.any, .host(host), .domain(host), .regex("x")]), port: pick([.any, .single(443), .single(80), .range(1, 500)])),
                            groupID: UUID())
            }
            let app = AppIdentity(name: pick(names), bundleID: pick(bundles), path: pick(paths) ?? "", signing: CodeSigning(kind: .unsigned))
            let request = ConnectionRequest(app: app, endpoint: Endpoint(host: pick(hosts + [nil]), ip: "203.0.113.9", port: pick([443, 80, 22]), transport: .tcp),
                                            direction: .outgoing, interface: .wifi)
            let signals = ConnectionAdvisor.Signals(
                threat: pick([nil, nil, .clean, .error, .suspicious, .malicious]), threatIsShared: pick([true, false]), tracker: pick([nil, nil, "Ads (X)"]), trackerIsNeeded: pick([true, false]),
                looksGenerated: pick([true, false, false]), isSigned: pick([true, true, false]), isSuspiciousPort: pick([true, false, false]))
            let advice = ConnectionAdvisor(rules: rules).advise(request, signals: signals)
            #expect(advice == ReferenceAdvisor(rules: rules).advise(request, signals: signals))
            suggested[advice.recommendation, default: 0] += 1
        }
        #expect(suggested.count == 3 && suggested.values.allSatisfy { $0 > 100 }, "\(suggested)")
    }

    @Test func aProgramIsWarnedAboutAsSwiftDid() {
        var random = SeededGenerator(7), told: [String: Int] = [:]
        func pick<T>(_ values: [T]) -> T { values.randomElement(using: &random)! }
        let paths = ["", "/Applications/A.app", "/tmp/a", "/Users/me/Downloads/a", "/Users/me//Downloads", "/Users/Downloads", "/private/var/folders/q/AppTranslocation/x/A.app", "/var/folders/a"]
        let labels = ["www", "", "com", "xn--", "XN--bcher-kva", "xn--pple-43d", "xn--80ak6aa92e", "xn--paypal-dm0c", "xn--zzzzzzzzzzzz", "bücher", "xn--ü"]
        for _ in 0..<4_000 {
            var signing = CodeSigning(kind: pick([.unsigned, .developerID, .appleSystem, .adHoc]))
            signing.signerName = pick([nil, "S"]); signing.cdhash = pick([nil, "h"]); signing.isReplaced = pick([nil, true, false]); signing.isDevelopment = pick([nil, true, false])
            let app = AppIdentity(name: "x", path: pick(paths), signing: signing)
            var host: String? = (0..<pick([1, 2, 3])).map { _ in
                pick([true, false]) ? pick(labels) : "xn--" + String((0..<pick([2, 5, 9, 70])).map { _ in pick(Array("abcxyz0189-")) })
            }.joined(separator: ".")
            if pick([true, false, false]) { host = nil }
            let found = ProgramWarning.of(app, host: host)
            #expect(found == ReferenceProgramWarning.of(app, host: host), "\(host ?? "")")
            for warning in found { told[String("\(warning)".prefix(12)), default: 0] += 1 }
        }
        #expect(told.count == 7, "\(told)")
        for path in ["/x/a\u{202E}b.dylib", "/x/Zażółć.dylib", "/x/a\u{2028}\u{7}", "/x/y/"] {
            #expect(ProgramWarning.unsignedLibraries([path, "/z"]) == ReferenceProgramWarning.unsignedLibraries([path, "/z"]))
        }
    }

    @Test func theFeedKeepsWhatSwiftKept() {
        var random = SeededGenerator(8)
        func pick<T>(_ values: [T]) -> T { values.randomElement(using: &random)! }
        for _ in 0..<1_000 {
            func findings() -> [SecurityAlert] {
                (0..<pick([0, 3, 20])).map { _ in
                    SecurityAlert(kind: pick([.beacon, .dga, .selfIntegrity, .uploadSpike]), severity: pick([.info, .warning, .critical]), message: "m",
                                  entity: pick(["a", "b", "app:x", "zażółć"]), appNames: [], occurredAt: Self.now.addingTimeInterval(pick([-90_000, -60, 0])))
                }
            }
            let (asked, settled, later) = (findings(), findings(), findings())
            let kinds: Set<SecurityAlertKind> = pick([[], [.dga], [.dga, .beacon]]), hosts: Set<String> = pick([[], ["a"], ["zażółć", "app:x"]])
            let cleared: Date? = pick([nil, Self.now.addingTimeInterval(-60)]), normal = pick(["b", "none"])
            var wanted = (asked.filter { !hosts.contains($0.entity) } + settled + later.filter { !hosts.contains($0.entity) }).filter { !kinds.contains($0.kind) && $0.entity != normal }
            if let cleared { wanted.removeAll { $0.occurredAt <= cleared } }
            let kept = FindingFeed.kept([.init(asked), .init(settled, isAsked: false), .init(later)], ignoredKinds: kinds, ignoredHosts: hosts, clearedAt: cleared) { $0.entity == normal }
            #expect(kept == wanted)

            var handled: [String: Date] = ["gone": Self.now.addingTimeInterval(-90_000), "day": Self.now.addingTimeInterval(-86_400)]
            for finding in asked where pick([true, false]) { handled[finding.id] = finding.occurredAt }
            let all = SecurityAlert.uniqued(asked + later), shown = Set(all.map(\.id))
            let known = handled.filter { $0.value >= Self.now.addingTimeInterval(-86_400) || shown.contains($0.key) }
            let new = all.filter { $0.severity == .critical && known[$0.id] == nil }
            let criticals = FindingFeed.Criticals(all, handled: handled, now: Self.now)
            #expect(criticals.new == new && criticals.mayLockDown == new.contains { $0.kind != .selfIntegrity })
            #expect(criticals.handled == new.reduce(into: known) { $0[$1.id] = Self.now })

            if var one = asked.first, var other = later.first {
                (one.bytes, other.bytes) = (pick([nil, 5, 9]), pick([nil, 5, 9]))
                let isLeft = one.occurredAt > cleared ?? .distantPast && (one.severity, one.bytes ?? 0) > (other.severity, other.bytes ?? 0)
                #expect(FindingFeed.takesPlace(other, of: one, clearedAt: cleared) == !isLeft)
            }
        }
    }
}
