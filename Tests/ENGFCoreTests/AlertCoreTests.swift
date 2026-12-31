import Foundation
import Testing
@testable import ENGFCore

@Suite("Alerts against the reference") struct AlertCoreTests {
    private static let now = Date(timeIntervalSinceReferenceDate: 800_000_000.3)
    private static let hosts: [String?] = [
        nil, nil, "plain.example", "Plain.Example.", "push.apple.com", "api.openai.com", "eu.groq.com", "registry.npmjs.org", "xjw3k9qpzt7v.com", "mail.xkqzrtvplmwhbnc.com",
        "xkqzrtvplmwq.workers.dev", "node.azureedge.net", "notary-submissions-prod.s3.amazonaws.com", "caldav.icloud.com", "d.dropbox.com", "tenant.sharepoint.com", "app.box.com",
        "www.googleapis.com", "bücher.example", "bu\u{308}cher.example", "ż.xkqzrtvplmwhbnc.com", String(repeating: "a", count: 41) + ".example", String(repeating: "ab.", count: 20) + "cd",
        String(repeating: "e\u{301}", count: 35) + ".example",
    ]
    private static let programs = ["Mail", "claude", "Code Helper", "code\u{335}", "curl", "é", "e\u{301}", "OneDrive", "Dropbox", "Google Drive", "Box", "networkQuality", "cloudd", "notarytool",
                                   "dataaccessd", "macOS kernel", "KERNEL", "\u{212a}iro"]
    private static let addresses = ["203.0.113.7", "17.5.1.2", "171.5.1.2", "185.199.108.153", "8.8.8.8", "198.51.100.4", "2001:db8::1", "192.168.1.9", "fe80::1", "224.0.0.251", "nonsense", "", "23.40.0.1"]

    private static let fitting: [(program: String, host: String)] = [("networkQuality", "push.apple.com"), ("cloudd", "caldav.icloud.com"), ("notarytool", "notary-submissions-prod.s3.amazonaws.com"),
                                  ("OneDrive", "tenant.sharepoint.com"), ("Dropbox", "d.dropbox.com"), ("Google Drive", "www.googleapis.com"), ("Box", "app.box.com")]

    private func pick<T>(_ values: [T], _ random: inout SplitMix64) -> T { values[random.nextInt(below: values.count)] }

    private func connection(_ random: inout SplitMix64, rules: [Rule]) -> Connection {
        let fitting = random.nextInt(below: 6) == 0 ? pick(Self.fitting, &random) : nil
        let name = fitting?.program ?? pick(Self.programs, &random), ip = pick(Self.addresses, &random)
        let app = name == "KERNEL" ? AppIdentity.kernel
            : AppIdentity(name: name, path: "/\(name)", signing: CodeSigning(kind: pick([.appleSystem, .developerID, .unsigned, .adHoc], &random)))
        let geo: GeoLocation? = switch random.nextInt(below: 8) {
        case 0: .local
        case 1: GeoLocation(country: "Russia", countryCode: "RU", latitude: 0, longitude: 0)
        case 2: GeoLocation(country: "Poland", countryCode: "PL", latitude: 0, longitude: 0)
        default: nil
        }
        var endpoint = Endpoint(host: nil, ip: ip, port: pick([443, 53, 853, 4_444, 80, 21, UInt16(random.nextInt(below: 60_000))], &random),
                                transport: pick(TransportProtocol.allCases, &random), geo: geo, onLocalSubnet: random.nextInt(below: 12) == 0 ? true : nil)
        endpoint.host = fitting?.host ?? pick(Self.hosts, &random)
        let last = Self.now.addingTimeInterval(-Double(random.nextInt(below: 24)) * 600), count = pick([1, 2, 5, 12, 40, 700], &random)
        let first = last.addingTimeInterval(-pick([0, 59, 60, 600, 7_000, 400_000], &random))
        let isDenied = random.nextInt(below: 4) == 0
        let source: Verdict.Source = isDenied ? .blocklist(id: UUID(), entry: pick([ip, "185.199.108.0/22", "plain.example"], &random))
            : !rules.isEmpty && random.nextInt(below: 2) == 0 ? .rule(pick(rules, &random).id) : .modeDefault(.silentAllow)
        return Connection(app: app, endpoint: endpoint, direction: random.nextInt(below: 12) == 0 ? .incoming : .outgoing,
                          bytesSent: fitting != nil ? 60_000_000 : pick([0, 0, 500, 900_000, 52_428_799, 52_428_800, 9_000_000_000], &random), bytesReceived: pick([0, 500, 80_000], &random),
                          connectionCount: count, firstSeen: first, lastSeen: last, verdict: Verdict(action: isDenied ? .deny : .allow, source: source, reason: "")).reported()
    }

    private func crowd(_ random: inout SplitMix64, rules: [Rule]) -> [Connection] {
        (0..<60).map { i in
            var c = connection(&random, rules: rules)
            c.app.name = i < 25 ? "scanner" : "Mail"
            c.endpoint = Endpoint(host: "host\(i % 7).example", ip: "203.0.113.\(i % 7)", port: UInt16(i < 25 ? 1_000 + i : 443), transport: .tcp)
            c.direction = .outgoing; c.bytesSent = i == 40 ? 40_000_000 : UInt64(900 + i); c.bytesReceived = i == 40 ? 3 : UInt64(5_000 + i)
            c.connectionCount = 2; c.lastSeen = Self.now; c.firstSeen = Self.now.addingTimeInterval(-Double(30 + i % 5))
            return c.reported()
        }
    }

    private func rules() -> [Rule] {
        let app = AppMatcher.app(AppRef(name: "curl", path: "/curl"))
        let group = UUID()
        var all = [Rule(action: .allow, condition: RuleCondition(app: app, server: .host("plain.example")), groupID: group),
                   Rule(action: .allow, condition: RuleCondition(app: .any, server: .host("plain.example")), groupID: group),
                   Rule(action: .allow, condition: RuleCondition(app: app, server: .any), groupID: group),
                   Rule(action: .deny, condition: RuleCondition(app: app, server: .domain("example")), groupID: group),
                   Rule(action: .allow, condition: RuleCondition(app: app, server: .domain("example")), groupID: group)]
        all[4].isEnabled = false
        var twin = all[1]
        twin.condition.app = app
        return all + [twin]
    }

    @Test("The same alerts, worst and latest first", arguments: UInt64(1)...40)
    func findings(seed: UInt64) {
        var random = SplitMix64(seed: seed)
        let rules = rules()
        var connections = (0..<[0, 30, 60, 300][random.nextInt(below: 4)]).map { _ in connection(&random, rules: rules) }
        if seed % 3 == 0 { connections += crowd(&random, rules: rules) }
        let statuses: [ThreatIntelVerdict.Status] = [.clean, .suspicious, .malicious, .error]
        let verdicts = Dictionary(uniqueKeysWithValues: Self.addresses.filter { _ in random.nextInt(below: 3) == 0 }.map { ip in
            (ip, ThreatIntelVerdict(ip: ip, provider: .abuseipdb, status: pick(statuses, &random), score: pick([0, 49, 50, 74, 75, 100], &random),
                                    detail: pick(["9 reports", "Content Delivery Network", "a CDN node"], &random)))
        })
        let kinds = Set(SecurityAlertKind.allCases.filter { _ in seed % 4 == 0 && random.nextInt(below: 5) == 0 })
        let ignored: Set<String> = seed % 5 == 0 ? ["bu\u{308}cher.example", "198.51.100.4", "plain.example"] : []
        let new = SecurityAlertEngine.evaluate(connections: connections, threatVerdicts: verdicts, ignoredKinds: kinds, ignoredHosts: ignored, rules: rules, now: Self.now)
        let old = ReferenceSecurityAlertEngine.evaluate(connections: connections, threatVerdicts: verdicts, ignoredKinds: kinds, ignoredHosts: ignored, rules: rules, now: Self.now)
        let newByID: [SecurityAlert] = new.sorted { $0.id < $1.id }, oldByID: [SecurityAlert] = old.sorted { $0.id < $1.id }
        #expect(newByID == oldByID)
        let isOrdered = zip(new, new.dropFirst()).allSatisfy { a, b in a.severity == b.severity ? a.occurredAt >= b.occurredAt : a.severity > b.severity }
        #expect(isOrdered)
        for c in connections { #expect(FlowFeatures.extract(from: c) == ReferenceFlowFeatures.extract(from: c)) }
    }

    @Test("The generated connections meet every kind and grade")
    func coverage() {
        var seen: Set<String> = []
        for seed in UInt64(100)..<160 {
            var random = SplitMix64(seed: seed)
            let rules = rules(), connections = (0..<80).map { _ in connection(&random, rules: rules) } + crowd(&random, rules: rules)
            let verdicts = Dictionary(uniqueKeysWithValues: Self.addresses.map { ($0, ThreatIntelVerdict(ip: $0, provider: .abuseipdb, status: .malicious, score: 60 + random.nextInt(below: 30), detail: "")) })
            for alert in ReferenceSecurityAlertEngine.evaluate(connections: connections, threatVerdicts: verdicts, rules: rules, now: Self.now) {
                seen.insert("\(alert.kind) \(alert.severity)")
                if let reason = alert.message.split(separator: "(").last { seen.insert(String(reason)) }
            }
        }
        for kind in ["newHost info", "beacon warning", "beacon info", "suspiciousPort critical", "suspiciousPort warning", "cleartext info", "watchlistHit info", "watchlistHit warning",
                     "threatHit info", "threatHit warning", "threatHit critical", "dnsTunnel warning", "repeatedBlock info", "repeatedBlock warning", "uploadSpike info", "uploadSpike warning", "dga warning", "mlAnomaly info", "mlAnomaly warning", "portScan warning",
                     "known service)", "AI agent to its own provider)", "allowed by a rule for this program and host)", "kernel traffic without a program behind it)", "Apple network quality test)",
                     "Apple system service to Apple)", "Apple notarization upload)", "account sync service to an account server)", "sync client to its own service)"] {
            #expect(seen.contains(kind), "\(kind)")
        }
    }

    @Test("Names that look made up", arguments: UInt64(1)...8)
    func generatedNames(seed: UInt64) {
        var random = SplitMix64(seed: seed)
        let ends = [".com", ".co.uk", ".workers.dev", ".github.io", ".r2.dev", "..com", ".", "", ".公司", ".1.2.3"], letters = Array("abcdeqzxkvrtwpy0123456789-")
        var found = 0
        for _ in 0..<1_500 {
            let label = String((0..<(5 + random.nextInt(below: 14))).map { _ in letters[random.nextInt(below: random.nextInt(below: 2) == 0 ? 16 : letters.count)] })
            let host = pick(["", "a.", "é.", ".", "XN--", "xn--", "1.2.", "a:"], &random) + label + pick(ends, &random)
            let new = DGADetector.score(host: host), old = ReferenceDGADetector.score(host: host)
            #expect(new == old, "\(host)")
            found += new == nil ? 0 : 1
        }
        #expect(found > 50)
        for host in Self.hosts.compactMap(\.self) + Self.addresses { #expect(DGADetector.score(host: host) == ReferenceDGADetector.score(host: host), "\(host)") }
    }

    @Test("Shared addresses and AI providers")
    func lookups() {
        var random = SplitMix64(seed: 5)
        for range in ReferenceSharedInfrastructure.sharedRanges {
            for _ in 0..<40 {
                var bytes = range.network.bytes
                bytes[1] = UInt8(truncatingIfNeeded: Int(bytes[1]) + random.nextInt(below: 12) - 4)
                bytes[2] = UInt8(truncatingIfNeeded: Int(bytes[2]) + random.nextInt(below: 80) - 30)
                let address = IPAddress(rawBytes: bytes)
                #expect(SharedInfrastructure.isSharedAddress(address) == ReferenceSharedInfrastructure.isSharedAddress(address), "\(address)")
            }
        }
        for host in Self.hosts + AIWatch.registry.flatMap(\.domains).flatMap({ [$0, "a.b." + $0, "a" + $0, " \($0.uppercased()). "] }) + Self.addresses + ["..", "azure.com", "eu.mistral.ai.example"] {
            #expect(AIWatch.matchKey(host: host) == ReferenceAIWatch.matchKey(host: host), "\(host ?? "nil")")
        }
        for name in Self.programs + AIWatch.knownAIClients.flatMap({ [$0, $0.uppercased() + "-x", "x" + $0, $0 + "\u{301}"] }) + [""] {
            #expect(AIWatch.isExpectedAIClient(name) == ReferenceAIWatch.isExpectedAIClient(name), "\(name)")
        }
    }

    @Test("Uploads while nobody was there", arguments: UInt64(1)...20)
    func presence(seed: UInt64) {
        var random = SplitMix64(seed: seed)
        let new = PresenceGate(cooldown: 5_000, retention: 90_000), old = ReferencePresenceGate(cooldown: 5_000, retention: 90_000)
        var time = 0.0, found = 0
        for _ in 0..<80 {
            time += Double(random.nextInt(below: 4_000))
            let now = Self.now.addingTimeInterval(time), idle = pick([10, 299, 300, 2_000, 9_000, -1, .nan], &random)
            let connections = (0..<14).map { _ in
                var c = connection(&random, rules: [])
                c.lastSeen = now.addingTimeInterval(-Double(random.nextInt(below: 20_000)))
                return c
            }
            let a = new.observe(connections: connections, idleSeconds: idle, at: now), b = old.observe(connections: connections, idleSeconds: idle, at: now)
            #expect(a == b)
            found += a.count
            switch random.nextInt(below: 20) {
            case 0: new.reset(process: "ÉE"); old.reset(process: "ÉE"); new.reset(process: "MAIL"); old.reset(process: "MAIL")
            case 1: new.prune(before: now.addingTimeInterval(-9_000)); old.prune(before: now.addingTimeInterval(-9_000))
            case 2 where seed % 4 == 0: new.reset(); old.reset()
            case 3:
                let start = now.addingTimeInterval(-50_000), end = start.addingTimeInterval(Double(random.nextInt(below: 5_000)) - 500)
                new.recordIdle(start: start, end: end); old.recordIdle(start: start, end: end)
            default: break
            }
            #expect(new.idleWindows == old.idleWindows && new.status.reported == old.status.reported && new.status.totalIdleSeconds == old.status.totalIdleSeconds)
        }
        #expect(found > 5)
    }

    @Test("The user's rules, also those that are not valid", arguments: UInt64(1)...12)
    func customRules(seed: UInt64) {
        var random = SplitMix64(seed: seed)
        let values = ["", " ", "curl", "CUR", "é", "e", "e\u{301}", "\u{301}", "443", "+443", "0", "-5", "99999999999999999999", "203.0.113.0/24", "203.0.113.7", "2001:db8::/32", "example", "plain.example",
                      ".example", "EXAMPLE.", "in", "outgoing", "Incoming", "tcp", "udp", "com", "500", "9000000000", "k", "a.b", "."]
        let extras = ["ja3", "processName", "remoteIP", "domainOrSNI", "direction", "remotePort"]
        var matched = 0
        for _ in 0..<60 {
            let rules = (0..<4).map { _ in
                CustomAlertRule(title: "r", isEnabled: random.nextInt(below: 5) > 0, matchMode: pick([.all, .any], &random), clauses: (0..<random.nextInt(below: 3)).map { _ in
                    var clause = CustomRuleClause(field: pick(CustomRuleField.allCases, &random), op: pick(CustomRuleOperator.allCases, &random),
                                                  values: (0..<random.nextInt(below: 4)).map { _ in pick(values, &random) }, upperValues: (0..<random.nextInt(below: 3)).map { _ in pick(values, &random) })
                    if random.nextInt(below: 9) == 0 { clause.values.append(" curl ") }
                    return clause
                })
            }
            let core = CustomRuleCore(rules.map { ($0.isEnabled, $0.matchMode, $0.clauses) })
            for _ in 0..<12 {
                let c = connection(&random, rules: []), extra = random.nextInt(below: 2) == 0 ? [:] : [pick(extras, &random): pick(values, &random) + pick(["", " "], &random)]
                let expected = rules.firstIndex { $0.isEnabled && $0.referenceMatches(c, extras: extra) }
                #expect(core.first(for: c, extras: extra) == expected, "\(rules.map(\.clauses)) \(c.endpoint) \(c.app.name) \(extra)")
                matched += expected == nil ? 0 : 1
                for clause in rules.flatMap(\.clauses) { #expect(clause.matches(c, extras: extra) == clause.referenceMatches(c, extras: extra), "\(clause) \(c.endpoint) \(c.app.name) \(extra)") }
            }
        }
        #expect(matched > 50)
    }
}
