import Foundation
import Testing
@testable import ENGFCore

@Suite("Programs of a day against the reference") struct WindowFindingsTests {
    private static let now = Date(timeIntervalSinceReferenceDate: 800_000_000.3)
    private static let own = "com.example.engf"
    private static let updated = ["resolver.example", "doh.test", "co.uk"]
    private static let policy = DNSProxySettings(blockedSuffixes: ["c2.example", "resolver.example"], sinkholeAddress: "192.0.2.80",
                                                 listGroups: [DNSListGroup(list: "Quiet", answer: .noData, suffixes: ["quiet.example"])]).policy
    private static let sinkhole = IPAddress("192.0.2.80")!

    private static let paths = [
        "/opt/homebrew/bin/node", "/opt/homebrew/bin/python3.13", "/usr/local/bin/NPM", "/Users/x/.cargo/bin/cargo", "/Users/x/.local/bin/hood", "/usr/local/bin/hood/",
        "/usr/bin/curl", "/usr/bin/curlx", "/bin/zsh", "/usr/local/bin/ngrok", "/tmp/Chisel.app", "/tmp/ chisel ", "/tmp/PSEXEC.py", "/usr/local/bin/pwsh", "at", "", "/", "ngrok/",
        "/Applications/Ngrok.app/Contents/MacOS/Ngrok", "/Applications/Some.app/Contents/Resources/node", "/tmp/mcp-server/code", "/tmp/x\u{301}.app/node",
        "/Library/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python",
        "/Applications/Some.app/Contents/Frameworks/Python.framework/Resources/Python.app/Contents/MacOS/Python",
        "/Applications/Xcode.app/Contents/Developer/usr/bin/pip3", "/Applications/iTerm.app/Contents/Resources/bun", "/Applications/MyiTerm.app/Contents/Resources/bun",
    ]
    private static let origins: [(path: String, bundle: String?, signing: CodeSigning)] = [
        ("/bin/zsh", nil, .apple), ("/usr/local/bin/fish", nil, .adHoc), ("/Users/x/.local/bin/hood", nil, .adHoc), ("/usr/bin/make", nil, .apple), ("/usr/bin/make", "make", .apple),
        ("/Applications/Visual Studio Code.app/Contents/MacOS/Code", "com.microsoft.VSCode", signed("com.microsoft.VSCode", "UBF8T346G9")),
        ("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper", "com.microsoft.VSCode.helper", signed("com.microsoft.VSCode.helper", "UBF8T346G9")),
        ("/Applications/Visual Studio Code.app/Contents/MacOS/Code", "com.microsoft.VSCode", signed("com.microsoft.VSCode", "ABCDE12345")),
        ("/Applications/Some.app/Contents/MacOS/Some", "com.example.some", .adHoc),
        ("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "com.apple.Terminal", CodeSigning(kind: .appleSystem, identifier: "com.apple.Terminal")),
        ("/Users/x/iTerm.app/Contents/MacOS/iTerm2", "com.googlecode.iterm2", .adHoc),
    ]
    private static func signed(_ identifier: String, _ team: String) -> CodeSigning { CodeSigning(kind: .developerID, signerName: "x", teamID: team, identifier: identifier) }

    private static let hosts: [String?] = [
        nil, nil, "", ".", "dns.google", "DNS.Google.", "x.dns.google", "mozilla.cloudflare-dns.com", "a.resolver.example", "resolver.example", "xresolver.example", "doh.test",
        "api.openai.com", "API.OpenAI.com.", "api.anthropic.com", "x.claude.ai", "openai.com.example", "eu.mistral.ai", "registry.npmjs.org", "Registry.npmjs.org.", "pypi.org",
        "files.pythonhosted.org", "index.crates.io", "proxy.golang.org", "beacon.c2.example", "Beacon.C2.example", "x.quiet.example", "caf\u{e9}.example", "cafe\u{301}.example", "news.example",
    ]
    private static let addresses = ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2606:4700:4700:0::1111", "::ffff:8.8.8.8", "192.0.2.80", "192.0.2.80", "203.0.113.5", "127.0.0.1", "::1",
                                    "192.168.1.1", "fe80::1", "fe80::1%en0", "", "odd", "167.17.178.103"]

    private struct Setup {
        var random: SplitMix64
        mutating func one<T>(_ values: [T]) -> T { values[random.nextInt(below: values.count)] }
        mutating func chance(_ parts: Int) -> Bool { random.nextInt(below: parts) == 0 }

        mutating func origin() -> ResponsibleApp {
            let origin = one(origins)
            return ResponsibleApp(name: "o", bundleID: origin.bundle, path: origin.path, signing: origin.signing)
        }

        mutating func program() -> AppIdentity {
            let signing: CodeSigning = one([.adHoc, .adHoc, .apple, OwnSignature.fixtureSigning, CodeSigning(kind: .unsigned), .developer("Google LLC", team: "EQHXZ8M8AV"),
                                            CodeSigning(kind: .appleSystem, identifier: "com.apple.mDNSResponder"), CodeSigning(kind: .adHoc, identifier: "com.apple.mDNSResponder")])
            var app = AppIdentity(name: one(["node", "Node", "cursor", "Cursor", "claude", "Terminal", "ngrok", "certutil", "Caf\u{e9}", "Cafe\u{301}", "", "x-mcp", "Google Chrome", "Safari"]),
                                  path: one(paths), helperName: one([nil, nil, nil, "socat", "x"]), signing: signing)
            app.bundleID = one([nil, nil, own, own + ".filter", own + "x", "com.google.Chrome", "com.apple.Safari"])
            app.startedByPath = one([nil, one(origins).path, one(origins).path])
            app.ancestors = chance(2) ? nil : (0..<random.nextInt(below: 5)).map { _ in origin() }
            app.responsible = chance(2) ? nil : origin()
            return app
        }

        mutating func connection(_ number: Int, _ programs: [AppIdentity]) -> Connection {
            let last = now.addingTimeInterval(-one([0, 30, 599.9, 600, 600.1, 4_000, 80_000, -20]))
            return Connection(id: "c\(number)", app: one(programs), endpoint: Endpoint(host: one(hosts), ip: one(addresses), port: one([443, 443, 443, 53, 853, 80, 8443]), transport: .tcp),
                              direction: chance(6) ? .incoming : .outgoing, bytesSent: 1, firstSeen: last.addingTimeInterval(-Double(random.nextInt(below: 9_000))), lastSeen: last,
                              verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
        }
    }

    private static func told(_ alerts: [SecurityAlert]) -> [String] {
        alerts.map { "\($0.kind) \($0.severity) \($0.entity) \($0.message) \($0.appNames) \($0.occurredAt.timeIntervalSinceReferenceDate)".precomposedStringWithCanonicalMapping }.sorted()
    }

    private static func tools(_ outgoing: [Connection]) -> [SecurityAlert] {
        var found: [String: (hit: SuspiciousProcessHit, hosts: Set<String>, last: Date)] = [:]
        for c in outgoing {
            guard let hit = ReferenceSuspiciousProcesses.verdict(for: c.app) else { continue }
            var one = found[c.app.name] ?? (hit, [], .distantPast)
            one.hit = hit; one.hosts.insert(c.endpoint.displayHost); one.last = max(one.last, c.lastSeen)
            found[c.app.name] = one
        }
        return found.map { name, one in
            SecurityAlert(kind: .dualUse, severity: one.hit.severity, message: one.hit.message(against: one.hosts.sorted().prefix(3).joined(separator: ", ")),
                          entity: name, appNames: [name], occurredAt: one.last)
        }
    }

    @Test func randomDaysAreToldAlike() {
        var counts = [Int](repeating: 0, count: 8)
        for seed in UInt64(1)...1_500 {
            var setup = Setup(random: SplitMix64(seed: seed))
            let programs = (0..<8).map { _ in setup.program() }
            let day = (0..<setup.random.nextInt(below: 60)).map { setup.connection($0, programs) }
            let uploads = Dictionary(uniqueKeysWithValues: day.filter { _ in setup.chance(3) }.map { ($0.id, setup.one([1, 9_000_000, 49_999_999, 50_000_000] as [UInt64])) })
            let outgoing = day.filter { $0.direction == .outgoing && !$0.endpoint.ip.isEmpty }, servers: Set<String> = ["192.168.1.1", "8.8.8.8"]
            var watch = ProgramWatch()
            watch.ownBundleID = Self.own
            watch.isDNSProtected = setup.chance(2)
            watch.isHoodInstalled = !setup.chance(4)
            let hasList = setup.chance(2)
            watch.moreDoH = hasList ? DomainList(Self.updated) : nil
            watch.sinkhole = setup.chance(4) ? nil : Self.sinkhole
            watch.dnsServers = { servers }
            watch.dnsPolicy = { Self.policy }
            watch.knownContacts = setup.one([[], ["cursor|openai", "node|anthropic", "caf\u{e9}|openai"]])

            let found = watch.findings(in: day, uploads: uploads, now: Self.now)
            let (contacts, keys) = ReferenceAIContacts.firstContacts(connections: outgoing, previous: watch.knownContacts)
            let volume = ReferenceAIContacts.uploadVolume(outgoing, lately: uploads).flatMap { $0.bytesOut >= 50_000_000 ? $0 : nil }
            let expected: [[SecurityAlert]] = [
                Self.tools(outgoing),
                contacts.map { SecurityAlert(kind: .shadowAI, severity: .info, message: $0.message, entity: $0.process, appNames: [$0.process], occurredAt: $0.firstSeen) },
                volume.map { [SecurityAlert(kind: .aiSpike, severity: .warning, message: $0.message, entity: "ai-services", appNames: $0.providers, occurredAt: Self.now)] } ?? [],
                ReferenceAppDoH.findings(connections: day, ownBundleID: Self.own, updated: hasList ? Set(Self.updated) : [], dnsProtectionOn: watch.isDNSProtected),
                ReferencePackageRegistryDirect.findings(connections: day, isHoodInstalled: watch.isHoodInstalled),
                ReferenceDirectDNS.findings(connections: day, knownServers: { servers }, ownBundleID: Self.own, now: Self.now),
                ReferenceSinkholedName.findings(connections: day, sinkhole: watch.sinkhole, policy: { Self.policy }),
            ]
            let new = [found.tools, found.newContacts, [found.aiExport].compactMap(\.self), found.encryptedDNS, found.packageManagers, found.dnsServers, found.sinkholedNames]
            for (place, (new, old)) in zip(new, expected).enumerated() {
                #expect(Self.told(new) == Self.told(old), "seed \(seed), detector \(place)")
                counts[place] += old.count
            }
            #expect(watch.knownContacts.union(found.contactKeys) == keys && watch.knownContacts.isDisjoint(with: found.contactKeys), "seed \(seed)")
            counts[7] += found.contactKeys.count
        }
        #expect(counts.allSatisfy { $0 > 100 }, "\(counts)")
    }

    @Test func times() {
        guard ProcessInfo.processInfo.environment["ENGF_FINDING_TIMES"] == "1" else { return }
        var setup = Setup(random: SplitMix64(seed: 1))
        let programs = (0..<200).map { _ in setup.program() }, day = (0..<20_000).map { setup.connection($0, programs) }
        var watch = ProgramWatch()
        watch.isHoodInstalled = true; watch.isDNSProtected = true; watch.sinkhole = Self.sinkhole; watch.dnsPolicy = { Self.policy }
        let clock = ContinuousClock()
        for _ in 0..<3 {
            let new = clock.measure { _ = watch.findings(in: day, now: Self.now) }
            let old = clock.measure {
                let outgoing = day.filter { $0.direction == .outgoing && !$0.endpoint.ip.isEmpty }
                _ = Self.tools(outgoing)
                _ = ReferenceAIContacts.firstContacts(connections: outgoing, previous: [])
                _ = ReferenceAIContacts.uploadVolume(outgoing, lately: [:])
                _ = ReferenceAppDoH.findings(connections: day, ownBundleID: Self.own, dnsProtectionOn: true)
                _ = ReferencePackageRegistryDirect.findings(connections: day, isHoodInstalled: true)
                _ = ReferenceDirectDNS.findings(connections: day, knownServers: { [] }, ownBundleID: Self.own, now: Self.now)
                _ = ReferenceSinkholedName.findings(connections: day, sinkhole: Self.sinkhole, policy: { Self.policy })
            }
            print("TIME window of 20,000: new \(new), old \(old)")
        }
    }
}
