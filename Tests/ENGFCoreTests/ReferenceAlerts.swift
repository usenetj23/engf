import Foundation
@testable import ENGFCore


enum ReferenceSecurityAlertEngine {
    static let suspiciousPorts: [UInt16: String] = [
        4444: "Metasploit shell", 4445: "Metasploit shell", 1337: "Hacker port", 31337: "Back Orifice",
        6666: "IRC botnet", 6667: "IRC botnet", 1080: "SOCKS proxy", 9001: "Tor relay", 9050: "Tor SOCKS",
    ]
    static let cleartextPorts: [UInt16: String] = [
        21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP",
    ]
    static let watchlistCountries: Set<String> = ["RU", "KP", "IR", "BY", "CU", "SY", "AF", "MM", "VE", "NI"]

    static let beaconMinSamples = 12
    static let beaconMinInterval = 1.0, beaconMaxInterval = 600.0, beaconMinSpan = 60.0
    static let beaconWhitelist: Set<String> = [
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
        "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2",
        "216.239.35.0", "216.239.35.4", "216.239.35.8", "216.239.35.12", "129.6.15.28", "129.6.15.29",
    ]
    static let resolverPorts: Set<UInt16> = [53, 853, 123]

    static let benignInfraSuffixes: [String] = [
        "apple.com", "icloud.com", "mzstatic.com", "apple-dns.net", "pushapple.net",
        "google.com", "googleapis.com", "gvt1.com", "gvt2.com", "gstatic.com",
        "googleusercontent.com", "googlemail.com", "gmail.com", "youtube.com",
        "microsoft.com", "live.com", "microsoftonline.com", "office.com", "office365.net",
        "windowsupdate.com", "mp.microsoft.com", "amazonaws.com", "aaplimg.com",
        "cloudflare-dns.com", "cdnjs.com", "github.com", "githubusercontent.com",
        "mozilla.com", "mozilla.net", "firefox.com", "slack-edge.com", "discord.gg", "discord.com",
    ]
    static let benignInfraIPPrefixes: [String] = [
        "17.", "64.233.", "66.102.", "66.249.", "72.14.", "74.125.", "108.177.",
        "142.250.", "142.251.", "172.217.", "173.194.", "216.58.", "216.239.", "13.107.",
    ]

    static let scanWindow: TimeInterval = 3600, scanThreshold = 20
    static let uploadThresholdBytes: UInt64 = 50 * 1024 * 1024
    static let repeatedBlockThreshold = 5
    static let newHostWindow: TimeInterval = 3600
    static let dnsNameMax = 60, dnsLabelMax = 40

    private static let benignInfra = DomainList(benignInfraSuffixes)

    static func isBenignInfrastructure(_ endpoint: Endpoint) -> Bool {
        if let host = endpoint.host, benignInfra.contains(host) { return true }
        return benignInfraIPPrefixes.contains { endpoint.ip.hasPrefix($0) }
    }

    static let threatCriticalConfidence = 75
    static let threatWeakConfidence = 50

    static func threatSeverity(_ verdict: ThreatIntelVerdict, conns: [Connection]) -> (AlertSeverity, String) {
        let isNamed = conns.contains { $0.endpoint.host != nil }
        let shared = isNamed && SharedInfrastructure.isContentDelivery(verdict.detail)
            || conns.contains { ReferenceSharedInfrastructure.isSharedAddress($0.endpoint.ip) || SharedInfrastructure.isCloudEdgeHost($0.endpoint.host) }
        if shared { return (.info, " (shared address, reports likely concern another site)") }
        if verdict.status == .suspicious && verdict.score < threatWeakConfidence { return (.info, " (weak verdict)") }
        if verdict.status == .malicious && verdict.score >= threatCriticalConfidence { return (.critical, "") }
        return (.warning, "")
    }

    static func beaconExplanation(_ c: Connection, rules: [String: Rule]) -> String? {
        if isBenignInfrastructure(c.endpoint) { return "known service" }
        if ReferenceAlertCalibration.isKnownService(c.endpoint) { return "known service" }
        if ReferenceAlertCalibration.isAIAgentToItsProvider(c) { return "AI agent to its own provider" }
        if ReferenceAlertCalibration.isAllowedByNamedRule(c, rules: rules) { return "allowed by a rule for this program and host" }
        return nil
    }

    static func evaluate(connections: [Connection],
                                threatVerdicts: [String: ThreatIntelVerdict] = [:],
                                ignoredKinds: Set<SecurityAlertKind> = [],
                                ignoredHosts: Set<String> = [],
                                rules: [Rule] = [],
                                now: Date = Date()) -> [SecurityAlert] {
        let connections = connections.filter { !ReferenceAlertCalibration.isOwnTraffic($0) }
        let rulesByID = ReferenceAlertCalibration.rulesIndex(rules)
        var alerts: [SecurityAlert] = []
        func isLocal(_ c: Connection) -> Bool {
            c.endpoint.geo?.isLocal == true || c.endpoint.onLocalSubnet == true || IPAddress(c.endpoint.ip)?.isLocalNetwork == true
        }
        let remote = connections.filter { $0.direction == .outgoing && !isLocal($0) && !$0.endpoint.ip.isEmpty }

        struct HostFacts { var conns: [Connection] = []; var last = Date.distantPast; var first = Date.distantFuture }
        var byHost: [String: HostFacts] = [:]
        for c in remote {
            var f = byHost[c.endpoint.displayHost] ?? HostFacts()
            f.conns.append(c); f.last = max(f.last, c.lastSeen); f.first = min(f.first, c.firstSeen)
            byHost[c.endpoint.displayHost] = f
        }

        func apps(_ conns: [Connection]) -> [String] { Array(Set(conns.map(\.app.name))).sorted() }
        func label(_ host: String) -> String { host }

        func add(_ kind: SecurityAlertKind, _ severity: AlertSeverity, _ message: String, _ entity: String,
                 _ conns: [Connection], _ at: Date, bytes: UInt64? = nil) {
            guard !ignoredKinds.contains(kind), !ignoredHosts.contains(entity) else { return }
            alerts.append(SecurityAlert(kind: kind, severity: severity, message: message, entity: entity, appNames: apps(conns), occurredAt: at, bytes: bytes))
        }

        for (host, facts) in byHost {
            let conns = facts.conns

            if facts.first >= now.addingTimeInterval(-newHostWindow) {
                add(.newHost, .info, "New host contacted: \(label(host))", host, conns, facts.first)
            }

            for c in conns where c.connectionCount >= beaconMinSamples {
                let span = c.lastSeen.timeIntervalSince(c.firstSeen)
                let mean = span / Double(max(1, c.connectionCount - 1))
                let whitelisted = beaconWhitelist.contains(c.endpoint.ip) || resolverPorts.contains(c.endpoint.port)
                if span >= beaconMinSpan, mean >= beaconMinInterval, mean <= beaconMaxInterval, !whitelisted {
                    let why = Self.beaconExplanation(c, rules: rulesByID)
                    add(.beacon, why == nil ? .warning : .info,
                        "Beaconing: \(c.app.name) → \(label(host)) every ~\(Int(mean)) s (\(c.connectionCount) connections)"
                            + (why.map { " (\($0))" } ?? ""),
                        host, conns, c.lastSeen)
                }
            }

            for c in conns {
                guard let reason = suspiciousPorts[c.endpoint.port] else { continue }
                let fresh = c.firstSeen >= now.addingTimeInterval(-newHostWindow)
                add(.suspiciousPort, fresh ? .critical : .warning,
                    "\(reason) port \(c.endpoint.port): \(c.app.name) → \(label(host))", host, conns, c.lastSeen)
            }

            for c in conns {
                guard let proto = cleartextPorts[c.endpoint.port], c.bytesSent + c.bytesReceived > 0 else { continue }
                add(.cleartext, .info, "Unencrypted \(proto) connection to \(label(host)) by \(c.app.name)", host, conns, c.lastSeen)
            }

            if let cc = conns.first(where: { watchlistCountries.contains($0.endpoint.geo?.countryCode ?? "") })?.endpoint.geo?.countryCode {
                let edge = conns.allSatisfy { SharedInfrastructure.isCloudEdgeHost($0.endpoint.host) }
                add(.watchlistHit, edge ? .info : .warning, "Watchlist hit: \(cc) (\(label(host)))", host, conns, facts.last)
            }

            let verdict = conns.lazy.compactMap { threatVerdicts[$0.endpoint.ip] }.first { $0.status == .malicious }
                ?? conns.lazy.compactMap { threatVerdicts[$0.endpoint.ip] }.first { $0.isBad }
            if let verdict, verdict.isBad {
                let (severity, note) = threatSeverity(verdict, conns: conns)
                add(.threatHit, severity, "Threat intel: \(verdict.provider.title) flags \(label(host)): \(verdict.detail)\(note)", host, conns, facts.last)
            }

            for c in conns where c.endpoint.port == 53 {
                guard let h = c.endpoint.host,
                      h.count > dnsNameMax || h.split(separator: ".").contains(where: { $0.count > dnsLabelMax }) else { continue }
                add(.dnsTunnel, .warning, "Possible DNS tunnel via \(label(host)) (over-long name)", host, conns, c.lastSeen)
                break
            }

            let denied = conns.filter { $0.isDenied }
            let deniedCount = denied.reduce(0) { $0 + $1.connectionCount }
            if deniedCount >= repeatedBlockThreshold {
                let sharedAddressOnly = denied.allSatisfy(ReferenceAlertCalibration.isBlockedOnlyAsSharedAddress)
                add(.repeatedBlock, sharedAddressOnly ? .info : .warning,
                    "Blocked destination still retried: \(label(host)) (\(deniedCount) attempts)"
                        + (sharedAddressOnly ? ", a blocklist entry for a shared CDN address" : ""), host, denied, facts.last)
            }
        }

        var byAppPorts: [String: Set<UInt16>] = [:]
        var byAppTime: [String: Date] = [:]
        for c in remote where !resolverPorts.contains(c.endpoint.port)
            && c.firstSeen >= now.addingTimeInterval(-scanWindow) {
            byAppPorts[c.app.name, default: []].insert(c.endpoint.port)
            byAppTime[c.app.name] = max(byAppTime[c.app.name] ?? .distantPast, c.lastSeen)
        }
        for (app, ports) in byAppPorts where ports.count >= scanThreshold {
            let entity = "app:\(app)"
            guard !ignoredKinds.contains(.portScan) else { continue }
            alerts.append(SecurityAlert(kind: .portScan, severity: .warning,
                                        message: "Port scan: \(app) touched \(ports.count) distinct ports in the last hour",
                                        entity: entity, appNames: [app], occurredAt: byAppTime[app] ?? now))
        }

        for (host, uploads) in Dictionary(grouping: remote.filter { $0.bytesSent >= uploadThresholdBytes }, by: \.endpoint.displayHost) {
            let judged = uploads.map { ($0, ReferenceAlertCalibration.expectedUpload($0)) }
            guard let (c, why) = judged.max(by: { ($0.1 == nil ? 1 : 0, $0.0.bytesSent, $0.0.lastSeen) < ($1.1 == nil ? 1 : 0, $1.0.bytesSent, $1.0.lastSeen) }) else { continue }
            add(.uploadSpike, why == nil ? .warning : .info,
                "Upload spike: \(c.app.name) sent \(c.bytesSent / 1_048_576) MB to \(label(host))" + (why.map { " (\($0))" } ?? ""),
                host, uploads, c.lastSeen, bytes: c.bytesSent)
        }

        for (host, facts) in byHost {
            guard !host.contains(":"), let report = ReferenceDGADetector.score(host: host) else { continue }
            add(.dga, .warning, "Generated domain: \(label(host)) (\(report.reasons.prefix(2).joined(separator: ", ")))",
                host, facts.conns, facts.last)
        }

        var vectors: [[Double]] = []
        var vectorHosts: [String] = []
        var vectorGeoFloors: [Bool] = []
        for c in remote where !c.isDenied {
            vectors.append(ReferenceFlowFeatures.extract(from: c).vector)
            vectorHosts.append(c.endpoint.displayHost)
            vectorGeoFloors.append(watchlistCountries.contains(c.endpoint.geo?.countryCode ?? ""))
        }
        if !ignoredKinds.contains(.mlAnomaly) {
            var strongest: [String: FlowOutlierDetector.Outlier] = [:]
            for o in FlowOutlierDetector.detect(vectors: vectors, watchlistGeo: vectorGeoFloors) {
                let host = vectorHosts[o.index]
                if strongest[host].map({ o.score > $0.score }) ?? true { strongest[host] = o }
            }
            let corroborated = Set(alerts.filter { $0.severity >= .warning }.map(\.entity))
            for (host, o) in strongest {
                add(.mlAnomaly, corroborated.contains(host) ? .warning : .info,
                    "ML anomaly: flow to \(label(host)) differs from this machine's own pattern (forest score \(String(format: "%.2f", o.score)); \(FlowFeatures.names[o.feature]) \(String(format: "%.1f", o.deviation))σ from the population)",
                    host, byHost[host]?.conns ?? [], byHost[host]?.last ?? now)
            }
        }

        return SecurityAlert.uniqued(alerts).sorted { ($0.severity, $0.occurredAt) > ($1.severity, $1.occurredAt) }
    }

    static let mlMinFlows = 40
}


enum ReferenceDGADetector {
    static let minLabelLength = 10
    static let entropyThreshold = 3.0
    static let minVowelRatio = 0.2
    static let longConsonantRun = 6
    static let scarceVowelRatio = 0.3
    static let digitRatioLimit = 0.2

    private static let vowels: Set<Character> = ["a", "e", "i", "o", "u", "y"]

    static let knownGoodParents: Set<String> = [
        "amazonaws", "azure", "cloudfront", "akamaized", "akamai", "akamaihd", "fastly",
        "cloudflare", "googleusercontent", "fbcdn", "edgesuite", "edgekey", "azurewebsites",
    ]

    static let tenantSuffixes: [String] = [
        "workers.dev", "pages.dev", "github.io", "appspot.com", "netlify.app", "vercel.app", "herokuapp.com",
        "web.app", "firebaseapp.com",
    ]

    static func score(host: String) -> DGAReport? {
        let name = DomainName.normalize(host)
        guard name.contains("."), !name.contains(":"), IPAddress(name) == nil else { return nil }
        let labels = name.split(separator: ".", omittingEmptySubsequences: true)
        guard labels.count >= 2 else { return nil }
        if labels.allSatisfy({ $0.allSatisfy(\.isNumber) }) { return nil }

        let label: String
        if let suffix = tenantSuffixes.first(where: { name.hasSuffix("." + $0) }) {
            guard let tenant = name.dropLast(suffix.count + 1).split(separator: ".").last else { return nil }
            label = String(tenant)
        } else {
            guard !SharedInfrastructure.isCloudEdgeHost(name) else { return nil }
            let registrable = DomainName.baseDomain(of: name)
            guard registrable.contains("."), let first = registrable.split(separator: ".").first else { return nil }
            label = String(first)
        }
        guard label.count >= minLabelLength, !knownGoodParents.contains(label), isScorable(label) else { return nil }

        let entropy = shannonEntropy(of: label)
        guard entropy >= entropyThreshold else { return nil }
        let letters = label.filter(\.isLetter)
        let vowelRatio = letters.isEmpty ? 0 : Double(letters.filter { vowels.contains($0) }.count) / Double(letters.count)
        let digitRatio = Double(label.filter(\.isNumber).count) / Double(label.count)
        let run = longestConsonantRun(of: label)
        let segments = label.split { !$0.isLetter }.count

        var reasons: [String] = []
        if letters.count >= 6, vowelRatio < minVowelRatio { reasons.append("almost no vowels") }
        if run >= longConsonantRun, vowelRatio < scarceVowelRatio { reasons.append("\(run)-consonant run") }
        if digitRatio > digitRatioLimit, segments >= 3 { reasons.append("letters and digits interleaved") }
        guard !reasons.isEmpty else { return nil }
        reasons.insert(String(format: "entropy %.1f bits/char", entropy), at: 0)
        return DGAReport(label: label, domain: name, entropy: (entropy * 100).rounded() / 100, reasons: reasons)
    }

    static func isScorable(_ label: String) -> Bool {
        guard !label.hasPrefix("xn--") else { return false }
        return label.unicodeScalars.allSatisfy { scalar in
            (CharacterSet.alphanumerics.contains(scalar) && scalar.isASCII) || scalar == "-"
        }
    }

    static func shannonEntropy(of label: String) -> Double {
        guard !label.isEmpty else { return 0 }
        var counts: [Character: Int] = [:]
        for ch in label { counts[ch, default: 0] += 1 }
        let n = Double(label.count)
        return counts.values.reduce(0) { total, count in
            let p = Double(count) / n
            return total - p * log2(p)
        }
    }

    static func longestConsonantRun(of label: String) -> Int {
        var best = 0, run = 0
        for ch in label {
            if ch.isLetter && !vowels.contains(ch) { run += 1; best = max(best, run) } else { run = 0 }
        }
        return best
    }
}

enum ReferenceAlertCalibration {
    static let knownServiceSuffixes: [String] = [
        "npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org", "crates.io", "rubygems.org",
        "golang.org", "go.dev", "docker.io", "docker.com", "maven.org", "gradle.org", "brew.sh",
        "slack.com", "slack-edge.com", "slack-msgs.com",
        "onecdn.static.microsoft", "officecdn.microsoft.com", "delivery.mp.microsoft.com",
        "apple.com", "icloud.com", "aaplimg.com", "mzstatic.com", "googleapis.com",
    ]

    static func matches(_ host: String?, _ suffixes: [String]) -> Bool {
        guard let host = host.map(DomainName.normalize), !host.isEmpty else { return false }
        return suffixes.contains { host == $0 || host.hasSuffix("." + $0) }
    }

    static func isKnownService(_ endpoint: Endpoint) -> Bool { matches(endpoint.host, knownServiceSuffixes) }

    static func isAIAgentToItsProvider(_ c: Connection) -> Bool {
        ReferenceAIWatch.isExpectedAIClient(c.app.name) && ReferenceAIWatch.matchKey(host: c.endpoint.host) != nil
    }

    static func isAllowedByNamedRule(_ c: Connection, rules: [String: Rule]) -> Bool {
        guard case .rule(let id) = c.verdict.source, let rule = rules[id.uuidString], rule.isEnabled, rule.action == .allow else { return false }
        switch rule.condition.app {
        case .app, .developer, .group: break
        case .any, .tag, .appleServices: return false
        }
        switch rule.condition.server {
        case .host, .domain: return true
        default: return false
        }
    }

    static func rulesIndex(_ rules: [Rule]) -> [String: Rule] {
        Dictionary(rules.map { ($0.id.uuidString, $0) }, uniquingKeysWith: { first, _ in first })
    }


    static let appleUploaders: Set<String> = ["networkquality", "nsurlsessiond", "cloudd", "bird", "backupd", "accountsd", "photolibraryd", "mediaanalysisd"]
    static let appleSuffixes = ["apple.com", "icloud.com", "aaplimg.com", "mzstatic.com", "icloud-content.com", "apple-cloudkit.com"]

    static let syncClients: [(names: [String], suffixes: [String])] = [
        (["onedrive"], ["sharepoint.com", "onedrive.com", "1drv.com", "live.com", "microsoft.com", "office.com", "blob.core.windows.net"]),
        (["dropbox"], ["dropbox.com", "dropboxapi.com", "dropboxusercontent.com"]),
        (["google drive", "googledrivefs", "backup and sync"], ["google.com", "googleapis.com", "googleusercontent.com"]),
        (["box", "box drive"], ["box.com", "boxcloud.com"]),
    ]

    static func expectedUpload(_ c: Connection) -> String? {
        let name = c.app.name.lowercased(), host = c.endpoint.host
        if isAIAgentToItsProvider(c) { return "AI agent to its own provider" }
        if c.app.id == AppIdentity.kernel.id || (name == "macos kernel" && c.app.signing.kind == .appleSystem) {
            return "kernel traffic without a program behind it"
        }
        if c.app.signing.kind == .appleSystem {
            if name == "networkquality", matches(host, appleSuffixes) { return "Apple network quality test" }
            if appleUploaders.contains(name), matches(host, appleSuffixes) { return "Apple system service to Apple" }
            if name == "notarytool", let h = host, h.hasPrefix("notary-submissions") { return "Apple notarization upload" }
            if name == "dataaccessd", host != nil { return "account sync service to an account server" }
        }
        if c.app.signing.isVerified, let entry = syncClients.first(where: { $0.names.contains(name) }), matches(host, entry.suffixes) {
            return "sync client to its own service"
        }
        return nil
    }


    static let benchmarkResolverAddresses: Set<String> = Set(DNSBenchmarkResolvers.all.map(\.address))

    static func isBlockedOnlyAsSharedAddress(_ c: Connection) -> Bool {
        guard c.endpoint.host != nil, case .blocklist(_, let entry) = c.verdict.source,
              IPAddress(entry) != nil || CIDR(entry) != nil else { return false }
        return ReferenceSharedInfrastructure.isSharedAddress(c.endpoint.ip)
    }

    static func isOwnTraffic(_ c: Connection) -> Bool {
        if SharedInfrastructure.isOwnTraffic(c.app) { return true }
        return benchmarkResolverAddresses.contains(c.endpoint.ip) && SharedInfrastructure.isSignedByOwnTeam(c.app)
            && (c.app.name == "eNGF" || c.app.path.contains("/eNGF.app/"))
    }
}

enum ReferenceSharedInfrastructure {
    static let sharedRanges: [CIDR] = [
        "185.199.108.0/22",
        "151.101.0.0/16", "199.232.0.0/16",
        "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/20", "141.101.64.0/18",
        "108.162.192.0/18", "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
        "34.107.0.0/16", "34.120.0.0/14",
        "13.224.0.0/14", "18.64.0.0/14", "99.84.0.0/16", "143.204.0.0/16",
        "23.32.0.0/11", "23.192.0.0/11", "2.16.0.0/13", "184.24.0.0/13",
    ].compactMap(CIDR.init)

    static func isSharedAddress(_ ip: String) -> Bool {
        IPAddress(ip).map(isSharedAddress) ?? false
    }

    static func isSharedAddress(_ address: IPAddress) -> Bool {
        sharedRanges.contains { $0.contains(address) }
    }

}

enum ReferenceFlowFeatures {
    static func extract(from c: Connection) -> FlowFeatures {
        let span = max(0, c.lastSeen.timeIntervalSince(c.firstSeen))
        let meanInterval = span / Double(max(1, c.connectionCount - 1))
        let total = Double(c.bytesSent &+ c.bytesReceived)
        let perConnection = total / Double(max(1, c.connectionCount))
        let share = total > 0 ? Double(c.bytesSent) / total : 0
        return FlowFeatures(uploadBytes: log1p(Double(c.bytesSent)),
                            downloadBytes: log1p(Double(c.bytesReceived)),
                            connections: log1p(Double(c.connectionCount)),
                            meanInterval: log1p(meanInterval),
                            span: log1p(span),
                            port: Double(c.endpoint.port) / 65_535,
                            bytesPerConnection: log1p(perConnection),
                            uploadShare: share)
    }
}

final class ReferencePresenceGate: @unchecked Sendable {
    static let interactiveSeconds: TimeInterval = 30
    static let ambientSeconds: TimeInterval = 300
    static let defaultMinimumBytesOut: UInt64 = 1_048_576
    static let defaultCriticalBytesOut: UInt64 = 50 * 1_048_576
    static let defaultCooldown: TimeInterval = 3600

    private let lock = NSLock()
    private var windows: [IdleWindow] = []
    private var dedupeKeys: [String: Date] = [:]
    private var lastReported: [String: Date] = [:]

    private let minimumBytesOut: UInt64
    private let criticalBytesOut: UInt64
    private let cooldown: TimeInterval
    private let minimumRecordedIdle: TimeInterval
    private let retention: TimeInterval
    private static let maxWindows = 512

    init(minimumBytesOut: UInt64 = ReferencePresenceGate.defaultMinimumBytesOut,
                criticalBytesOut: UInt64 = ReferencePresenceGate.defaultCriticalBytesOut,
                cooldown: TimeInterval = ReferencePresenceGate.defaultCooldown,
                minimumRecordedIdle: TimeInterval = ReferencePresenceGate.ambientSeconds,
                retention: TimeInterval = 86_400) {
        self.minimumBytesOut = minimumBytesOut
        self.criticalBytesOut = max(criticalBytesOut, minimumBytesOut)
        self.cooldown = cooldown
        self.minimumRecordedIdle = minimumRecordedIdle
        self.retention = retention
    }

    static func classify(idleSeconds: TimeInterval?) -> PresenceClass {
        guard let idle = idleSeconds, idle >= 0 else { return .unknown }
        if idle < ReferencePresenceGate.interactiveSeconds { return .interactive }
        if idle < ReferencePresenceGate.ambientSeconds { return .ambient }
        return .unattended
    }


    func observe(idleSeconds: TimeInterval, at now: Date) {
        guard Self.classify(idleSeconds: idleSeconds) == .unattended else { return }
        recordIdle(start: now.addingTimeInterval(-idleSeconds), end: now)
    }

    func recordIdle(start: Date, end: Date) {
        guard end > start else { return }
        lock.withLock {
            let incoming = IdleWindow(start: start, end: end)
            var merged: [IdleWindow] = []
            var absorbed = incoming
            for window in windows where window.overlaps(incoming) { absorbed = absorbed.merged(with: window) }
            merged = windows.filter { !$0.overlaps(incoming) }
            merged.append(absorbed)
            merged.sort()
            if merged.count > Self.maxWindows { merged.removeFirst(merged.count - Self.maxWindows) }
            windows = merged
            pruneLocked(before: end.addingTimeInterval(-retention))
        }
    }

    var idleWindows: [IdleWindow] { lock.withLock { windows } }

    func prune(before cutoff: Date) { lock.withLock { pruneLocked(before: cutoff) } }

    private func pruneLocked(before cutoff: Date) {
        windows.removeAll { $0.end < cutoff }
        dedupeKeys = dedupeKeys.filter { $0.value >= cutoff }
        lastReported = lastReported.filter { $0.value >= cutoff }
    }

    func reset() {
        lock.withLock {
            windows.removeAll(); dedupeKeys.removeAll(); lastReported.removeAll()
        }
    }

    func reset(process: String) {
        let prefix = Self.dedupePrefix(process)
        lock.withLock {
            dedupeKeys = dedupeKeys.filter { !$0.key.hasPrefix(prefix) }
            lastReported = lastReported.filter { !$0.key.hasPrefix(prefix) }
        }
    }


    static func isRemoteOutgoing(_ c: Connection) -> Bool {
        guard c.direction == .outgoing, !c.endpoint.ip.isEmpty else { return false }
        return !(c.endpoint.geo?.isLocal == true || c.endpoint.onLocalSubnet == true
                 || IPAddress(c.endpoint.ip)?.isLocalNetwork == true)
    }

    func egressHits(in connections: [Connection], now: Date) -> [UnattendedEgress] {
        var hits: [UnattendedEgress] = []
        lock.withLock {
            pruneLocked(before: now.addingTimeInterval(-retention))
            guard !windows.isEmpty else { return }

            struct Acc {
                var bytesOut: UInt64 = 0
                var window: IdleWindow?
                var endpoints: Set<String> = []
                var lastSeen = Date.distantPast
            }
            var pairs: [String: Acc] = [:]
            for c in connections where Self.isRemoteOutgoing(c) {
                guard let window = windows.first(where: { $0.contains(c.lastSeen) }) else { continue }
                let host = c.endpoint.displayHost
                let key = "\(c.app.name.lowercased())|\(host)"
                var acc = pairs[key] ?? Acc()
                acc.bytesOut += c.bytesSent
                acc.endpoints.insert(c.endpoint.portAndProtocol)
                acc.lastSeen = max(acc.lastSeen, c.lastSeen)
                if acc.window == nil || (acc.window!.duration < window.duration) { acc.window = window }
                pairs[key] = acc
            }

            for key in pairs.keys.sorted() {
                guard let acc = pairs[key], let window = acc.window, acc.bytesOut >= minimumBytesOut else { continue }
                let day = Self.dayKey(acc.lastSeen)
                let dedupe = "\(key)|\(day)"
                if dedupeKeys[dedupe] != nil { continue }
                if let reported = lastReported[key], now.timeIntervalSince(reported) < cooldown { continue }
                dedupeKeys[dedupe] = now
                lastReported[key] = now
                hits.append(UnattendedEgress(
                    process: processName(of: key, in: connections),
                    host: Self.host(of: key),
                    bytesOut: acc.bytesOut,
                    idleWindowStart: window.start,
                    idleWindowEnd: window.end,
                    idleSeconds: window.idle(at: acc.lastSeen),
                    severity: acc.bytesOut >= criticalBytesOut ? .critical : .warning,
                    endpoints: acc.endpoints.sorted()))
            }
        }
        return hits.sorted {
            if $0.bytesOut != $1.bytesOut { return $0.bytesOut > $1.bytesOut }
            if $0.process != $1.process { return $0.process < $1.process }
            return $0.host < $1.host
        }
    }

    @discardableResult
    func observe(connections: [Connection], idleSeconds: TimeInterval, at now: Date) -> [UnattendedEgress] {
        observe(idleSeconds: idleSeconds, at: now)
        return egressHits(in: connections, now: now)
    }

    struct Status: Sendable, Hashable {
        let windows: Int
        let totalIdleSeconds: TimeInterval
        let reported: Int
    }

    var status: Status {
        lock.withLock {
            Status(windows: windows.count,
                   totalIdleSeconds: windows.reduce(0) { $0 + $1.duration },
                   reported: dedupeKeys.count)
        }
    }


    static func dayKey(_ at: Date) -> Int { Int(floor(at.timeIntervalSince1970 / 86_400)) }

    static func dedupePrefix(_ process: String) -> String { "\(process.lowercased())|" }

    private static func host(of key: String) -> String {
        String(key.split(separator: "|", maxSplits: 1, omittingEmptySubsequences: false).last ?? Substring(key))
    }

    private func processName(of key: String, in connections: [Connection]) -> String {
        let lower = key.split(separator: "|", maxSplits: 1).first.map(String.init) ?? key
        if let match = connections.first(where: { $0.app.name.lowercased() == lower })?.app.name { return match }
        return connections.first(where: { key.hasPrefix("\($0.app.name.lowercased())|") })?.app.name ?? lower
    }
}

enum ReferenceAIWatch {
    private static let domains = DomainList(AIWatch.registry.enumerated().flatMap { number, entry in entry.domains.map { ($0, number) } })
    private static let registrableDomains = DomainList(Array(AIWatch.byRegistrableDomain.keys))

    static func matchKey(host: String?) -> String? {
        guard let host, !host.isEmpty else { return nil }
        let h = DomainName.normalize(host)
        guard !h.isEmpty, IPAddress(h) == nil else { return nil }

        if let number = domains.number(of: h) { return AIWatch.registry[number].id }
        guard registrableDomains.contains(h) else { return nil }
        let registrable = DomainName.baseDomain(of: h)
        return registrable == h ? nil : AIWatch.byRegistrableDomain[registrable]
    }

    static func isExpectedAIClient(_ processName: String) -> Bool {
        let proc = processName.lowercased()
        return AIWatch.knownAIClients.contains(proc) || AIWatch.knownAIClients.contains { proc.hasPrefix($0) }
    }

}

extension CustomRuleClause {
    static func referenceDirection(_ value: String) -> String {
        let v = value.lowercased()
        if v.hasPrefix("out") { return "out" }
        if v.hasPrefix("in") { return "in" }
        return v
    }
    func referenceMatches(_ connection: Connection, extras: [String: String] = [:]) -> Bool {
        let candidates = CustomRuleValue.values(for: field, connection: connection, extras: extras)
        guard !candidates.isEmpty else { return false }
        if op == .notEquals {
            return !values.contains { want in Self.referenceEqualOperator(field: field).referenceMatchesOne(want, upper: nil, candidates: candidates) }
        }
        for (index, want) in values.enumerated() {
            if referenceMatchesOne(want, upper: index < upperValues.count ? upperValues[index] : nil, candidates: candidates) { return true }
        }
        return false
    }

    private static func referenceEqualOperator(field: CustomRuleField) -> CustomRuleClause {
        CustomRuleClause(field: field, op: .equals, values: [])
    }

    private func referenceMatchesOne(_ want: String, upper: String?, candidates: [String]) -> Bool {
        for raw in candidates {
            let candidate = raw.trimmingCharacters(in: .whitespaces)
            switch op {
            case .equals, .notEquals:
                let a = field == .direction ? Self.referenceDirection(candidate) : candidate.lowercased()
                let b = field == .direction ? Self.referenceDirection(want) : want.lowercased()
                if op == .equals ? a == b : a != b { return true }
            case .contains:
                if candidate.lowercased().contains(want.lowercased()) { return true }
            case .startsWith:
                if candidate.lowercased().hasPrefix(want.lowercased()) { return true }
            case .endsWith:
                if candidate.lowercased().hasSuffix(want.lowercased()) { return true }
            case .domainSuffix:
                if DomainName.matches(host: candidate, domain: want) { return true }
            case .cidr:
                guard let address = IPAddress(candidate), let range = CIDR(want) else { continue }
                if range.contains(address) { return true }
            case .greaterThan, .lessThan, .between:
                guard let actual = Int64(candidate), let low = Int64(want) else { continue }
                switch op {
                case .greaterThan: if actual > low { return true }
                case .lessThan: if actual < low { return true }
                case .between:
                    guard let high = upper.flatMap(Int64.init) else { return false }
                    if actual >= min(low, high) && actual <= max(low, high) { return true }
                default: continue
                }
            }
        }
        return false
    }
}

extension CustomAlertRule {
    func referenceMatches(_ connection: Connection, extras: [String: String] = [:]) -> Bool {
        guard !clauses.isEmpty else { return false }
        switch matchMode {
        case .all: return clauses.allSatisfy { $0.referenceMatches(connection, extras: extras) }
        case .any: return clauses.contains { $0.referenceMatches(connection, extras: extras) }
        }
    }
}
