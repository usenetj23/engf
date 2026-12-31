import Foundation
@testable import ENGFCore


enum ReferenceAppDoH {
    static let hosts: Set<String> = Set(ServiceCatalog.all.filter { $0.category == .encryptedDNS }.flatMap(\.hosts))
    static let domains: [String] = ServiceCatalog.all.filter { $0.category == .encryptedDNS }.flatMap(\.domains)
    static let addresses: Set<String> = Set([
        "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
        "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
        "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
    ].compactMap { IPAddress($0)?.description })
    static let httpsPort: UInt16 = 443

    static let browserEntityPrefix = "browser:"

    static func findings(connections: [Connection], ownBundleID: String, updated: Set<String> = [],
                                dnsProtectionOn: Bool = false) -> [SecurityAlert] {
        var programs: [String: [Connection]] = [:], browsers: [String: [Connection]] = [:]
        for c in connections where c.direction == .outgoing && c.endpoint.port == httpsPort {
            guard let server = service(c.endpoint, updated: updated),
                  !ReferenceDirectDNS.isSystemOrOwn(c.app, ownBundleID: ownBundleID) else { continue }
            if !KnownBrowsers.isVerifiedBrowser(c.app) {
                programs[server, default: []].append(c)
            } else if dnsProtectionOn {
                browsers[server, default: []].append(c)
            }
        }
        return programs.map { alert(server: $0.key, $0.value, browser: false) }
            + browsers.map { alert(server: $0.key, $0.value, browser: true) }
    }

    private static func alert(server: String, _ conns: [Connection], browser: Bool) -> SecurityAlert {
        let names = Array(Set(conns.map(\.app.name))).sorted()
        let who = names.joined(separator: ", ")
        let message = browser
            ? tr("\(who) looked up names over HTTPS at \(server), so DNS Protection does not filter them")
            : tr("\(who) looked up names over HTTPS at \(server), past the DNS of this Mac")
        return SecurityAlert(kind: .appDoH, severity: browser ? .info : .warning, message: message,
                             entity: browser ? browserEntityPrefix + server : server, appNames: names, occurredAt: conns.map(\.lastSeen).max() ?? .distantPast)
    }

    static func service(_ endpoint: Endpoint, updated: Set<String> = []) -> String? {
        if let host = endpoint.host.map(DomainName.normalize), !host.isEmpty,
           hosts.contains(host) || domains.contains(where: { host == $0 || host.hasSuffix("." + $0) }) || covers(updated, host) {
            return host
        }
        guard let address = IPAddress(endpoint.ip)?.description, addresses.contains(address) else { return nil }
        return endpoint.host.map(DomainName.normalize).flatMap { $0.isEmpty ? nil : $0 } ?? address
    }

    static func covers(_ list: Set<String>, _ host: String) -> Bool {
        guard !list.isEmpty else { return false }
        var name = Substring(host)
        while true {
            if list.contains(String(name)) { return true }
            guard let dot = name.firstIndex(of: ".") else { return false }
            name = name[name.index(after: dot)...]
        }
    }

}

enum ReferenceDirectDNS {
    static let ports: [UInt16: String] = [53: "DNS", 853: "DNS over TLS"]
    static let systemResolverID = "com.apple.mDNSResponder"
    static let systemResolverPath = "/usr/sbin/mDNSResponder"
    static let recentWindow: TimeInterval = 600

    static func findings(connections: [Connection], knownServers: () -> Set<String>, ownBundleID: String, now: Date) -> [SecurityAlert] {
        let since = now.addingTimeInterval(-recentWindow)
        let candidates = connections.filter {
            $0.lastSeen >= since && $0.direction == .outgoing && ports[$0.endpoint.port] != nil && !isSystemOrOwn($0.app, ownBundleID: ownBundleID)
        }
        guard !candidates.isEmpty else { return [] }
        let known = knownServers()
        var byServer: [String: [Connection]] = [:]
        for c in candidates {
            guard let address = IPAddress(c.endpoint.ip), !address.isLoopback, !known.contains(address.description) else { continue }
            byServer[address.description, default: []].append(c)
        }
        return byServer.map { server, conns in
            let names = Array(Set(conns.map(\.app.name))).sorted()
            let protocols = Set(conns.compactMap { ports[$0.endpoint.port] }).sorted().joined(separator: ", ")
            let who = names.joined(separator: ", ")
            return SecurityAlert(kind: .directDNS, severity: .warning,
                                 message: tr("\(who) asked the DNS server \(server) directly (\(protocols)), not the resolver macOS uses"),
                                 entity: server, appNames: names, occurredAt: conns.map(\.lastSeen).max() ?? now)
        }
    }

    static func isSystemOrOwn(_ app: AppIdentity, ownBundleID: String, ownTeamID: String? = OwnSignature.teamID) -> Bool {
        if app.signing.kind == .appleSystem, app.path == systemResolverPath || app.signing.identifier == systemResolverID { return true }
        guard SharedInfrastructure.isSignedByOwnTeam(app, ownTeamID: ownTeamID) else { return false }
        let ids = [app.bundleID, app.helperBundleID, app.signing.identifier].compactMap { $0 }
        return ids.contains { $0 == ownBundleID || $0.hasPrefix(ownBundleID + ".") }
    }
}

enum ReferenceSinkholedName {
    static func findings(connections: [Connection], sinkhole: IPAddress?, policy: () -> DNSFirewallPolicy) -> [SecurityAlert] {
        guard let sinkhole else { return [] }
        let candidates = connections.filter {
            $0.direction == .outgoing && IPAddress($0.endpoint.ip) == sinkhole && !($0.endpoint.host ?? "").isEmpty
        }
        guard !candidates.isEmpty else { return [] }
        let rules = policy()
        var byName: [String: [Connection]] = [:]
        for c in candidates {
            let name = DomainName.normalize(c.endpoint.host ?? "")
            guard case .blocked(_, .sinkhole(let addresses)) = rules.evaluate(name: name, activeProfile: "default"),
                  addresses.contains(sinkhole) else { continue }
            byName[name, default: []].append(c)
        }
        return byName.map { name, conns in
            let apps = Array(Set(conns.map(\.app.name))).sorted()
            return SecurityAlert(kind: .sinkholedName, severity: .warning,
                                 message: tr("\(apps.joined(separator: ", ")) connected to \(name) at the sinkhole address \(sinkhole.description), which DNS Protection answered because the name is blocked"),
                                 entity: name, appNames: apps, occurredAt: conns.map(\.lastSeen).max() ?? .distantPast)
        }
    }
}

enum ReferencePackageRegistryDirect {
    static let registries: Set<String> = Set(ProfileTemplate.registryServices.compactMap(AgentServiceCatalog.service).flatMap(\.hosts))

    static let programs: Set<String> = [
        "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "pip", "pip3", "pipx", "uv", "uvx", "poetry", "pdm", "cargo", "go",
        "brew", "curl", "wget", "node", "ruby",
    ]

    static let hoodLinks = ".hood/bin"

    static func isHoodInstalled(home: String = FileManager.default.homeDirectoryForCurrentUser.path) -> Bool {
        var isFolder: ObjCBool = false
        return FileManager.default.fileExists(atPath: "\(home)/\(hoodLinks)", isDirectory: &isFolder) && isFolder.boolValue
    }

    static func isPackageManager(_ app: AppIdentity) -> Bool {
        let name = (app.path as NSString).lastPathComponent.lowercased()
        return programs.contains(name) || name.hasPrefix("python")
    }

    static func isThroughHood(_ app: AppIdentity) -> Bool {
        HoodName.matches(app.path) || HoodName.matches(app.startedByPath) || app.ancestors?.contains { HoodName.matches($0.path) } == true
            || app.responsible.map { HoodName.matches($0.path) } == true
    }

    static func isApplicationPath(_ path: String) -> Bool {
        guard let app = path.range(of: ".app/"), !path.contains("/Contents/Developer/") else { return false }
        return !path[..<app.lowerBound].contains(".framework/") && !path.split(separator: "/").contains { ["Terminal.app", "iTerm.app", "Warp.app"].contains($0) }
    }

    static func belongsToAnApplication(_ app: AppIdentity) -> Bool {
        if isApplicationPath(app.path) { return true }
        if app.startedByPath.map(isApplicationPath) == true, !isTypedInAnEditor(app) { return true }
        guard let responsible = app.responsible, !TerminalApps.contains(responsible.signing) else { return false }
        return responsible.bundleID != nil || isApplicationPath(responsible.path)
    }

    private static let shells: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "tcsh", "csh", "fish", "nu"]

    static func isTypedInAnEditor(_ app: AppIdentity) -> Bool {
        guard let chain = app.ancestors, let first = chain.first(where: { isApplicationPath($0.path) }),
              let editor = chain.first(where: { TerminalApps.contains($0.signing) }),
              applicationFolder(first.path) == applicationFolder(editor.path) else { return false }
        return chain.prefix { !isApplicationPath($0.path) }.contains { shells.contains(($0.path as NSString).lastPathComponent) }
    }

    private static func applicationFolder(_ path: String) -> Substring? { path.range(of: ".app/").map { path[..<$0.lowerBound] } }

    static func findings(connections: [Connection], isHoodInstalled: Bool) -> [SecurityAlert] {
        guard isHoodInstalled else { return [] }
        var byProgram: [String: [Connection]] = [:]
        for c in connections where c.direction == .outgoing && isPackageManager(c.app) && !isThroughHood(c.app)
            && !belongsToAnApplication(c.app) {
            guard let host = c.endpoint.host.map(DomainName.normalize), registries.contains(host) else { continue }
            byProgram[c.app.path, default: []].append(c)
        }
        return byProgram.map { path, conns in
            let name = conns.first?.app.name ?? (path as NSString).lastPathComponent
            let hosts = Set(conns.compactMap { $0.endpoint.host.map(DomainName.normalize) }).sorted().joined(separator: ", ")
            return SecurityAlert(kind: .packageRegistryDirect, severity: .info,
                                 message: tr("\(name) reached \(hosts) directly, not through hood, so the download was not checked"),
                                 entity: "app:" + path, appNames: [name], occurredAt: conns.map(\.lastSeen).max() ?? .distantPast)
        }
    }
}


struct SuspiciousProcessHit {
    let name: String
    let category: String
    let note: String
    let severity: AlertSeverity
    let fromWiretap: Bool
    let observedLeaf: String

    init(name: String, category: String, note: String, severity: AlertSeverity,
                fromWiretap: Bool, observedLeaf: String) {
        self.name = name; self.category = category; self.note = note
        self.severity = severity; self.fromWiretap = fromWiretap; self.observedLeaf = observedLeaf
    }

    func message(against destination: String) -> String {
        tr("Suspicious process: \(name) → \(destination): \(note)")
    }
}

enum ReferenceSuspiciousProcesses {
    static let byName: [String: SuspiciousProcessEntry] = {
        var table: [String: SuspiciousProcessEntry] = [:]
        for entry in SuspiciousProcesses.registry { table[DomainName.normalize(entry.name)] = entry }
        for (alias, canonical) in SuspiciousProcesses.aliases {
            if let entry = table[canonical] { table[alias] = entry }
        }
        return table
    }()

    static func verdict(forProcessName name: String) -> SuspiciousProcessHit? {
        guard let leaf = executableLeaf(of: name) else { return nil }
        guard let entry = byName[leaf] else { return nil }
        return SuspiciousProcessHit(name: entry.name, category: entry.category, note: entry.note,
                                    severity: entry.severity, fromWiretap: entry.fromWiretap,
                                    observedLeaf: leaf)
    }

    static func verdict(for app: AppIdentity) -> SuspiciousProcessHit? {
        for candidate in [app.path, app.name, app.helperName ?? ""] {
            if let hit = verdict(forProcessName: candidate) { return hit }
        }
        return nil
    }

    static func executableLeaf(of name: String) -> String? {
        var leaf = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !leaf.isEmpty else { return nil }
        if let slash = leaf.lastIndex(of: "/") { leaf = String(leaf[leaf.index(after: slash)...]) }
        leaf = DomainName.normalize(leaf)
        if leaf.hasSuffix(".app") { leaf = String(leaf.dropLast(4)) }
        return leaf.isEmpty ? nil : leaf
    }
}

enum ReferenceAIContacts {
    struct NewContact {
        let process: String, provider: String, firstSeen: Date
        var message: String { tr("\(process) contacted \(provider) for the first time; verify this AI usage is expected") }
    }

    struct Volume {
        let bytesOut: UInt64, providers: [String]
        var message: String {
            tr("\(String(format: "%.0f", Double(bytesOut) / (1024 * 1024))) MB uploaded to AI services in the last \(String(Int(UploadMeter.window / 60))) min, mass export pattern (codebase/documents into a model?)")
        }
    }

    private static func matchKey(host: String?) -> String? { ReferenceAIWatch.matchKey(host: host) }

    static func firstContacts(connections: [Connection], previous: Set<String>) -> (new: [NewContact], keys: Set<String>) {
        struct Acc {
            var process: String
            var providerID: String
            var firstSeen = Date.distantFuture
            var mcp = false
        }
        var pairs: [String: Acc] = [:]
        for c in connections where c.direction == .outgoing {
            guard let providerID = matchKey(host: c.endpoint.host) else { continue }
            let key = "\(c.app.name.lowercased())|\(providerID)"
            var acc = pairs[key] ?? Acc(process: c.app.name, providerID: providerID)
            acc.firstSeen = min(acc.firstSeen, c.firstSeen)
            acc.mcp = acc.mcp || AIWatch.looksLikeMCPServer(processName: c.app.name, path: c.app.path)
            pairs[key] = acc
        }

        var new: [NewContact] = []
        for (key, acc) in pairs where !previous.contains(key) {
            guard let row = AIWatch.byKey[acc.providerID] else { continue }
            let expected = ReferenceAIWatch.isExpectedAIClient(acc.process)
            if expected && !acc.mcp { continue }
            new.append(NewContact(process: acc.process, provider: row.provider, firstSeen: acc.firstSeen))
        }
        let keys = previous.union(Set(pairs.keys))
        let sorted = new.sorted {
            if $0.process != $1.process { return $0.process < $1.process }
            return $0.provider < $1.provider
        }
        return (sorted, keys)
    }

    static func uploadVolume(_ connections: [Connection], lately: [String: UInt64]) -> Volume? {
        var total: UInt64 = 0, providers: Set<String> = []
        for c in connections where c.direction == .outgoing {
            guard let bytes = lately[c.id], let key = matchKey(host: c.endpoint.host), let name = AIWatch.byKey[key]?.provider else { continue }
            total += bytes
            providers.insert(name)
        }
        return total > 0 ? Volume(bytesOut: total, providers: providers.sorted()) : nil
    }
}
