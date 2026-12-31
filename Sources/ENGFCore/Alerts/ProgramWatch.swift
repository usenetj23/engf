import ENGFRust
import Foundation

public struct ProgramWatch {
    public var ownBundleID = FilterIPC.appBundleID
    public var moreDoH: DomainList?
    public var isDNSProtected = false
    public var sinkhole: IPAddress?
    public var dnsServers: () -> Set<String> = { [] }
    public var dnsPolicy: () -> DNSFirewallPolicy? = { nil }
    public var isHoodInstalled = false
    public var knownContacts: Set<String> = []

    public init() {}

    public struct Findings {
        public var tools: [SecurityAlert] = []
        public var newContacts: [SecurityAlert] = []
        public var contactKeys: [String] = []
        public var aiExport: SecurityAlert?
        public var encryptedDNS: [SecurityAlert] = []
        public var packageManagers: [SecurityAlert] = []
        public var dnsServers: [SecurityAlert] = []
        public var sinkholedNames: [SecurityAlert] = []
    }

    public func findings(in connections: [Connection], uploads: [String: UInt64] = [:], now: Date) -> Findings {
        var programs: [AppIdentity] = [], numbers: [ObjectIdentifier: Int] = [:], rows: [(place: Int, program: Int)] = [], asksServers = false
        for (place, connection) in connections.enumerated() where connection.direction == .outgoing {
            let number = numbers[connection.app.sharedID] ?? programs.count
            if number == programs.count { programs.append(connection.app); numbers[connection.app.sharedID] = number }
            rows.append((place, number))
            asksServers = asksServers || [53, 853].contains(connection.endpoint.port)
        }
        var w = RuleWire(reserving: 4_096 + programs.count * 160 + rows.count * 96)
        w.time(now)
        for list in [Array(AppDoH.hosts), AppDoH.domains] { w.list(list) { $0.text($1) } }
        w.flag(isDNSProtected)
        w.raw(sinkhole?.bytes ?? [])
        w.list(asksServers ? dnsServers().compactMap(IPAddress.init) : []) { $0.raw($1.bytes) }
        w.optional(isHoodInstalled ? PackageRegistryDirect.registries : nil) { $0.list($1) { $0.text($1) } }
        w.list(SuspiciousProcesses.names) { $0.text($1.name); $0.count($1.entry) }
        w.list(AIWatch.registry) { $0.text($1.id) }
        w.list(knownContacts) { $0.text($1) }
        w.list(programs) { $0.watched($1, ownBundleID: ownBundleID, withOrigins: isHoodInstalled) }
        w.list(rows) { $0.watched(connections[$1.place], place: $1.place, program: $1.program, uploads: uploads) }

        let suffixes = DomainName.installedList.withLock { $0 }
        let answer = withExtendedLifetime((suffixes, moreDoH)) {
            engf_findings_window(w.bytes, w.bytes.count, AIProviders.known.providers, suffixes.rules, moreDoH?.domains)
        }
        guard let answer else { return Findings() }
        var block = PcapBlock(answer)
        func groups() -> [Group] {
            block.list { block in
                Group(first: connections[Int(block.number(UInt32.self))], last: block.time(), note: Int(block.number(UInt32.self)),
                      names: block.list { programs[$0.count()].name }, others: block.list { connections[Int($0.number(UInt32.self))].endpoint })
            }
        }
        var found = Findings()
        found.tools = groups().map(Self.tool)
        found.contactKeys = block.list { $0.text() }
        found.newContacts = block.list { block in
            let name = programs[block.count()].name, service = AIWatch.registry[Int(block.number(UInt32.self))].provider
            return SecurityAlert(kind: .shadowAI, severity: .info, message: stored("\(name) contacted \(service) for the first time; verify this AI usage is expected"),
                                 entity: name, appNames: [name], occurredAt: block.time())
        }
        found.aiExport = block.optional { block in
            let megabytes = Double(block.number(UInt64.self)) / (1_024 * 1_024), minutes = Int(UploadMeter.window / 60)
            return SecurityAlert(kind: .aiSpike, severity: .warning,
                                 message: stored("\(String(format: "%.0f", megabytes)) MB uploaded to AI services in the last \(String(minutes)) min, mass export pattern (codebase/documents into a model?)"),
                                 entity: "ai-services", appNames: block.list { AIWatch.registry[Int($0.number(UInt32.self))].provider }.sorted(), occurredAt: now)
        }
        found.encryptedDNS = groups().map(Self.encryptedDNS)
        found.packageManagers = groups().map(Self.packageManager)
        found.dnsServers = groups().map(Self.dnsServer)
        let names = groups()
        if let sinkhole, !names.isEmpty, let policy = dnsPolicy() { found.sinkholedNames = names.compactMap { Self.sinkholedName($0, sinkhole, policy) } }
        return found
    }

    private struct Group {
        let first: Connection
        let last: Date
        let note: Int
        let names: [String]
        let others: [Endpoint]

        var who: String { names.joined(separator: ", ") }

        func alert(_ kind: SecurityAlertKind, _ severity: AlertSeverity, _ message: String, entity: String) -> SecurityAlert {
            SecurityAlert(kind: kind, severity: severity, message: message, entity: entity, appNames: names, occurredAt: last)
        }
    }

    private static func tool(_ found: Group) -> SecurityAlert {
        let entry = SuspiciousProcesses.registry[found.note], hosts = found.others.map(\.displayHost).joined(separator: ", ")
        return found.alert(.dualUse, entry.severity, stored("Suspicious process: \(entry.name) → \(hosts): \(entry.note)"), entity: found.first.app.name)
    }

    private static func encryptedDNS(_ found: Group) -> SecurityAlert {
        let endpoint = found.first.endpoint, isBrowser = found.note == 1
        let host = endpoint.host.map(DomainName.normalize) ?? "", server = host.isEmpty ? IPAddress(endpoint.ip)?.description ?? endpoint.ip : host
        return isBrowser
            ? found.alert(.appDoH, .info, stored("\(found.who) looked up names over HTTPS at \(server), so DNS Protection does not filter them"), entity: AppDoH.browserEntityPrefix + server)
            : found.alert(.appDoH, .warning, stored("\(found.who) looked up names over HTTPS at \(server), past the DNS of this Mac"), entity: server)
    }

    private static func dnsServer(_ found: Group) -> SecurityAlert {
        let server = IPAddress(found.first.endpoint.ip)?.description ?? found.first.endpoint.ip
        let protocols = [(1, "DNS"), (2, "DNS over TLS")].filter { found.note & $0.0 != 0 }.map(\.1).joined(separator: ", ")
        return found.alert(.directDNS, .warning, stored("\(found.who) asked the DNS server \(server) directly (\(protocols)), not the resolver macOS uses"), entity: server)
    }

    private static func sinkholedName(_ found: Group, _ sinkhole: IPAddress, _ policy: DNSFirewallPolicy) -> SecurityAlert? {
        let name = DomainName.normalize(found.first.endpoint.host ?? "")
        guard case .blocked(_, .sinkhole(let addresses)) = policy.evaluate(name: name, activeProfile: "default"), addresses.contains(sinkhole) else { return nil }
        return found.alert(.sinkholedName, .warning,
                           stored("\(found.who) connected to \(name) at the sinkhole address \(sinkhole.description), which DNS Protection answered because the name is blocked"),
                           entity: name)
    }

    private static func packageManager(_ found: Group) -> SecurityAlert {
        let app = found.first.app, hosts = found.others.compactMap { $0.host.map(DomainName.normalize) }.joined(separator: ", ")
        return SecurityAlert(kind: .packageRegistryDirect, severity: .info,
                             message: stored("\(app.name) reached \(hosts) directly, not through hood, so the download was not checked"),
                             entity: "app:" + app.path, appNames: [app.name], occurredAt: found.last)
    }
}

private extension RuleWire {
    mutating func watched(_ app: AppIdentity, ownBundleID: String, withOrigins: Bool) {
        text(app.name); text(app.name.lowercased()); text(app.path); optionalText(app.helperName)
        byte((KnownBrowsers.isVerifiedBrowser(app) ? 1 : 0) | (DirectDNS.isSystemOrOwn(app, ownBundleID: ownBundleID) ? 2 : 0)
            | (AIWatch.looksLikeMCPServer(processName: app.name, path: app.path) ? 4 : 0))
        optionalText(withOrigins ? app.startedByPath : nil)
        optional(withOrigins ? app.ancestors : nil) { $0.list($1) { $0.origin($1) } }
        optional(withOrigins ? app.responsible : nil) { $0.origin($1) }
    }

    private mutating func origin(_ app: ResponsibleApp) { text(app.path); flag(app.bundleID != nil); flag(TerminalApps.contains(app.signing)) }

    mutating func watched(_ c: Connection, place: Int, program: Int, uploads: [String: UInt64]) {
        let endpoint = c.endpoint, host = endpoint.host.map(DomainName.normalize)
        number(UInt32(place)); number(UInt32(program)); number(endpoint.port); text(endpoint.displayHost)
        if let host, host != endpoint.host { byte(2); text(host) } else { byte(host == nil ? 0 : 1) }
        flag(!endpoint.ip.isEmpty); raw(IPAddress(endpoint.ip)?.bytes ?? [])
        number(uploads.isEmpty ? 0 : uploads[c.id] ?? 0)
        time(c.firstSeen); time(c.lastSeen)
    }
}
