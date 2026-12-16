import Foundation


public enum AlertSeverity: String, Sendable, Codable, Hashable, CaseIterable, Comparable {
    case info, warning, critical
    public var title: String { switch self { case .info: "Info"; case .warning: "Warning"; case .critical: "Critical" } }
    private var rank: Int { switch self { case .info: 0; case .warning: 1; case .critical: 2 } }
    public static func < (lhs: AlertSeverity, rhs: AlertSeverity) -> Bool { lhs.rank < rhs.rank }
}

public enum SecurityAlertKind: String, Sendable, Codable, Hashable, CaseIterable {
    case newHost, beacon, suspiciousPort, portScan, uploadSpike, cleartext
    case watchlistHit, threatHit, dnsTunnel, repeatedBlock, dga, mlAnomaly, killchain
    case flowDrift, dualUse, shadowAI, aiSpike, unattendedEgress, custom
    case connectionBurst, bruteForce, exfiltrationBurst, volumeDeviation
    case canaryTampered, honeyPortProbe, arpSpoof, wifiTwin
    case dnsCommand
    case directDNS
    case appDoH
    case dnsLookupVolume
    case sinkholedName
    case protocolMismatch, idsMatch, weakTls
    case dataUse
    case connectionRate, outboundScan
    case selfIntegrity
    case mcpServer
    case changedWhileClosed

    public var title: String {
        switch self {
        case .newHost: "New Host"; case .beacon: "Beaconing"; case .suspiciousPort: "Suspicious Port"
        case .portScan: "Port Scan"; case .uploadSpike: "Upload Spike"; case .cleartext: "Cleartext"
        case .watchlistHit: "Watchlist Country"; case .threatHit: "Threat Intel"; case .dnsTunnel: "DNS Tunnel"
        case .repeatedBlock: "Repeated Block"; case .dga: "Generated Domain"; case .mlAnomaly: "ML Anomaly"
        case .killchain: "Kill Chain"
        case .flowDrift: "Flow Drift"; case .dualUse: "Dual-Use Tool"; case .shadowAI: "Shadow AI"
        case .aiSpike: "AI Upload Spike"; case .unattendedEgress: "Unattended Egress"
        case .custom: "Custom Rule"
        case .connectionBurst: "Connection Burst"
        case .bruteForce: "Credential-Guessing Flood"
        case .exfiltrationBurst: "Exfiltration Burst"
        case .canaryTampered: "Canary File Tampered"
        case .honeyPortProbe: "Honeyport Probe"
        case .arpSpoof: "ARP Spoofing"
        case .wifiTwin: "Wi-Fi Twin"
        case .dnsCommand: "Command in DNS Answer"
        case .directDNS: "Direct DNS Query"
        case .appDoH: "DNS over HTTPS by an App"
        case .dnsLookupVolume: "Unusual DNS Lookups"
        case .sinkholedName: "Connection to a Sinkholed Name"
        case .protocolMismatch: "Protocol Does Not Match Port"
        case .idsMatch: "Intrusion Detection Rule"
        case .weakTls: "Weak TLS Negotiated"
        case .volumeDeviation: "Volume deviation"
        case .dataUse: "Data use"
        case .connectionRate: "Connection Rate"
        case .outboundScan: "Scan From This Mac"
        case .selfIntegrity: "eNGF Integrity"
        case .mcpServer: "MCP Server Change"
        case .changedWhileClosed: "Changed While eNGF Was Closed"
        }
    }

    public var entityIsHost: Bool {
        switch self {
        case .dualUse, .shadowAI, .aiSpike, .unattendedEgress, .flowDrift, .killchain, .volumeDeviation, .dnsLookupVolume, .dataUse, .connectionRate, .outboundScan, .selfIntegrity, .mcpServer, .changedWhileClosed: false
        case .canaryTampered, .honeyPortProbe, .arpSpoof, .wifiTwin: false
        default: true
        }
    }

    public var suggestedAction: AIRecommendation {
        switch self {
        case .threatHit, .killchain, .dnsCommand: .block
        case .exfiltrationBurst, .beacon, .dnsTunnel, .dga, .mlAnomaly, .flowDrift, .dualUse,
             .unattendedEgress, .portScan, .connectionBurst, .bruteForce, .suspiciousPort,
             .uploadSpike, .watchlistHit, .aiSpike, .volumeDeviation, .directDNS, .appDoH, .dnsLookupVolume, .sinkholedName,
             .protocolMismatch, .idsMatch, .weakTls, .dataUse, .connectionRate, .outboundScan, .mcpServer: .monitor
        case .canaryTampered, .honeyPortProbe, .arpSpoof, .wifiTwin, .selfIntegrity, .changedWhileClosed: .monitor
        case .newHost, .shadowAI, .cleartext, .repeatedBlock: .log
        case .custom: .none
        }
    }

    public var builtInExplanation: String {
        switch self {
        case .newHost: """
        First contact. Your Mac talked to this destination for the first time in the recent window. \
        Almost every app meets new servers sometimes, so this is context, not an accusation; \
        read it together with the app that made the call. If the app or destination surprises you, \
        open the connection in Monitor and inspect ports and volumes.
        """
        case .beacon: """
        Regularity, not volume. The connections to this destination repeat with an unusually steady \
        interval: malware "calls home" on a timer, so a clockwork pattern is suspicious even when \
        each flow is small. Legitimate push channels and update checkers beacon too; check whether \
        the sending app should be doing this, and ignore the host once confirmed.
        """
        case .suspiciousPort: """
        A port historically tied to backdoors, shells or botnets was used. The service name is a \
        hint from old incident reports, not proof: some apps legitimately use these ports. Correlate \
        with the process and destination; block the IP if the app has no reason to be there.
        """
        case .portScan: """
        One app reached many distinct ports on a single host in a short burst: the fingerprint of \
        probing what is listening. Admin tools and dev servers do this legitimately; nothing \
        ordinary should sweep ports on an internet host.
        """
        case .uploadSpike: """
        One connection pushed an unusually large amount of data outward. Backups, sync clients, \
        video uploads and updates trigger this honestly; the same shape is also how exfiltration \
        looks. Check the app and destination: a spike from an app that never uploads is the one \
        to act on.
        """
        case .cleartext: """
        Traffic that is unencrypted by design (FTP, Telnet, plain HTTP and similar). Anyone on the \
        same network can read it. Modern apps avoid this; move to the encrypted variant (SFTP, SSH, \
        HTTPS) wherever possible.
        """
        case .watchlistHit: """
        The destination resolved to a country on your watchlist. Geography alone is weak evidence \
        (CDNs host content worldwide), but combined with other signals it matters. Confirm who owns \
        the IP and whether the app has a reason to be there.
        """
        case .threatHit: """
        An opt-in threat-intelligence provider flagged this address. Reputation feeds make mistakes \
        (shared hosting, recycled IPs), so weigh the provider's detail line; a malicious verdict on \
        an address your important app talks to deserves a quick manual look before blocking.
        """
        case .dnsTunnel: """
        DNS names this host queried are abnormally long or densely labelled. Tunnelled data hides in \
        DNS because resolvers are rarely blocked. Some analytics and CDN schemes use long labels \
        honestly; compare query volume with what the app normally sends.
        """
        case .repeatedBlock: """
        A destination you block keeps retrying. Something has a schedule: a persistent app, a \
        launcher relaunching it, or malware calling home. Find the process in Monitor's history; if \
        it is unknown, inspect the app before deciding between block-harder or uninstall.
        """
        case .dga: """
        The domain name looks machine-generated: high character entropy and an unnatural letter \
        shape, like the throwaway domains malware derives from an algorithm. Real brands are words; \
        DGAs are noise. Block the destination unless you recognise the exact domain.
        """
        case .mlAnomaly: """
        This flow is unlike this machine's own recent traffic. An isolation forest (unsupervised \
        model, trained only on your recorded flows, nothing leaves the Mac) scored it as an outlier \
        on port, volume, connection count and interval. Outlier ≠ malicious: new software changes \
        the baseline. Look for a second signal on the same app before acting.
        """
        case .killchain: """
        Several independent detectors fired on the same process inside 15 minutes. One weak signal \
        is noise; three different families is how an intrusion reads in sequence. The families are: \
        c2 (beaconing, generated domains, threat-intel hits, ML anomalies), exfil (upload spikes), \
        dns (tunnelling), recon (port scans, backdoor ports), transport (cleartext), denial (blocked \
        retries). The timeline in the alert names the exact order. Treat this as the strongest \
        signal eNGF produces: identify the process, then isolate it.
        """
        case .flowDrift: """
        This process's own traffic "metabolism" (flows per hour, the out:in byte ratio, destination
        spread and burstiness) changed shape against the baseline eNGF learned from its first days
        on this Mac. Nothing about the destination was bad; the behaviour was. Processes that change
        habits after an update do this harmlessly; malware that gained a new job does it too. Check
        whether the app updated recently, and what it may have started sending.
        """
        case .dualUse: """
        A tool admins and penetration testers use legitimately ran and talked to the network on your
        Mac: tunnels, remote shells, credential tools. That is not an attack by itself, but nobody
        installs ngrok or mimikatz by accident. If you did not run it: name the process, find what
        launched it, and treat it as an intrusion until proven otherwise.
        """
        case .shadowAI: """
        A process contacted a hosted AI provider (OpenAI, Anthropic, DeepSeek…) that eNGF had not
        seen from that process before. People paste work into chatbots from whatever app is nearest,
        which quietly ships source code, client data or credentials off the machine. Not malware;
        a data-hygiene finding. Check what was sent and whether policy allows it.
        """
        case .aiSpike: """
        More than 50 MB went out to AI providers in the last hour. Small prompts are kilobytes; tens
        of megabytes means documents, datasets or code archives. Confirm the uploads are yours;
        an account compromise or an over-eager assistant app both fit.
        """
        case .unattendedEgress: """
        Something uploaded while the Mac sat untouched: no keyboard or mouse for minutes, so no human
        was driving it. The bytes went out on their own schedule. That fits sync jobs and backup
        daemons, but it also fits exfiltration, which prefers exactly these quiet hours. Compare the
        volume with what this process normally moves when you are asleep.
        """
        case .custom: """
        Your own alert rule matched: you defined this condition (fields like process, host, port,
        size) and eNGF found traffic fitting it. First rule in list order wins, so a connection
        raises at most one custom alert. If the rule fires too often, widen or disable it in the
        Custom rules section.
        """
        case .connectionBurst: """
        One destination received an unusual number of connections from this Mac inside a short
        window. Scan-like behaviour and runaway update loops both look like this; the difference
        is usually the app that made the calls. Check which process is bursting before blocking
        anything: the auto-block, when enabled, is temporary on purpose.
        """
        case .bruteForce: """
        Repeated connection attempts against well-known credential ports (SSH, RDP, SQL, SMB and
        friends) in a short window. From the outside this is someone guessing passwords at your
        Mac or your services; from inside it can also be a misconfigured retry loop on your own
        machine. Either way the source deserves a look in Monitor.
        """
        case .exfiltrationBurst: """
        An unusually large amount of data left the Mac towards one destination in a short window.
        Backups, video uploads and large syncs do this legitimately: the alert exists so the
        destination and the app are recognised by you, not assumed. If it is not yours, block it
        from the alert and check what the app was doing.
        """
        case .canaryTampered: """
        A decoy file eNGF placed in your folders was changed, renamed or deleted. Nobody opens \
        these files on purpose, and ransomware rewrites every document it reaches, so this is the \
        earliest warning eNGF can give. If you did not touch the file yourself, disconnect the Mac \
        from the network, stop unknown apps, and check whether real documents still open. If it was \
        you, reset the canaries in Settings.
        """
        case .honeyPortProbe: """
        Something sent a packet to eNGF's decoy port, a listener no legitimate program uses. \
        Local port sweeps by malware or by a tool someone installed reach it; normal apps never do. \
        Run a scan of the processes you do not recognise, and check what was running at the time.
        """
        case .arpSpoof: """
        A device on your network answered for an address with a different hardware (MAC) address \
        than before. When that address is your router, another machine may be placing itself \
        between you and the internet to read or alter traffic (ARP spoofing). A replaced router or \
        a device that changed its private Wi-Fi address explains it too. Use encrypted connections \
        and a VPN until you know which it is.
        """
        case .protocolMismatch: """
        A connection carries a different protocol than its server port is for, such as SSH or plain \
        text on port 443, which is meant for encrypted web traffic. Tunnels and remote access tools do \
        this to pass firewalls that only allow web ports; so does malware that hides its channel. Some \
        VPN and proxy services do it honestly. If the program has no reason to, deny it this server.
        """
        case .idsMatch: """
        A detection rule matched the first bytes of a connection. eNGF reads only cleartext and the \
        TLS handshake, on this Mac, and never decrypts. The rule's message says what it looks for: a \
        password sent unencrypted, a tool, a protocol that should not leave the Mac. Check the program \
        and the server; choose Drop for the rule in Settings, Protection, Inspection to stop such \
        connections while intrusion prevention is on.
        """
        case .weakTls: """
        A server agreed on TLS that no longer protects the connection: SSL 3.0, TLS 1.0 or 1.1, or a \
        cipher suite that encrypts nothing, is export grade or uses RC4. Someone on the path may read or \
        change what is sent. eNGF reads only the server's cleartext handshake and never decrypts. Old \
        devices on the local network often do this; a public service should not. Turn on Block connections \
        that negotiate weak TLS in Settings, Protection, Inspection to end such connections.
        """
        case .appDoH: """
        A program that is not a browser looked up names at a public DNS over HTTPS service. Those lookups \
        look like ordinary web traffic and pass every DNS filter, including eNGF's DNS protection. Some apps \
        do this honestly; malware does it to fetch commands or the addresses of its servers. If the program \
        has no reason to, deny it this server with a rule.
        """
        case .sinkholedName: """
        A program connected to the sinkhole address after DNS Protection answered a name it blocks with it. \
        The program asked for that name and tried to reach it: an app that shows ads or tracks, or malware \
        whose server is on a threat list. Check whether the program should talk to this name. If not, deny \
        it with a rule or remove the program.
        """
        case .dnsLookupVolume: """
        One program made far more TXT lookups than it normally does, or looked up many different names under \
        one domain. Malware can fetch data through DNS in pieces this way, one lookup per piece. Mail and \
        security software also ask for TXT records in bulk, so compare with what the program is for. If it \
        has no reason to, find out what it is and deny it network access with a rule.
        """
        case .directDNS: """
        A program sent its own DNS query straight to a server instead of asking macOS, which uses the \
        servers of your network or the ones you chose. That steps around DNS filtering. Diagnostic tools \
        such as dig and nslookup do it when you ask them to; malware does it to fetch commands from a \
        server of its own, often as a TXT record of a well known name. If you did not run such a tool, \
        find out what the program is, and block the server.
        """
        case .dnsCommand: """
        A DNS server answered a TXT lookup with text that runs a program (a shell, PowerShell or a \
        download piped into one). Honest TXT records hold mail and verification settings, never commands. \
        Malware uses this to fetch its next step through DNS, often for a well known name and from a \
        server of its own. eNGF gave the program an empty answer. Find out what the program is and why \
        it asked; block the server, and remove the program if you did not start it.
        """
        case .wifiTwin: """
        A Wi-Fi network with the name you trust is now served by a different access point than \
        the one eNGF first saw. Mesh systems and extenders do this honestly; an "evil twin" that \
        copies a network name to intercept traffic does it too. If you have a single router, \
        forget the network and reconnect only when you can verify it.
        """
        case .dataUse: """
        An application you set a daily data limit for has used most of it, or all of it. The count is sent plus \
        received since midnight, from eNGF's own traffic history. At the limit eNGF blocks the application's new \
        connections until midnight; connections already open go on. You can lift the limit for today in the \
        application's inspector, or change it there.
        """
        case .connectionRate: """
        One program opened far more new connections than the limit you set in Settings, Protection. Busy \
        downloaders, crawlers, backup tools and software that retries in a loop do this honestly; so does \
        malware that spreads or floods. If the setting is Block, the program's new connections are denied \
        for the time you chose, by a temporary rule you can delete in Rules. Check what the program was doing.
        """
        case .outboundScan: """
        One program on this Mac tried many ports of one host, or one port on many hosts of the same \
        network, in a short time. Network scanners and discovery tools do this when you run them; anything \
        else doing it is looking for services to attack. eNGF only sees connections, not packets, so a quiet \
        or slow scan can go unseen. Find out what the program is and whether you started it.
        """
        case .mcpServer: """
        An MCP server entry in the settings of an AI tool is new, or its command, arguments, address, environment \
        variable names or the program it starts changed since eNGF last looked. An MCP server runs with your \
        rights and is trusted by the agent, so a server you did not add, or one that was swapped, is a way into your \
        files and accounts. Updates of the tool, of node or of a package do this honestly. Check the file the \
        entry is in, and what the server connects to under Local Services, MCP Servers. eNGF never reads the values \
        of environment variables.
        """
        case .selfIntegrity: """
        At launch eNGF checked its own code signature and that of its filter extension, and compared the \
        version of the extension that runs with its own. One of the checks failed. A damaged download, a \
        half finished update and a modified copy of the app all look like this, and only the last is an \
        attack. Do not trust this copy of eNGF until it is clear which: quit it, move it to the Trash and \
        install it again from the official release.
        """
        case .changedWhileClosed: """
        The rules, settings or lists eNGF found when it started are not the ones it left when it last quit, so \
        something changed its saved setup while it was not running. Restoring a backup in another way, or copying \
        the database from another Mac, does this honestly; so does a program that wants to let itself through. If \
        you did not make the change, choose Roll Back to put back the setup saved at quit; Acknowledge keeps the \
        setup as it is now. A program that can edit eNGF's files may also be able to delete the record kept in the \
        Keychain; then nothing is compared and the audit log says so.
        """
        case .volumeDeviation: """
        This app moved far more data in one minute than it normally does. The baseline is learned
        on this machine, from this app's own per-minute history (not from anyone else's numbers),
        so it adapts to what the app usually does. Backups, syncs and video calls look like this
        sometimes; an app uploading heavily on a schedule it has never had before does not. Check
        what the app was doing and which destination it reached; if it repeats while the machine
        sits idle, treat it seriously.
        """
        }
    }
}

public struct SecurityAlert: Sendable, Codable, Hashable, Identifiable {
    public var id: String
    public var kind: SecurityAlertKind
    public var severity: AlertSeverity
    public var message: String
    public var entity: String
    public var appNames: [String]
    public var occurredAt: Date

    public init(kind: SecurityAlertKind, severity: AlertSeverity, message: String, entity: String, appNames: [String], occurredAt: Date) {
        self.id = "\(kind.rawValue)|\(entity)"
        self.kind = kind; self.severity = severity; self.message = message
        self.entity = entity; self.appNames = appNames; self.occurredAt = occurredAt
    }

    public func matches(_ needle: String) -> Bool {
        let needle = needle.trimmingCharacters(in: .whitespaces)
        guard !needle.isEmpty else { return true }
        return ([entity, message, kind.title] + appNames).contains { $0.localizedCaseInsensitiveContains(needle) }
    }

    public static func uniqued(_ alerts: [SecurityAlert]) -> [SecurityAlert] {
        var order: [String] = []
        var byID: [String: SecurityAlert] = [:]
        for alert in alerts {
            guard let existing = byID[alert.id] else {
                order.append(alert.id)
                byID[alert.id] = alert
                continue
            }
            var winner = (alert.severity, alert.occurredAt) > (existing.severity, existing.occurredAt) ? alert : existing
            winner.appNames = Array(Set(existing.appNames + alert.appNames)).sorted()
            byID[alert.id] = winner
        }
        return order.compactMap { byID[$0] }
    }
}


public enum SecurityAlertEngine {
    public static let suspiciousPorts: [UInt16: String] = [
        4444: "Metasploit shell", 4445: "Metasploit shell", 1337: "Hacker port", 31337: "Back Orifice",
        6666: "IRC botnet", 6667: "IRC botnet", 1080: "SOCKS proxy", 9001: "Tor relay", 9050: "Tor SOCKS",
    ]
    public static let cleartextPorts: [UInt16: String] = [
        21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP",
    ]
    public static let watchlistCountries: Set<String> = ["RU", "KP", "IR", "BY", "CU", "SY", "AF", "MM", "VE", "NI"]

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

    static func isBenignInfrastructure(_ endpoint: Endpoint) -> Bool {
        if let host = endpoint.host?.lowercased() {
            for suffix in benignInfraSuffixes where host == suffix || host.hasSuffix("." + suffix) { return true }
        }
        return benignInfraIPPrefixes.contains { endpoint.ip.hasPrefix($0) }
    }

    static let threatCriticalConfidence = 75
    static let threatWeakConfidence = 50

    static func threatSeverity(_ verdict: ThreatIntelVerdict, conns: [Connection]) -> (AlertSeverity, String) {
        let shared = conns.contains { c in
            c.endpoint.host != nil ? SharedInfrastructure.isShared(verdict: verdict, endpoint: c.endpoint)
                                   : SharedInfrastructure.isSharedAddress(c.endpoint.ip)
        }
        if shared { return (.info, " (shared address, reports likely concern another site)") }
        if verdict.status == .suspicious && verdict.score < threatWeakConfidence { return (.info, " (weak verdict)") }
        if verdict.status == .malicious && verdict.score >= threatCriticalConfidence { return (.critical, "") }
        return (.warning, "")
    }

    static func beaconExplanation(_ c: Connection, rules: [String: Rule]) -> String? {
        if isBenignInfrastructure(c.endpoint) { return "known service" }
        if AlertCalibration.isKnownService(c.endpoint) { return "known service" }
        if AlertCalibration.isAIAgentToItsProvider(c) { return "AI agent to its own provider" }
        if AlertCalibration.isAllowedByNamedRule(c, rules: rules) { return "allowed by a rule for this program and host" }
        return nil
    }

    public static func evaluate(connections: [Connection],
                                threatVerdicts: [String: ThreatIntelVerdict] = [:],
                                ignoredKinds: Set<SecurityAlertKind> = [],
                                ignoredHosts: Set<String> = [],
                                rules: [Rule] = [],
                                now: Date = Date()) -> [SecurityAlert] {
        let connections = connections.filter { !AlertCalibration.isOwnTraffic($0) }
        let rulesByID = AlertCalibration.rulesIndex(rules)
        var alerts: [SecurityAlert] = []
        func isLocal(_ c: Connection) -> Bool {
            c.endpoint.geo?.isLocal == true || c.endpoint.onLocalSubnet == true || IPAddress(c.endpoint.ip)?.isLocalNetwork == true
        }
        func remote(_ c: Connection) -> Bool { c.direction == .outgoing && !isLocal(c) && !c.endpoint.ip.isEmpty }

        struct HostFacts { var conns: [Connection] = []; var last = Date.distantPast; var first = Date.distantFuture }
        var byHost: [String: HostFacts] = [:]
        for c in connections where remote(c) {
            var f = byHost[c.endpoint.displayHost] ?? HostFacts()
            f.conns.append(c); f.last = max(f.last, c.lastSeen); f.first = min(f.first, c.firstSeen)
            byHost[c.endpoint.displayHost] = f
        }

        func apps(_ conns: [Connection]) -> [String] { Array(Set(conns.map(\.app.name))).sorted() }
        func label(_ host: String) -> String { host }

        func add(_ kind: SecurityAlertKind, _ severity: AlertSeverity, _ message: String, _ entity: String,
                 _ conns: [Connection], _ at: Date) {
            guard !ignoredKinds.contains(kind), !ignoredHosts.contains(entity) else { return }
            alerts.append(SecurityAlert(kind: kind, severity: severity, message: message, entity: entity, appNames: apps(conns), occurredAt: at))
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
                let sharedAddressOnly = denied.allSatisfy(AlertCalibration.isBlockedOnlyAsSharedAddress)
                add(.repeatedBlock, sharedAddressOnly ? .info : .warning,
                    "Blocked destination still retried: \(label(host)) (\(deniedCount) attempts)"
                        + (sharedAddressOnly ? ", a blocklist entry for a shared CDN address" : ""), host, denied, facts.last)
            }
        }

        var byAppPorts: [String: Set<UInt16>] = [:]
        var byAppTime: [String: Date] = [:]
        for c in connections where remote(c) && !resolverPorts.contains(c.endpoint.port)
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

        for c in connections where remote(c) && c.bytesSent >= uploadThresholdBytes {
            let host = c.endpoint.displayHost
            let why = AlertCalibration.expectedUpload(c)
            add(.uploadSpike, why == nil ? .warning : .info,
                "Upload spike: \(c.app.name) sent \(c.bytesSent / 1_048_576) MB to \(label(host))" + (why.map { " (\($0))" } ?? ""),
                host, [c], c.lastSeen)
        }

        for (host, facts) in byHost {
            guard !host.contains(":"), let report = DGADetector.score(host: host) else { continue }
            add(.dga, .warning, "Generated domain: \(label(host)) (\(report.reasons.prefix(2).joined(separator: ", ")))",
                host, facts.conns, facts.last)
        }

        var vectors: [[Double]] = []
        var vectorHosts: [String] = []
        var vectorGeoFloors: [Bool] = []
        for c in connections where remote(c) && !c.isDenied {
            vectors.append(FlowFeatures.extract(from: c).vector)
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
