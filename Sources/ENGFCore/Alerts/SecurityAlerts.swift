import Foundation


public enum AlertSeverity: String, Sendable, Codable, Hashable, CaseIterable, Comparable {
    case info, warning, critical
    public var title: String { switch self { case .info: tr("Info"); case .warning: tr("Warning"); case .critical: tr("Critical") } }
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
    case industrialProtocol
    case newListeningPort
    case unusualUpload
    case connectionRate, outboundScan
    case selfIntegrity
    case mcpServer
    case changedWhileClosed
    case launchItem, remoteLogin, malwareFound, gatekeeperOverridden, signatureInvalidated, permissionGranted, profileAdded, ownFilesTouched
    case secretRead, secretReadThenConnected
    case autostartChanged
    case tellingLaunch
    case filesEncrypted
    case launchStopped
    case launchAsked
    case launchRuleAdded
    case packageRegistryDirect
    case newCountry

    public var title: String { shown(storedTitle) }

    public var storedTitle: String {
        switch self {
        case .newHost: stored("New Host"); case .beacon: stored("Beaconing"); case .suspiciousPort: stored("Suspicious Port")
        case .portScan: stored("Port Scan"); case .uploadSpike: stored("Upload Spike"); case .cleartext: stored("Cleartext")
        case .watchlistHit: stored("Watchlist Country"); case .threatHit: stored("Threat Intel"); case .dnsTunnel: stored("DNS Tunnel")
        case .repeatedBlock: stored("Repeated Block"); case .dga: stored("Generated Domain"); case .mlAnomaly: stored("ML Anomaly")
        case .killchain: stored("Kill Chain")
        case .flowDrift: stored("Flow Drift"); case .dualUse: stored("Dual-Use Tool"); case .shadowAI: stored("Shadow AI")
        case .aiSpike: stored("AI Upload Spike"); case .unattendedEgress: stored("Unattended Egress")
        case .custom: stored("Custom Rule")
        case .connectionBurst: stored("Connection Burst")
        case .bruteForce: stored("Credential-Guessing Flood")
        case .exfiltrationBurst: stored("Exfiltration Burst")
        case .canaryTampered: stored("Canary File Tampered")
        case .honeyPortProbe: stored("Honeyport Probe")
        case .arpSpoof: stored("ARP Spoofing")
        case .wifiTwin: stored("Wi-Fi Twin")
        case .dnsCommand: stored("Command in DNS Answer")
        case .directDNS: stored("Direct DNS Query")
        case .appDoH: stored("DNS over HTTPS by an App")
        case .dnsLookupVolume: stored("Unusual DNS Lookups")
        case .sinkholedName: stored("Connection to a Sinkholed Name")
        case .protocolMismatch: stored("Protocol Does Not Match Port")
        case .idsMatch: stored("Intrusion Detection Rule")
        case .weakTls: stored("Weak TLS Negotiated")
        case .volumeDeviation: stored("Volume deviation")
        case .dataUse: stored("Data use")
        case .unusualUpload: stored("Unusual Upload")
        case .newListeningPort: stored("New Listening Port")
        case .industrialProtocol: stored("Industrial Protocol")
        case .connectionRate: stored("Connection Rate")
        case .outboundScan: stored("Scan From This Mac")
        case .selfIntegrity: stored("eNGF Integrity")
        case .mcpServer: stored("MCP Server Change")
        case .changedWhileClosed: stored("Changed While eNGF Was Closed")
        case .launchItem: stored("New Launch Item")
        case .remoteLogin: stored("Remote Login")
        case .malwareFound: stored("Malware Found by XProtect")
        case .gatekeeperOverridden: stored("Gatekeeper Overridden")
        case .signatureInvalidated: stored("Signature No Longer Valid")
        case .permissionGranted: stored("Permission Given")
        case .profileAdded: stored("Configuration Profile Added")
        case .ownFilesTouched: stored("Change to eNGF's Files")
        case .secretRead: stored("Passwords or Keys Read")
        case .secretReadThenConnected: stored("Secrets Read, Then Connected")
        case .autostartChanged: stored("Startup File Changed")
        case .tellingLaunch: stored("Suspicious Use of a macOS Tool")
        case .filesEncrypted: stored("Files Encrypted Quickly")
        case .launchStopped: stored("Program Not Opened")
        case .launchAsked: stored("Downloaded Program Stopped")
        case .launchRuleAdded: stored("Program Stopped From Opening")
        case .packageRegistryDirect: stored("Package Manager Past hood")
        case .newCountry: stored("New Country")
        }
    }

    public var entityIsHost: Bool { Self.facts[self]?.isAboutHost ?? false }

    public var suggestedAction: AIRecommendation { Self.facts[self]?.advice ?? .none }

    public var builtInExplanation: String {
        switch self {
        case .newHost: tr("""
        First contact. Your Mac talked to this destination for the first time in the recent window. \
        Almost every app meets new servers sometimes, so this is context, not an accusation; \
        read it together with the app that made the call. If the app or destination surprises you, \
        open the connection in Monitor and inspect ports and volumes.
        """)
        case .beacon: tr("""
        Regularity, not volume. The connections to this destination repeat with an unusually steady \
        interval: malware "calls home" on a timer, so a clockwork pattern is suspicious even when \
        each flow is small. Legitimate push channels and update checkers beacon too; check whether \
        the sending app should be doing this, and ignore the host once confirmed.
        """)
        case .suspiciousPort: tr("""
        A port historically tied to backdoors, shells or botnets was used. The service name is a \
        hint from old incident reports, not proof: some apps legitimately use these ports. Correlate \
        with the process and destination; block the IP if the app has no reason to be there.
        """)
        case .portScan: tr("""
        One app reached many distinct ports on a single host in a short burst: the fingerprint of \
        probing what is listening. Admin tools and dev servers do this legitimately; nothing \
        ordinary should sweep ports on an internet host.
        """)
        case .uploadSpike: tr("""
        One connection pushed an unusually large amount of data outward. Backups, sync clients, \
        video uploads and updates trigger this honestly; the same shape is also how exfiltration \
        looks. Check the app and destination: a spike from an app that never uploads is the one \
        to act on.
        """)
        case .cleartext: tr("""
        Traffic that is unencrypted by design (FTP, Telnet, plain HTTP and similar). Anyone on the \
        same network can read it. Modern apps avoid this; move to the encrypted variant (SFTP, SSH, \
        HTTPS) wherever possible.
        """)
        case .watchlistHit: tr("""
        The destination resolved to a country on your watchlist. Geography alone is weak evidence \
        (CDNs host content worldwide), but combined with other signals it matters. Confirm who owns \
        the IP and whether the app has a reason to be there.
        """)
        case .threatHit: tr("""
        An opt-in threat-intelligence provider flagged this address. Reputation feeds make mistakes \
        (shared hosting, recycled IPs), so weigh the provider's detail line; a malicious verdict on \
        an address your important app talks to deserves a quick manual look before blocking.
        """)
        case .dnsTunnel: tr("""
        DNS names this host queried are abnormally long or densely labelled. Tunnelled data hides in \
        DNS because resolvers are rarely blocked. Some analytics and CDN schemes use long labels \
        honestly; compare query volume with what the app normally sends.
        """)
        case .repeatedBlock: tr("""
        A destination you block keeps retrying. Something has a schedule: a persistent app, a \
        launcher relaunching it, or malware calling home. Find the process in Monitor's history; if \
        it is unknown, inspect the app before deciding between block-harder or uninstall.
        """)
        case .dga: tr("""
        The domain name looks machine-generated: high character entropy and an unnatural letter \
        shape, like the throwaway domains malware derives from an algorithm. Real brands are words; \
        DGAs are noise. Block the destination unless you recognise the exact domain.
        """)
        case .mlAnomaly: tr("""
        This flow is unlike this machine's own recent traffic. An isolation forest (unsupervised \
        model, trained only on your recorded flows, nothing leaves the Mac) scored it as an outlier \
        on port, volume, connection count and interval. Outlier ≠ malicious: new software changes \
        the baseline. Look for a second signal on the same app before acting.
        """)
        case .killchain: tr("""
        Several independent detectors fired on the same process inside 15 minutes. One weak signal \
        is noise; three different families is how an intrusion reads in sequence. The families are: \
        c2 (beaconing, generated domains, threat-intel hits, ML anomalies), exfil (upload spikes), \
        dns (tunnelling), recon (port scans, backdoor ports), transport (cleartext), denial (blocked \
        retries). The timeline in the alert names the exact order. Treat this as the strongest \
        signal eNGF produces: identify the process, then isolate it.
        """)
        case .flowDrift: tr("""
        This process's own traffic "metabolism" (flows per hour, the out:in byte ratio, destination
        spread and burstiness) changed shape against the baseline eNGF learned from its first days
        on this Mac. Nothing about the destination was bad; the behaviour was. Processes that change
        habits after an update do this harmlessly; malware that gained a new job does it too. Check
        whether the app updated recently, and what it may have started sending.
        """)
        case .dualUse: tr("""
        A tool admins and penetration testers use legitimately ran and talked to the network on your
        Mac: tunnels, remote shells, credential tools. That is not an attack by itself, but nobody
        installs ngrok or mimikatz by accident. If you did not run it: name the process, find what
        launched it, and treat it as an intrusion until proven otherwise.
        """)
        case .shadowAI: tr("""
        A process contacted a hosted AI provider (OpenAI, Anthropic, DeepSeek…) that eNGF had not
        seen from that process before. People paste work into chatbots from whatever app is nearest,
        which quietly ships source code, client data or credentials off the machine. Not malware;
        a data-hygiene finding. Check what was sent and whether policy allows it.
        """)
        case .aiSpike: tr("""
        More than 50 MB went out to AI providers in the last hour. Small prompts are kilobytes; tens
        of megabytes means documents, datasets or code archives. Confirm the uploads are yours;
        an account compromise or an over-eager assistant app both fit.
        """)
        case .unattendedEgress: tr("""
        Something uploaded while the Mac sat untouched: no keyboard or mouse for minutes, so no human
        was driving it. The bytes went out on their own schedule. That fits sync jobs and backup
        daemons, but it also fits exfiltration, which prefers exactly these quiet hours. Compare the
        volume with what this process normally moves when you are asleep.
        """)
        case .custom: tr("""
        Your own alert rule matched: you defined this condition (fields like process, host, port,
        size) and eNGF found traffic fitting it. First rule in list order wins, so a connection
        raises at most one custom alert. If the rule fires too often, narrow or disable it in the
        Custom rules section.
        """)
        case .connectionBurst: tr("""
        One destination received an unusual number of connections from this Mac inside a short
        window. Scan-like behaviour and runaway update loops both look like this; the difference
        is usually the app that made the calls. Check which process is bursting before blocking
        anything: the auto-block, when enabled, is temporary on purpose.
        """)
        case .bruteForce: tr("""
        Repeated connection attempts against well-known credential ports (SSH, RDP, SQL, SMB and
        friends) in a short window. From the outside this is someone guessing passwords at your
        Mac or your services; from inside it can also be a misconfigured retry loop on your own
        machine. Either way the source deserves a look in Monitor.
        """)
        case .exfiltrationBurst: tr("""
        An unusually large amount of data left the Mac towards one destination in a short window.
        Backups, video uploads and large syncs do this legitimately: the alert exists so the
        destination and the app are recognised by you, not assumed. If it is not yours, block it
        from the alert and check what the app was doing.
        """)
        case .canaryTampered: tr("""
        A decoy file eNGF placed in your folders was changed, renamed or deleted. Nobody opens \
        these files on purpose, and ransomware rewrites every document it reaches, so this is the \
        earliest warning eNGF can give. If you did not touch the file yourself, disconnect the Mac \
        from the network, stop unknown apps, and check whether real documents still open. If it was \
        you, reset the canaries in Settings.
        """)
        case .honeyPortProbe: tr("""
        Something sent a packet to eNGF's decoy port, a listener no legitimate program uses. \
        Local port sweeps by malware or by a tool someone installed reach it; normal apps never do. \
        Run a scan of the processes you do not recognise, and check what was running at the time.
        """)
        case .arpSpoof: tr("""
        A device on your network answered for an address with a different hardware (MAC) address \
        than before. When that address is your router, another machine may be placing itself \
        between you and the internet to read or alter traffic (ARP spoofing). A replaced router or \
        a device that changed its private Wi-Fi address explains it too. Use encrypted connections \
        and a VPN until you know which it is.
        """)
        case .protocolMismatch: tr("""
        A connection carries a different protocol than its server port is for, such as SSH or plain \
        text on port 443, which is meant for encrypted web traffic. Tunnels and remote access tools do \
        this to pass firewalls that only allow web ports; so does malware that hides its channel. Some \
        VPN and proxy services do it honestly. If the program has no reason to, deny it this server.
        """)
        case .idsMatch: tr("""
        A detection rule matched the first bytes of a connection. eNGF reads only cleartext and the \
        TLS handshake, on this Mac, and never decrypts. The rule's message says what it looks for: a \
        password sent unencrypted, a tool, a protocol that should not leave the Mac. Check the program \
        and the server; choose Drop for the rule in Settings, Protection, Inspection to stop such \
        connections while intrusion prevention is on.
        """)
        case .weakTls: tr("""
        A server agreed on TLS that no longer protects the connection: SSL 3.0, TLS 1.0 or 1.1, or a \
        cipher suite that encrypts nothing, is export grade or uses RC4. Someone on the path may read or \
        change what is sent. eNGF reads only the server's cleartext handshake and never decrypts. Old \
        devices on the local network often do this; a public service should not. Turn on Block connections \
        that negotiate weak TLS in Settings, Protection, Inspection to end such connections.
        """)
        case .newCountry: tr("""
        A program connected to a country it had not connected to before, after eNGF had watched it for a week and on \
        several days. A new server of the same company, an update or a trip abroad do this honestly; so does a \
        program that was taken over. Look at the server's name and owner. If the program has no business there, \
        block that country for it with a rule. Browsers, content delivery networks and programs that connect \
        all over the world are left out, and the country comes from an offline database that can be wrong.
        """)
        case .packageRegistryDirect: tr("""
        A package manager reached its registry directly although Atomdrift's hood is installed, so hood did not \
        check what it downloaded. hood works through links early in PATH: a full path, an application that does \
        not read your shell's profile, or a changed PATH goes around it. Run the command through hood (hood npm \
        install), or use the Package Managers profile to keep package managers and their install scripts to their \
        registries. This is information: hood itself lets some commands, such as cargo build, through without it.
        """)
        case .appDoH: tr("""
        A program that is not a browser looked up names at a public DNS over HTTPS service. Those lookups \
        look like ordinary web traffic and pass every DNS filter, including eNGF's DNS protection. Some apps \
        do this honestly; malware does it to fetch commands or the addresses of its servers. If the program \
        has no reason to, deny it this server with a rule. A browser with its own secure DNS setting is shown \
        as information while DNS Protection is on: its lookups pass eNGF's blocklists. Turn the setting off in \
        the browser to have them filtered.
        """)
        case .sinkholedName: tr("""
        A program connected to the sinkhole address after DNS Protection answered a name it blocks with it. \
        The program asked for that name and tried to reach it: an app that shows ads or tracks, or malware \
        whose server is on a threat list. Check whether the program should talk to this name. If not, deny \
        it with a rule or remove the program.
        """)
        case .dnsLookupVolume: tr("""
        One program made far more TXT lookups than it normally does, or looked up many different names under \
        one domain. Malware can fetch data through DNS in pieces this way, one lookup per piece. Mail and \
        security software also ask for TXT records in bulk, so compare with what the program is for. If it \
        has no reason to, find out what it is and deny it network access with a rule.
        """)
        case .directDNS: tr("""
        A program sent its own DNS query straight to a server instead of asking macOS, which uses the \
        servers of your network or the ones you chose. That steps around DNS filtering. Diagnostic tools \
        such as dig and nslookup do it when you ask them to; malware does it to fetch commands from a \
        server of its own, often as a TXT record of a well known name. If you did not run such a tool, \
        find out what the program is, and block the server.
        """)
        case .dnsCommand: tr("""
        A DNS server answered a TXT lookup with text that runs a program (a shell, PowerShell or a \
        download piped into one). Honest TXT records hold mail and verification settings, never commands. \
        Malware uses this to fetch its next step through DNS, often for a well known name and from a \
        server of its own. eNGF gave the program an empty answer. Find out what the program is and why \
        it asked; block the server, and remove the program if you did not start it.
        """)
        case .wifiTwin: tr("""
        A Wi-Fi network with the name you trust is now served by a different access point than \
        the one eNGF first saw. Mesh systems and extenders do this honestly; an "evil twin" that \
        copies a network name to intercept traffic does it too. If you have a single router, \
        forget the network and reconnect only when you can verify it.
        """)
        case .industrialProtocol: tr("""
        This program talked to a device in a protocol of industrial controllers (S7comm, Modbus or OPC UA), for the first \
        time on this Mac. Engineering tools, visualisation and some home automation do this. These protocols often have no \
        password: whoever reaches a controller can read it and often change it. eNGF only tells you and blocks nothing. If \
        you do not know why this program talks to a controller, stop it and tell the people who look after the machine.
        """)
        case .newListeningPort: tr("""
        This program started to wait for connections that other devices on your network can make, on a port it did not \
        use before. Sharing, a game, a media server or a development server does this when you turn it on; a program that \
        lets someone in from outside does it too. Local Services shows what listens now and can block incoming connections \
        to it. If you did not start it, block them and find out what the program is.
        """)
        case .unusualUpload: tr("""
        This application sent far more in one day than it usually does: ten times its usual day and twice its highest day of \
        the last two months, at least 100 MB. The first backup, a new folder to sync or a large file to send looks like \
        this; so does data that leaves slowly, a little at a time. Look in Traffic at when it was sent and in the Network \
        Monitor at where it went. System services such as nsurlsessiond send for other applications, for example for iCloud. \
        If nothing you did explains it, block the application until you know.
        """)
        case .dataUse: tr("""
        An application you set a daily data limit for has used most of it, or all of it. The count is sent plus \
        received since midnight, from eNGF's own traffic history. At the limit eNGF blocks the application's new \
        connections until midnight; connections already open go on. You can lift the limit for today in the \
        application's inspector, or change it there.
        """)
        case .connectionRate: tr("""
        One program opened far more new connections than the limit you set in Settings, Protection. Busy \
        downloaders, crawlers, backup tools and software that retries in a loop do this honestly; so does \
        malware that spreads or floods. If the setting is Block, the program's new connections are denied \
        for the time you chose, by a temporary rule you can delete in Rules. Check what the program was doing.
        """)
        case .outboundScan: tr("""
        One program on this Mac tried many ports of one host, or one port on many hosts of the same \
        network, in a short time. Network scanners and discovery tools do this when you run them; anything \
        else doing it is looking for services to attack. eNGF only sees connections, not packets, so a quiet \
        or slow scan can go unseen. Find out what the program is and whether you started it.
        """)
        case .mcpServer: tr("""
        An MCP server entry in the settings of an AI tool is new, or its command, arguments, address, environment \
        variable names or the program it starts changed since eNGF last looked. An MCP server runs with your \
        rights and is trusted by the agent, so a server you did not add, or one that was swapped, is a way into your \
        files and accounts. Updates of the tool, of node or of a package do this honestly. Check the file the \
        entry is in, and what the server connects to under Local Services, MCP Servers. A key written in \
        the entry is only named by its place: eNGF never keeps or shows the values of environment variables.
        """)
        case .selfIntegrity: tr("""
        At launch eNGF checked its own code signature and that of its filter extension, and compared the \
        version of the extension that runs with its own. One of the checks failed. A damaged download, a \
        half finished update and a modified copy of the app all look like this, and only the last is an \
        attack. Do not trust this copy of eNGF until it is clear which: quit it, move it to the Trash and \
        install it again from the official release.
        """)
        case .changedWhileClosed: tr("""
        The rules, settings or lists eNGF found when it started are not the ones it left when it last quit, so \
        something changed its saved setup while it was not running. Restoring a backup in another way, or copying \
        the database from another Mac, does this honestly; so does a program that wants to let itself through. If \
        you did not make the change, choose Roll Back to put back the setup saved at quit; Acknowledge keeps the \
        setup as it is now. A program that can edit eNGF's files may also be able to delete the record kept in the \
        Keychain; then nothing is compared and the audit log says so.
        """)
        case .launchItem: tr("""
        A program was registered to start by itself: at login, at startup or in the background. Updaters, sync \
        clients and menu bar tools do this honestly, and so does almost every piece of malware that wants to survive a \
        restart. Check that you know the program and who added it; System Settings, General, Login Items and \
        Extensions turns it off. An item that sets DYLD_INSERT_LIBRARIES loads extra code into the program it starts, \
        which honest software rarely needs. Its connections are in the same incident.
        """)
        case .remoteLogin: tr("""
        Someone logged in to this Mac over the network, or tried to, through Remote Login (SSH) or Screen \
        Sharing. From your own devices on the local network this is ordinary. A login from a public address you do \
        not know, or many failed ones from the same address, is not: turn the service off in System Settings, General, \
        Sharing, and change the password. Only Apple's own services are seen.
        """)
        case .malwareFound: tr("""
        XProtect, the scanner built into macOS, recognised known malware. macOS usually removes it by itself, \
        but it may have run before. Look at what the program connected to, block it, and change passwords it could \
        have read. The file named can also be a harmless one that carries a malicious part.
        """)
        case .gatekeeperOverridden: tr("""
        A program macOS had stopped, because it is not signed or not checked by Apple, was opened anyway from \
        System Settings. That is a deliberate step, and instructions to take it are a common way to spread malware. \
        If you did it on a website's advice, be careful with the first connections this program asks for.
        """)
        case .signatureInvalidated: tr("""
        The code of a running program no longer matches what its developer signed. Debuggers, and some older \
        programs that change themselves, cause this; so does code injected into the program. Until it is started again, \
        what the program does is not vouched for by its signature. An update that replaced the files can cause it too.
        """)
        case .permissionGranted: tr("""
        A program was given a permission that lets it see or control what other programs do: Full Disk Access, \
        Accessibility, Screen Recording or Input Monitoring. Usually you just did this yourself. If not, take it back \
        in System Settings, Privacy & Security, and look at where the program connects.
        """)
        case .profileAdded: tr("""
        A configuration profile was installed. A profile can set the DNS server, a proxy, a VPN and trusted \
        certificates, so one you did not mean to install can read or redirect your traffic. Companies and schools \
        use them to manage Macs. Profiles are listed in System Settings, General, Device Management.
        """)
        case .ownFilesTouched: tr("""
        A program other than eNGF tried to change the files that hold its rules and settings, or the app itself. \
        Backup and cleaning tools, or a package manager that updates the app, do this honestly; a program that wants to \
        let itself through does it too. To let a tool you trust do its work, turn off Protect eNGF's files in Settings, \
        Protection, and turn it on again afterwards.
        """)
        case .secretRead: tr("""
        A program read files in which another one keeps passwords, cookies, keys or a signed-in session, or tried to. \
        Programs that steal accounts do this first. Password managers, backup and migration tools, developer tools and \
        a browser importing from another one do it honestly. Allow a program you trust in Settings, Protection, \
        Passwords and Keys. If you do not know the program, change the passwords it could read and sign out everywhere.
        """)
        case .launchAsked: tr("""
        A program or script you downloaded was about to start for the first time. It is not notarized: no developer \
        known to Apple signed it, or it is a script, which nobody checks. eNGF's Endpoint Security extension stopped it \
        before it ran. If you started it yourself and know where it came from, choose Allow to Open and start it again. \
        If you did not start it, or the program that did is unexpected, leave it stopped and delete the file. When eNGF \
        is not running, the extension lets such a launch through and reports it afterwards.
        """)
        case .launchRuleAdded: tr("""
        A rule under Settings, Protection, Programs That May Not Open now stops a program from starting. Adding such a \
        rule needs no administrator password, since it only lets less run, so each new one is shown here. If you did not \
        add it, remove it there (that asks for the password) and look at what else changed in eNGF's settings.
        """)
        case .launchStopped: tr("""
        A program you chose not to open under Settings, Protection, Programs That May Not Open tried to start, and eNGF's \
        Endpoint Security extension stopped it. macOS tells whoever started it that the program could not be opened. If \
        you need it after all, remove its rule there.
        """)
        case .autostartChanged: tr("""
        A program changed a file from which something starts by itself without appearing in Login Items: a shell \
        startup file such as .zshrc, which runs with every new Terminal window, a cron table, which runs commands on a \
        schedule, or the login or logout hook of macOS. Installers of developer tools and your own editor do this \
        honestly; malware does it to come back after a restart. Look at the file and remove lines you did not add. \
        eNGF does not read its contents.
        """)
        case .filesEncrypted: tr("""
        Within half a minute a program replaced several of your files with data that looks encrypted. That is what \
        ransomware does; a program you use to encrypt files, or a backup that keeps an encrypted folder tidy, can look the \
        same. If you do not know the program, end it, do not restart the Mac, disconnect backup disks and network \
        volumes, and look at the folder named here. Files changed before eNGF noticed stay changed: restore them from a \
        backup. If you started it yourself, let it go on, and allow it for good if it does this often.
        """)
        case .tellingLaunch: tr("""
        A program used one of macOS's own tools in a way that malware often does: osascript to ask for a password in a \
        window that only looks like one of macOS, dscl to try whether the password is right, spctl to turn Gatekeeper off, \
        or systemsetup to let others log in over SSH. Installers and tools that manage Macs do some of this too. If you did \
        not start it, do not type your password, quit the program, and check Gatekeeper and Remote Login in System \
        Settings. If you typed the password already, change it. eNGF does not keep what the program passed to the tool.
        """)
        case .secretReadThenConnected: tr("""
        A program read passwords, cookies or keys of another one, and it, or something it started, then connected to a \
        server it had not used before. That is what stealing them looks like. If you do not know the program, do not \
        allow the connection, quit it, change the passwords it could read and sign out of the accounts everywhere.
        """)
        case .volumeDeviation: tr("""
        This app moved far more data in one minute than it normally does. The baseline is learned
        on this machine, from this app's own per-minute history (not from anyone else's numbers),
        so it adapts to what the app usually does. Backups, syncs and video calls look like this
        sometimes; an app uploading heavily on a schedule it has never had before does not. Check
        what the app was doing and which destination it reached; if it repeats while the machine
        sits idle, treat it seriously.
        """)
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
    public var bytes: UInt64?

    public init(kind: SecurityAlertKind, severity: AlertSeverity, message: String, entity: String, appNames: [String], occurredAt: Date,
                bytes: UInt64? = nil) {
        self.id = "\(kind.rawValue)|\(entity)"
        self.kind = kind; self.severity = severity; self.message = message
        self.entity = entity; self.appNames = appNames; self.occurredAt = occurredAt; self.bytes = bytes
    }

    public var blockableHost: String? {
        entity.hasPrefix("app:") || entity.hasPrefix(AppDoH.browserEntityPrefix) ? nil : entity
    }

    public func matches(_ needle: String) -> Bool {
        let needle = needle.trimmingCharacters(in: .whitespaces)
        guard !needle.isEmpty else { return true }
        return ([entity, message, shown(message), kind.title, kind.storedTitle] + appNames).contains { $0.localizedCaseInsensitiveContains(needle) }
    }
}


public enum SecurityAlertEngine {
    public static let suspiciousPorts: [UInt16: String] = [
        4444: stored("Metasploit shell"), 4445: stored("Metasploit shell"), 1337: stored("Hacker port"), 31337: "Back Orifice",
        6666: "IRC botnet", 6667: "IRC botnet", 1080: "SOCKS proxy", 9001: stored("Tor relay"), 9050: "Tor SOCKS",
    ]
    public static let cleartextPorts: [UInt16: String] = [
        21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP",
    ]
    public static let watchlistCountries: Set<String> = ["RU", "KP", "IR", "BY", "CU", "SY", "AF", "MM", "VE", "NI"]


    public static func evaluate(connections: [Connection],
                                threatVerdicts: [String: ThreatIntelVerdict] = [:],
                                uploads: [String: UInt64]? = nil,
                                ignoredKinds: Set<SecurityAlertKind> = [],
                                ignoredHosts: Set<String> = [],
                                rules: [Rule] = [],
                                now: Date = Date()) -> [SecurityAlert] {
        let bad = threatVerdicts.filter { $0.value.isBad }.map { (ip: $0.key, verdict: $0.value) }
        let found = AlertCore.findings(connections: connections, uploads: uploads, badVerdicts: bad, ignoredKinds: ignoredKinds, ignoredHosts: ignoredHosts,
                                       namedRules: AlertCalibration.namedAllowRules(rules), now: now)
        let verdicts = bad.map(\.verdict)
        return found.compactMap { finding in
            message(for: finding, isLately: uploads != nil, verdicts: verdicts).map {
                SecurityAlert(kind: finding.kind, severity: finding.severity, message: $0,
                              entity: finding.kind == .portScan ? "app:\(finding.connection.app.name)" : finding.host, appNames: finding.programs, occurredAt: finding.date,
                              bytes: finding.kind == .uploadSpike ? UInt64(clamping: finding.count) : nil)
            }
        }
    }

    private static func message(for finding: AlertCore.Finding, isLately: Bool, verdicts: [ThreatIntelVerdict]) -> String? {
        let c = finding.connection, host = finding.host, app = c.app.name
        let count = String(finding.count), port = String(c.endpoint.port)
        switch finding.kind {
        case .newHost: return stored("New host contacted: \(host)")
        case .beacon:
            let seconds = String(Int(finding.value)), connections = String(c.connectionCount)
            return finding.reason.map { stored("Beaconing: \(app) → \(host) every ~\(seconds) s (\(connections) connections) (\($0))") }
                ?? stored("Beaconing: \(app) → \(host) every ~\(seconds) s (\(connections) connections)")
        case .suspiciousPort:
            return suspiciousPorts[c.endpoint.port].map { stored("\($0) port \(port): \(app) → \(host)") } ?? stored("Suspicious port \(port): \(app) → \(host)")
        case .cleartext: return stored("Unencrypted \(cleartextPorts[c.endpoint.port] ?? "") connection to \(host) by \(app)")
        case .watchlistHit: return stored("Watchlist hit: \(c.endpoint.geo?.countryCode ?? "") (\(host))")
        case .threatHit:
            guard verdicts.indices.contains(Int(finding.count)) else { return nil }
            let verdict = verdicts[Int(finding.count)], provider = verdict.provider.title, detail = verdict.detail
            switch finding.note {
            case 0: return stored("Threat intel: \(provider) flags \(host): \(detail)")
            case 1: return stored("Threat intel: \(provider) flags \(host): \(detail) (shared address, reports likely concern another site)")
            case 2: return stored("Threat intel: \(provider) flags \(host): \(detail) (weak verdict)")
            default: return nil
            }
        case .dnsTunnel: return stored("Possible DNS tunnel via \(host) (over-long name)")
        case .repeatedBlock:
            return finding.note == 0 ? stored("Blocked destination still retried: \(host) (\(count) attempts)")
                : stored("Blocked destination still retried: \(host) (\(count) attempts), a blocklist entry for a shared CDN address")
        case .portScan: return stored("Port scan: \(app) touched \(count) distinct ports in the last hour")
        case .uploadSpike:
            let size = String(finding.count / 1_048_576)
            return switch (isLately, finding.reason) {
            case (true, let why?): stored("Upload spike: \(app) sent \(size) MB to \(host) within an hour (\(why))")
            case (true, nil): stored("Upload spike: \(app) sent \(size) MB to \(host) within an hour")
            case (false, let why?): stored("Upload spike: \(app) sent \(size) MB to \(host) (\(why))")
            case (false, nil): stored("Upload spike: \(app) sent \(size) MB to \(host)")
            }
        case .dga: return DGADetector.score(host: host).map { stored("Generated domain: \(host) (\($0.reasons.prefix(2).joined(separator: ", ")))") }
        case .mlAnomaly:
            guard FlowFeatures.names.indices.contains(Int(finding.note)) else { return nil }
            let deviation = Double(bitPattern: UInt64(bitPattern: finding.count))
            let score = String(format: "%.2f", finding.value), feature = FlowFeatures.names[Int(finding.note)], distance = String(format: "%.1f", deviation)
            return stored("ML anomaly: flow to \(host) differs from this machine's own pattern (forest score \(score); \(feature) \(distance)σ from the population)")
        default: return nil
        }
    }

    static let mlMinFlows = 40
}
