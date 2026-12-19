import Foundation

public enum MacExposureWeight: Int, Sendable, Hashable, Comparable, Codable {
    case info, low, medium, high

    public static func < (lhs: Self, rhs: Self) -> Bool { lhs.rawValue < rhs.rawValue }
    var raised: Self { Self(rawValue: rawValue + 1) ?? .high }
    var lowered: Self { Self(rawValue: rawValue - 1) ?? .info }
}

public enum MacExposureState: String, Sendable, Hashable, Codable {
    case inOrder, attention, unknown
}

public enum MacReach: Sendable, Hashable, Codable {
    case notListening
    case everyNetwork
    case localNetwork
    case blockedByENGF
    case notConfirmed
}

public enum MacSettingsPane: String, Sendable, Hashable, Codable {
    case sharing, firewall
}

public struct MacExposureItem: Sendable, Hashable, Identifiable, Codable {
    public var id: String
    public var title: String
    public var state: MacExposureState
    public var weight: MacExposureWeight
    public var detail: String
    public var help: String
    public var reach: MacReach?
    public var ports: [UInt16]
    public var pane: MacSettingsPane?

    public var needsAttention: Bool { state == .attention && weight > .info }
}

public struct MacExposurePosture: Sendable, Hashable {
    public var isEnforcing: Bool
    public var deniesIncoming: Bool
    public var onUnknownNetwork: Bool
    public var interface: NetworkInterface

    public init(isEnforcing: Bool, deniesIncoming: Bool, onUnknownNetwork: Bool, interface: NetworkInterface = .wifi) {
        self.isEnforcing = isEnforcing; self.deniesIncoming = deniesIncoming; self.onUnknownNetwork = onUnknownNetwork
        self.interface = interface
    }
}

public enum MacExposureEngine {
    public static let confirmedInboundPorts: Set<UInt16> = []

    static let publicProbeAddress = "203.0.113.10", localProbeAddress = "192.168.0.20"
    static let probeRemotePort: UInt16 = 50_000

    struct Service: Sendable {
        let id: String
        let title: String
        let setting: KeyPath<MacSettings, MacSettingState> & Sendable
        let ports: [UInt16]
        let owners: [String]
        let weight: MacExposureWeight
        let roams: Bool
        let pane: MacSettingsPane?
        let help: String
        var programs: [String] = []
    }

    static let services: [Service] = [
        Service(id: "remoteLogin", title: "Remote Login", setting: \.remoteLogin, ports: [22], owners: [], weight: .high,
                roams: false, pane: .sharing, help: "Lets anyone who knows an account's password log in to this Mac over SSH.",
                programs: ["/usr/libexec/sshd-keygen-wrapper", "/usr/sbin/sshd"]),
        Service(id: "screenSharing", title: "Screen Sharing", setting: \.screenSharing, ports: [5900], owners: [], weight: .high,
                roams: true, pane: .sharing, help: "Lets others see and control this Mac's screen.",
                programs: ["/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"]),
        Service(id: "remoteManagement", title: "Remote Management", setting: \.remoteManagement, ports: [3283], owners: [],
                weight: .high, roams: true, pane: .sharing, help: "Lets Apple Remote Desktop observe, control and change this Mac.",
                programs: ["/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent"]),
        Service(id: "fileSharing", title: "File Sharing", setting: \.fileSharing, ports: [445], owners: [], weight: .high,
                roams: false, pane: .sharing, help: "Shares folders of this Mac over SMB.", programs: ["/usr/sbin/smbd"]),
        Service(id: "remoteAppleEvents", title: "Remote Apple Events", setting: \.remoteAppleEvents, ports: [3031], owners: [],
                weight: .high, roams: false, pane: .sharing, help: "Lets programs on other Macs send Apple events to this one.",
                programs: ["/System/Library/Frameworks/CoreServices.framework/Frameworks/AE.framework/Versions/A/Support/AEServer"]),
        Service(id: "internetSharing", title: "Internet Sharing", setting: \.internetSharing, ports: [], owners: [], weight: .high,
                roams: false, pane: .sharing, help: "Shares this Mac's connection with other devices and routes their traffic."),
        Service(id: "printerSharing", title: "Printer Sharing", setting: \.printerSharing, ports: [631], owners: [], weight: .medium,
                roams: false, pane: .sharing, help: "Lets other computers print to the printers of this Mac."),
        Service(id: "airPlayReceiver", title: "AirPlay Receiver", setting: \.airPlayReceiver, ports: [5000, 7000],
                owners: ["airplay", "controlcenter"], weight: .medium, roams: true, pane: .sharing,
                help: "Lets nearby devices play to this Mac."),
        Service(id: "mediaSharing", title: "Media Sharing", setting: \.mediaSharing, ports: [3689], owners: [], weight: .low,
                roams: true, pane: .sharing, help: "Shares the music and video library with other devices."),
        Service(id: "httpServer", title: "Web server", setting: \.httpServer, ports: [80, 443], owners: ["httpd"], weight: .high,
                roams: false, pane: nil, help: "The Apache web server built into macOS."),
        Service(id: "nfsServer", title: "NFS server", setting: \.nfsExports, ports: [2049], owners: [], weight: .high,
                roams: false, pane: nil, help: "Folders exported over NFS in /etc/exports."),
        Service(id: "airDrop", title: "AirDrop", setting: \.airDrop, ports: [], owners: [], weight: .low,
                roams: true, pane: nil, help: "Lets nearby devices send files to this Mac."),
    ]

    public static func evaluate(settings: MacSettings, sockets: [ListeningSocket], posture: MacExposurePosture,
                                verdict: (ConnectionRequest) -> Verdict?) -> [MacExposureItem] {
        var items = services.map { service in
            serviceItem(service, settings: settings, sockets: sockets, posture: posture, verdict: verdict)
        }
        items += firewallItems(settings, posture: posture)
        items += dependentItems(settings, services: items)
        return items
    }


    static func serviceItem(_ service: Service, settings: MacSettings, sockets: [ListeningSocket], posture: MacExposurePosture,
                            verdict: (ConnectionRequest) -> Verdict?) -> MacExposureItem {
        let state = settings[keyPath: service.setting]
        let open = sockets.filter { socket in
            !socket.isLoopback && service.ports.contains(socket.port)
                && (service.owners.isEmpty || service.owners.contains { socket.app.name.lowercased().contains($0) })
        }
        var item = MacExposureItem(id: service.id, title: service.title, state: .inOrder, weight: service.weight, detail: "Off",
                                   help: service.help, reach: nil, ports: [], pane: service.pane)
        var weight = service.weight
        if service.id == "airDrop", settings.airDropEveryone == .on { weight = .medium }
        if service.id == "mediaSharing", settings.mediaPublicSharing == .on { weight = .medium }
        guard !open.isEmpty else {
            switch state {
            case .off:
                return item
            case .unknown:
                item.state = .unknown
                item.detail = "Status unknown"
                return item
            case .on where service.ports.isEmpty:
                item.state = .attention
                let raise = service.roams && posture.onUnknownNetwork
                item.weight = raise ? weight.raised : weight
                item.detail = raise ? "On, on this unknown network" : service.id == "airDrop" && settings.airDropEveryone == .on ? "On, for everyone" : "On"
                return item
            case .on:
                item.state = .attention
                item.weight = .info
                item.reach = .notListening
                item.detail = "On, not listening"
                return item
            }
        }
        let ports = Array(Set(open.map(\.port))).sorted()
        let reach = self.reach(of: open, programs: service.programs, posture: posture, verdict: verdict)
        item.state = .attention
        item.ports = ports
        item.reach = reach
        let portText = ports.count == 1 ? "port \(ports[0])" : "ports " + ports.map(String.init).joined(separator: " and ")
        switch reach {
        case .everyNetwork, .notListening:
            item.weight = weight.raised
            item.detail = "On, \(portText) open to every network"
        case .localNetwork where service.roams && posture.onUnknownNetwork:
            item.weight = weight.raised
            item.detail = "On, \(portText) open on this unknown network"
        case .localNetwork:
            item.weight = weight
            item.detail = "On, \(portText) open to the local network"
        case .blockedByENGF:
            item.weight = weight.lowered
            item.detail = "On, eNGF blocks incoming connections to \(portText)"
        case .notConfirmed:
            item.weight = weight
            item.detail = "On, \(portText), blocking by eNGF not confirmed"
        }
        return item
    }

    static func reach(of sockets: [ListeningSocket], programs: [String] = [], posture: MacExposurePosture,
                      verdict: (ConnectionRequest) -> Verdict?) -> MacReach {
        guard posture.isEnforcing else { return .everyNetwork }
        var reaches: [MacReach] = []
        for socket in sockets {
            let apps = [socket.app] + programs.map(programIdentity)
            func allowed(ip: String, local: Bool) -> Bool {
                apps.contains { allows(verdict(probe(socket, app: $0, ip: ip, local: local, interface: posture.interface))) }
            }
            let fromPublic = allowed(ip: publicProbeAddress, local: false)
            let fromLocal = allowed(ip: localProbeAddress, local: true)
            if fromPublic { reaches.append(.everyNetwork) } else if fromLocal { reaches.append(.localNetwork) } else {
                reaches.append(confirmedInboundPorts.contains(socket.port) ? .blockedByENGF : .notConfirmed)
            }
        }
        for candidate in [MacReach.everyNetwork, .localNetwork, .notConfirmed] where reaches.contains(candidate) { return candidate }
        return .blockedByENGF
    }

    static func allows(_ verdict: Verdict?) -> Bool {
        guard let verdict else { return true }
        return verdict.action != .deny
    }

    static func probe(_ socket: ListeningSocket, app: AppIdentity, ip: String, local: Bool,
                      interface: NetworkInterface) -> ConnectionRequest {
        ConnectionRequest(app: app, host: nil, ip: ip, port: probeRemotePort, direction: .incoming, interface: interface,
                          onLocalSubnet: local, localPort: socket.port, onLinkSubnet: local)
    }

    static func programIdentity(_ path: String) -> AppIdentity {
        AppIdentity(name: URL(fileURLWithPath: path).lastPathComponent, bundleID: nil, path: path, signing: .apple)
    }


    static func firewallItems(_ settings: MacSettings, posture: MacExposurePosture) -> [MacExposureItem] {
        let engfDenies = posture.isEnforcing && posture.deniesIncoming
        var firewall = settingItem("firewall", "macOS firewall", settings.firewall, problemWhen: .off,
                                   weight: engfDenies ? .low : .medium, pane: .firewall,
                                   help: "The application firewall of macOS. It also hides this Mac from pings in stealth mode, which eNGF does not do.")
        if firewall.state == .attention, engfDenies { firewall.detail = "Off, eNGF denies incoming connections" }
        if firewall.state == .inOrder, settings.blockAllIncoming == .on { firewall.detail = "On, blocks all incoming connections" }
        return [
            firewall,
            settingItem("stealthMode", "Stealth mode", settings.stealthMode, problemWhen: .off, weight: .low, pane: .firewall,
                        help: "With stealth mode the Mac does not answer pings or probes of closed ports."),
            settingItem("signedDownloads", "Signed downloads accept incoming", settings.allowsSignedDownloads, problemWhen: .on,
                        weight: .low, pane: .firewall,
                        help: "Downloaded apps with a valid signature may accept incoming connections without the firewall asking."),
        ]
    }


    static func dependentItems(_ settings: MacSettings, services: [MacExposureItem]) -> [MacExposureItem] {
        func isOn(_ id: String) -> Bool { services.first { $0.id == id }?.state == .attention }
        var items: [MacExposureItem] = []
        if isOn("fileSharing") {
            items.append(settingItem("smbGuest", "Guest access to shared folders", settings.smbGuestAccess, problemWhen: .on,
                                     weight: .medium, pane: .sharing, help: "Anyone on the network can open shared folders without an account."))
        }
        if isOn("remoteLogin") {
            items.append(settingItem("sshPassword", "SSH password login", settings.sshPasswordLogin, problemWhen: .on, weight: .medium,
                                     pane: nil, help: "Remote Login accepts passwords, which can be guessed, rather than keys only. Read from sshd -G."))
            var root = settingItem("sshRoot", "SSH root login", settings.sshRootLogin, problemWhen: .on,
                                   weight: settings.sshRootLoginKeysOnly ? .low : .medium, pane: nil,
                                   help: "Remote Login lets root log in. Read from sshd -G.")
            if root.state == .attention, settings.sshRootLoginKeysOnly { root.detail = "On, keys only" }
            items.append(root)
        }
        if isOn("screenSharing") || isOn("remoteManagement") {
            items.append(settingItem("vncLegacy", "Legacy VNC passwords", settings.vncLegacyPasswords, problemWhen: .on, weight: .high,
                                     pane: .sharing, help: "Old VNC viewers may connect with a VNC password of at most eight characters."))
            items.append(settingItem("weakKeyExchange", "Weak key exchange for screen sharing", settings.insecureKeyExchange,
                                     problemWhen: .on, weight: .high, pane: .sharing,
                                     help: "Screen sharing accepts an old Diffie-Hellman key exchange that can be broken."))
        }
        return items
    }

    static func settingItem(_ id: String, _ title: String, _ state: MacSettingState, problemWhen problem: MacSettingState,
                            weight: MacExposureWeight, pane: MacSettingsPane?, help: String) -> MacExposureItem {
        let itemState: MacExposureState = state == .unknown ? .unknown : state == problem ? .attention : .inOrder
        let detail = state == .unknown ? "Status unknown" : state == .on ? "On" : "Off"
        return MacExposureItem(id: id, title: title, state: itemState, weight: weight, detail: detail, help: help, reach: nil,
                               ports: [], pane: pane)
    }
}
