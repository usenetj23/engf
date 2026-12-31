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
    static let publicProbeAddress = "203.0.113.10", localProbeAddress = "192.168.0.20"
    static let probeRemotePort: UInt16 = 50_000

    private struct Door {
        let port: UInt16
        var fromPublic = false, fromLocal = false
    }

    public static func evaluate(settings: MacSettings, sockets: [ListeningSocket]?, posture: MacExposurePosture,
                                verdict: (ConnectionRequest) -> Verdict?) -> [MacExposureItem] {
        let services = openSockets(sockets ?? [])
        let doors = services.map { service in
            service.sockets.map { door($0, programs: service.programs, posture: posture, verdict: verdict) }
        }
        let rows = Tool.exposureRows.read(room: 512, {
            $0.list(sent(settings)) { $0.byte($1 == .on ? 0 : $1 == .off ? 1 : 2) }
            $0.flag(posture.isEnforcing)
            $0.flag(posture.deniesIncoming)
            $0.flag(posture.onUnknownNetwork)
            $0.flag(sockets != nil)
            $0.list(doors) { $0.list($1) { $0.number($1.port); $0.flag($1.fromPublic); $0.flag($1.fromLocal) } }
        }) { $0.list { item(&$0) } }
        return rows ?? unreadable
    }

    static var unreadable: [MacExposureItem] {
        MacExposureRow.allCases.map { row in
            let texts = row.texts
            return MacExposureItem(id: row.rawValue, title: texts.title, state: .unknown, weight: .info, detail: sentence(.unknown, nil, []),
                                   help: texts.help, reach: nil, ports: [], pane: texts.pane)
        }
    }

    static func sent(_ settings: MacSettings) -> [MacSettingState] {
        [settings.remoteLogin, settings.screenSharing, settings.remoteManagement, settings.fileSharing, settings.remoteAppleEvents,
         settings.internetSharing, settings.printerSharing, settings.airPlayReceiver, settings.mediaSharing, settings.httpServer,
         settings.nfsExports, settings.airDrop, settings.airDropEveryone, settings.mediaPublicSharing, settings.firewall, settings.stealthMode,
         settings.blockAllIncoming, settings.allowsSignedDownloads, settings.smbGuestAccess, settings.sshPasswordLogin, settings.sshRootLogin,
         MacSettingState(settings.sshRootLoginKeysOnly), settings.vncLegacyPasswords, settings.insecureKeyExchange]
    }


    private static func openSockets(_ sockets: [ListeningSocket]) -> [(sockets: [ListeningSocket], programs: [String])] {
        Tool.exposureSockets.read({
            $0.list(sockets) { $0.exactText($1.app.name); $0.number($1.port); $0.flag($1.isLoopback) }
        }) { reader in
            reader.list { reader in
                guard let places = reader.list({ $0.number(UInt32.self) }), let programs = reader.list({ $0.text() }) else { return nil }
                return (places.map(Int.init).filter(sockets.indices.contains).map { sockets[$0] }, programs)
            }
        } ?? []
    }

    private static func door(_ socket: ListeningSocket, programs: [String], posture: MacExposurePosture,
                             verdict: (ConnectionRequest) -> Verdict?) -> Door {
        guard posture.isEnforcing else { return Door(port: socket.port) }
        let apps = [socket.app] + programs.map(programIdentity)
        func isOpen(from ip: String, local: Bool) -> Bool {
            apps.contains { allows(verdict(probe(socket, app: $0, ip: ip, local: local, interface: posture.interface))) }
        }
        return Door(port: socket.port, fromPublic: isOpen(from: publicProbeAddress, local: false), fromLocal: isOpen(from: localProbeAddress, local: true))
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


    private enum Detail: UInt8 {
        case off, on, unknown, onUnknownNetwork, onForEveryone, byReach, openOnUnknownNetwork, offButDenied, onBlocksAll, onKeysOnly
    }

    private static func item(_ reader: inout WireReader) -> MacExposureItem? {
        guard let row = reader.number(UInt8.self).flatMap(MacExposureRow.init(place:)),
              let state = reader.number(UInt8.self).flatMap({ [MacExposureState.inOrder, .attention, .unknown][checked: Int($0)] }),
              let weight = reader.number(UInt8.self).flatMap({ MacExposureWeight(rawValue: Int($0)) }),
              let detail = reader.number(UInt8.self).flatMap(Detail.init), let hasReach = reader.flag() else { return nil }
        var reach: MacReach?
        if hasReach {
            let all: [MacReach] = [.notListening, .everyNetwork, .localNetwork, .blockedByENGF, .notConfirmed]
            guard let found = reader.number(UInt8.self).flatMap({ all[checked: Int($0)] }) else { return nil }
            reach = found
        }
        guard let ports = reader.list({ $0.number(UInt16.self) }) else { return nil }
        let texts = row.texts
        return MacExposureItem(id: row.rawValue, title: texts.title, state: state, weight: weight, detail: sentence(detail, reach, ports),
                               help: texts.help, reach: reach, ports: ports, pane: texts.pane)
    }

    private static func sentence(_ detail: Detail, _ reach: MacReach?, _ ports: [UInt16]) -> String {
        let list = ports.map(String.init).formatted(.list(type: .and).locale(Localization.locale)), isOne = ports.count == 1
        return switch detail {
        case .off: tr("Off")
        case .on: tr("On")
        case .unknown: tr("Status unknown")
        case .onUnknownNetwork: tr("On, on this unknown network")
        case .onForEveryone: tr("On, for everyone")
        case .offButDenied: tr("Off, eNGF denies incoming connections")
        case .onBlocksAll: tr("On, blocks all incoming connections")
        case .onKeysOnly: tr("On, keys only")
        case .openOnUnknownNetwork:
            isOne ? tr("On, port \(list) open on this unknown network") : tr("On, ports \(list) open on this unknown network")
        case .byReach:
            switch reach {
            case .notListening: tr("On, not listening")
            case .localNetwork: isOne ? tr("On, port \(list) open to the local network") : tr("On, ports \(list) open to the local network")
            case .blockedByENGF:
                isOne ? tr("On, eNGF blocks incoming connections to port \(list)") : tr("On, eNGF blocks incoming connections to ports \(list)")
            case .notConfirmed:
                isOne ? tr("On, port \(list), blocking by eNGF not confirmed") : tr("On, ports \(list), blocking by eNGF not confirmed")
            case .everyNetwork, nil: isOne ? tr("On, port \(list) open to every network") : tr("On, ports \(list) open to every network")
            }
        }
    }
}

private enum MacExposureRow: String, CaseIterable {
    case remoteLogin, screenSharing, remoteManagement, fileSharing, remoteAppleEvents, internetSharing, printerSharing, airPlayReceiver
    case mediaSharing, httpServer, nfsServer, airDrop
    case firewall, stealthMode, signedDownloads, smbGuest, sshPassword, sshRoot, vncLegacy, weakKeyExchange

    init?(place: UInt8) {
        guard let row = Self.allCases[checked: Int(place)] else { return nil }
        self = row
    }

    var texts: (title: String, pane: MacSettingsPane?, help: String) {
        switch self {
        case .remoteLogin: (tr("Remote Login"), .sharing, tr("Lets anyone who knows an account's password log in to this Mac over SSH."))
        case .screenSharing: (tr("Screen Sharing"), .sharing, tr("Lets others see and control this Mac's screen."))
        case .remoteManagement: (tr("Remote Management"), .sharing, tr("Lets Apple Remote Desktop observe, control and change this Mac."))
        case .fileSharing: (tr("File Sharing"), .sharing, tr("Shares folders of this Mac over SMB."))
        case .remoteAppleEvents: (tr("Remote Apple Events"), .sharing, tr("Lets programs on other Macs send Apple events to this one."))
        case .internetSharing: (tr("Internet Sharing"), .sharing, tr("Shares this Mac's connection with other devices and routes their traffic."))
        case .printerSharing: (tr("Printer Sharing"), .sharing, tr("Lets other computers print to the printers of this Mac."))
        case .airPlayReceiver: (tr("AirPlay Receiver"), .sharing, tr("Lets nearby devices play to this Mac."))
        case .mediaSharing: (tr("Media Sharing"), .sharing, tr("Shares the music and video library with other devices."))
        case .httpServer: (tr("Web server"), nil, tr("The Apache web server built into macOS."))
        case .nfsServer: (tr("NFS server"), nil, tr("Folders exported over NFS in /etc/exports."))
        case .airDrop: ("AirDrop", nil, tr("Lets nearby devices send files to this Mac."))
        case .firewall: (tr("macOS firewall"), .firewall,
                    tr("The application firewall of macOS. It also hides this Mac from pings in stealth mode, which eNGF does not do."))
        case .stealthMode: (tr("Stealth mode"), .firewall, tr("With stealth mode the Mac does not answer pings or probes of closed ports."))
        case .signedDownloads: (tr("Signed downloads accept incoming"), .firewall,
                    tr("Downloaded apps with a valid signature may accept incoming connections without the firewall asking."))
        case .smbGuest: (tr("Guest access to shared folders"), .sharing, tr("Anyone on the network can open shared folders without an account."))
        case .sshPassword: (tr("SSH password login"), nil,
                    tr("Remote Login accepts passwords, which can be guessed, rather than keys only. Read from sshd -G."))
        case .sshRoot: (tr("SSH root login"), nil, tr("Remote Login lets root log in. Read from sshd -G."))
        case .vncLegacy: (tr("Legacy VNC passwords"), .sharing, tr("Old VNC viewers may connect with a VNC password of at most eight characters."))
        case .weakKeyExchange: (tr("Weak key exchange for screen sharing"), .sharing,
                    tr("Screen sharing accepts an old Diffie-Hellman key exchange that can be broken."))
        }
    }
}

private extension Array {
    subscript(checked place: Int) -> Element? { indices.contains(place) ? self[place] : nil }
}
