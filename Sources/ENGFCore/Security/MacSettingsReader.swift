import Foundation

public enum MacSettingState: String, Sendable, Codable, Hashable {
    case on, off, unknown

    init(_ isOn: Bool?) { self = isOn.map { $0 ? .on : .off } ?? .unknown }
}

public struct MacSettings: Sendable, Hashable, Codable {
    public var firewall: MacSettingState = .unknown
    public var stealthMode: MacSettingState = .unknown
    public var blockAllIncoming: MacSettingState = .unknown
    public var allowsSignedDownloads: MacSettingState = .unknown
    public var airDrop: MacSettingState = .unknown
    public var airDropEveryone: MacSettingState = .unknown
    public var airPlayReceiver: MacSettingState = .unknown
    public var screenSharing: MacSettingState = .unknown
    public var fileSharing: MacSettingState = .unknown
    public var printerSharing: MacSettingState = .unknown
    public var remoteLogin: MacSettingState = .unknown
    public var remoteManagement: MacSettingState = .unknown
    public var remoteAppleEvents: MacSettingState = .unknown
    public var internetSharing: MacSettingState = .unknown
    public var mediaSharing: MacSettingState = .unknown
    public var mediaPublicSharing: MacSettingState = .unknown
    public var httpServer: MacSettingState = .unknown
    public var nfsExports: MacSettingState = .unknown
    public var smbGuestAccess: MacSettingState = .unknown
    public var sshPasswordLogin: MacSettingState = .unknown
    public var sshRootLogin: MacSettingState = .unknown
    public var sshRootLoginKeysOnly = false
    public var vncLegacyPasswords: MacSettingState = .unknown
    public var insecureKeyExchange: MacSettingState = .unknown

    public init() {}
}

public enum MacFileRead: Sendable, Equatable {
    case missing, unreadable
    case data(Data)
}

public enum MacPreferenceValue: Sendable, Equatable {
    case bool(Bool)
    case number(Int)
    case string(String)
    case other

    var asBool: Bool? {
        switch self {
        case .bool(let value): value
        case .number(let value): value != 0
        case .string, .other: nil
        }
    }
}

public enum MacPreferenceScope: Sendable {
    case currentUser, currentUserThisHost, allUsers
}

public protocol MacSettingsSources: Sendable {
    func file(atPath path: String) -> MacFileRead
    func preference(_ key: String, domain: String, scope: MacPreferenceScope) -> MacPreferenceValue?
    var runner: any SecurityCommandRunner { get }
}

public struct SystemMacSettingsSources: MacSettingsSources {
    public let runner: any SecurityCommandRunner

    public init(runner: any SecurityCommandRunner = SystemSecurityCommandRunner()) {
        self.runner = runner
    }

    public func file(atPath path: String) -> MacFileRead {
        guard FileManager.default.fileExists(atPath: path) else { return .missing }
        guard let data = FileManager.default.contents(atPath: path) else { return .unreadable }
        return .data(data)
    }

    public func preference(_ key: String, domain: String, scope: MacPreferenceScope) -> MacPreferenceValue? {
        let value: CFPropertyList?
        switch scope {
        case .currentUser:
            value = CFPreferencesCopyAppValue(key as CFString, domain as CFString)
        case .currentUserThisHost:
            value = CFPreferencesCopyValue(key as CFString, domain as CFString, kCFPreferencesCurrentUser, kCFPreferencesCurrentHost)
        case .allUsers:
            value = CFPreferencesCopyValue(key as CFString, domain as CFString, kCFPreferencesAnyUser, kCFPreferencesAnyHost)
        }
        guard let value else { return nil }
        if CFGetTypeID(value) == CFBooleanGetTypeID(), let flag = value as? Bool { return .bool(flag) }
        if let number = value as? NSNumber { return .number(number.intValue) }
        if let string = value as? String { return .string(string) }
        return .other
    }
}

public enum MacSettingsReader {
    static let launchdOverridesPath = "/private/var/db/com.apple.xpc.launchd/disabled.plist"
    static let launchDaemonsDirectory = "/System/Library/LaunchDaemons/"
    static let remoteManagementPath = "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd"
    static let natPath = "/Library/Preferences/SystemConfiguration/com.apple.nat.plist"
    static let exportsPath = "/etc/exports"
    static let cupsctl = "/usr/sbin/cupsctl"
    static let sysadminctl = "/usr/sbin/sysadminctl"
    static let sshd = "/usr/sbin/sshd"
    static let printerPort: UInt16 = 631

    struct LaunchdJob: Sendable {
        let label: String
        let file: String
    }
    static let screenSharingJob = LaunchdJob(label: "com.apple.screensharing", file: "com.apple.screensharing.plist")
    static let fileSharingJob = LaunchdJob(label: "com.apple.smbd", file: "com.apple.smbd.plist")
    static let remoteLoginJob = LaunchdJob(label: "com.openssh.sshd", file: "ssh.plist")
    static let remoteAppleEventsJob = LaunchdJob(label: "com.apple.AEServer", file: "com.apple.eppc.plist")
    static let httpServerJob = LaunchdJob(label: "org.apache.httpd", file: "org.apache.httpd.plist")

    public static func read(sources: any MacSettingsSources, openPorts: Set<UInt16> = []) -> MacSettings {
        var settings = MacSettings()
        readFirewall(sources, into: &settings)
        readSharing(sources, openPorts: openPorts, into: &settings)
        readDependent(sources, openPorts: openPorts, into: &settings)
        return settings
    }


    private static func readFirewall(_ sources: any MacSettingsSources, into settings: inout MacSettings) {
        let runner = sources.runner
        let tool = SecurityCheckCommands.socketfilterfw
        settings.firewall = firewallState(runner.run(tool, ["--getglobalstate"]))
        if settings.firewall == .unknown {
            settings.firewall = sources.preference("globalstate", domain: "com.apple.alf", scope: .allUsers)
                .flatMap { if case .number(let value) = $0 { MacSettingState(value != 0) } else { nil } } ?? .unknown
        }
        settings.stealthMode = lineState(runner.run(tool, ["--getstealthmode"]), on: "stealth mode is on", off: "stealth mode is off")
        settings.blockAllIncoming = lineState(runner.run(tool, ["--getblockall"]), on: "set to enabled", off: "set to disabled")
        settings.allowsSignedDownloads = lineState(runner.run(tool, ["--getallowsigned"]),
                                                   on: "downloaded signed software enabled", off: "downloaded signed software disabled")
    }

    static func firewallState(_ result: (stdout: String, exitCode: Int32)) -> MacSettingState {
        guard result.exitCode == 0 else { return .unknown }
        let text = result.stdout.lowercased()
        if text.contains("state = 0") { return .off }
        if text.contains("state = 1") || text.contains("state = 2") { return .on }
        return .unknown
    }

    static func lineState(_ result: (stdout: String, exitCode: Int32), on: String, off: String) -> MacSettingState {
        guard result.exitCode == 0 else { return .unknown }
        let text = result.stdout.lowercased()
        switch (text.contains(on), text.contains(off)) {
        case (true, false): return .on
        case (false, true): return .off
        default: return .unknown
        }
    }


    private static func readSharing(_ sources: any MacSettingsSources, openPorts: Set<UInt16>, into settings: inout MacSettings) {
        switch sources.preference("DiscoverableMode", domain: "com.apple.sharingd", scope: .currentUser) {
        case .string(let mode)?:
            let lowered = mode.lowercased()
            settings.airDrop = lowered == "off" ? .off : .on
            settings.airDropEveryone = MacSettingState(lowered == "everyone")
        default:
            break
        }
        settings.airPlayReceiver = MacSettingState(
            sources.preference("AirplayRecieverEnabled", domain: "com.apple.controlcenter", scope: .currentUserThisHost)?.asBool)
        let overrides = launchdOverrides(sources)
        settings.screenSharing = launchdState(screenSharingJob, overrides: overrides, sources: sources)
        settings.fileSharing = launchdState(fileSharingJob, overrides: overrides, sources: sources)
        settings.remoteLogin = launchdState(remoteLoginJob, overrides: overrides, sources: sources)
        settings.remoteAppleEvents = launchdState(remoteAppleEventsJob, overrides: overrides, sources: sources)
        settings.httpServer = launchdState(httpServerJob, overrides: overrides, sources: sources)
        settings.remoteManagement = remoteManagementState(sources.file(atPath: remoteManagementPath))
        settings.internetSharing = internetSharingState(sources.file(atPath: natPath))
        settings.nfsExports = exportsState(sources.file(atPath: exportsPath))
        settings.printerSharing = openPorts.contains(printerPort) ? .on : printerSharingState(sources.runner.run(cupsctl, []))
        let media = ["home-sharing-enabled", "public-sharing-enabled", "photo-sharing-enabled"].map {
            sources.preference($0, domain: "com.apple.amp.mediasharingd", scope: .currentUser)?.asBool
        }
        settings.mediaSharing = media.contains(true) ? .on : media.allSatisfy { $0 == false } ? .off : .unknown
        settings.mediaPublicSharing = MacSettingState(media[1])
    }

    static func launchdOverrides(_ sources: any MacSettingsSources) -> [String: Any]? {
        guard case .data(let data) = sources.file(atPath: launchdOverridesPath) else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
    }

    static func launchdState(_ job: LaunchdJob, overrides: [String: Any]?, sources: any MacSettingsSources) -> MacSettingState {
        guard let overrides else { return .unknown }
        if let entry = overrides[job.label] {
            guard let disabled = entry as? Bool else { return .unknown }
            return disabled ? .off : .on
        }
        guard case .data(let data) = sources.file(atPath: launchDaemonsDirectory + job.file),
              let plist = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any] else {
            return .unknown
        }
        guard let disabled = plist["Disabled"] else { return .on }
        return (disabled as? Bool).map { $0 ? .off : .on } ?? .unknown
    }

    static func remoteManagementState(_ file: MacFileRead) -> MacSettingState {
        guard case .data(let data) = file else { return .unknown }
        switch String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "enabled": return .on
        case "disabled": return .off
        default: return .unknown
        }
    }

    static func internetSharingState(_ file: MacFileRead) -> MacSettingState {
        switch file {
        case .missing: return .off
        case .unreadable: return .unknown
        case .data(let data):
            guard let plist = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any],
                  let nat = plist["NAT"] as? [String: Any] else { return .unknown }
            guard let enabled = nat["Enabled"] else { return .off }
            return (enabled as? Bool).map { MacSettingState($0) } ?? (enabled as? Int).map { MacSettingState($0 != 0) } ?? .unknown
        }
    }

    static func exportsState(_ file: MacFileRead) -> MacSettingState {
        switch file {
        case .missing: return .off
        case .unreadable: return .unknown
        case .data(let data):
            let exports = String(decoding: data, as: UTF8.self).split(separator: "\n").contains {
                let line = $0.trimmingCharacters(in: .whitespaces)
                return !line.isEmpty && !line.hasPrefix("#")
            }
            return MacSettingState(exports)
        }
    }

    static func printerSharingState(_ result: (stdout: String, exitCode: Int32)) -> MacSettingState {
        guard result.exitCode == 0 else { return .unknown }
        for line in result.stdout.split(separator: "\n") {
            let parts = line.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2, parts[0] == "_share_printers" else { continue }
            switch parts[1] {
            case "1": return .on
            case "0": return .off
            default: return .unknown
            }
        }
        return .unknown
    }


    static let remoteLoginPort: UInt16 = 22, fileSharingPort: UInt16 = 445
    static let screenSharingPort: UInt16 = 5900, remoteManagementPort: UInt16 = 3283

    private static func readDependent(_ sources: any MacSettingsSources, openPorts: Set<UInt16>, into settings: inout MacSettings) {
        if settings.fileSharing == .on || openPorts.contains(fileSharingPort) {
            settings.smbGuestAccess = smbGuestState(sources.runner.runMergingStandardError(sysadminctl, ["-smbGuestAccess", "status"]))
        }
        if settings.remoteLogin == .on || openPorts.contains(remoteLoginPort) {
            let logins = sshLogins(sources.runner.run(sshd, ["-G"]))
            settings.sshPasswordLogin = logins.password
            settings.sshRootLogin = logins.root
            settings.sshRootLoginKeysOnly = logins.rootKeysOnly
        }
        let remoteScreen = settings.screenSharing == .on || settings.remoteManagement == .on
            || openPorts.contains(screenSharingPort) || openPorts.contains(remoteManagementPort)
        if remoteScreen {
            settings.vncLegacyPasswords = MacSettingState(
                sources.preference("VNCLegacyConnectionsEnabled", domain: "com.apple.RemoteManagement", scope: .allUsers)?.asBool)
            settings.insecureKeyExchange = MacSettingState(
                sources.preference("allowInsecureDH", domain: "com.apple.RemoteManagement", scope: .allUsers)?.asBool)
        }
    }

    static func smbGuestState(_ result: (stdout: String, exitCode: Int32)) -> MacSettingState {
        guard result.exitCode == 0 else { return .unknown }
        return lineState(result, on: "smb guest access enabled", off: "smb guest access disabled")
    }

    static func sshLogins(_ result: (stdout: String, exitCode: Int32))
        -> (password: MacSettingState, root: MacSettingState, rootKeysOnly: Bool) {
        guard result.exitCode == 0 else { return (.unknown, .unknown, false) }
        var values: [String: String] = [:]
        for line in result.stdout.split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
            guard parts.count == 2, ["passwordauthentication", "kbdinteractiveauthentication", "permitrootlogin"].contains(parts[0]) else { continue }
            values[parts[0]] = parts[1]
        }
        let password: MacSettingState
        switch (values["passwordauthentication"], values["kbdinteractiveauthentication"]) {
        case ("yes", _), (_, "yes"): password = .on
        case ("no", "no"), ("no", nil): password = .off
        default: password = .unknown
        }
        let rootValue = values["permitrootlogin"]
        let root: MacSettingState = rootValue.map { $0 == "no" ? .off : .on } ?? .unknown
        return (password, root, ["prohibit-password", "without-password"].contains(rootValue ?? ""))
    }
}
