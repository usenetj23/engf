
import Foundation


public protocol SecurityCommandRunner: Sendable {
    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32)
    func runMergingStandardError(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32)
}

extension SecurityCommandRunner {
    public func runMergingStandardError(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        run(executable, args)
    }
}

public struct SystemSecurityCommandRunner: SecurityCommandRunner {
    public static let defaultTimeout: TimeInterval = 5
    public static let timedOutExitCode: Int32 = -2
    public static let tooLongExitCode: Int32 = -3
    static let maximumOutput = 16 << 20
    static let terminateGrace: TimeInterval = 1

    public var timeout: TimeInterval

    public init(timeout: TimeInterval = SystemSecurityCommandRunner.defaultTimeout) {
        self.timeout = timeout
    }

    public func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        spawn(executable, args, mergingStandardError: false)
    }

    public func runMergingStandardError(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        spawn(executable, args, mergingStandardError: true)
    }

    private func spawn(_ executable: String, _ args: [String], mergingStandardError: Bool) -> (stdout: String, exitCode: Int32) {
        guard executable.hasPrefix("/") else { return ("", -1) }
        let outURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("engf-checkup-\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: outURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            return ("", -1)
        }
        defer { try? FileManager.default.removeItem(at: outURL) }
        do {
            let outHandle = try FileHandle(forWritingTo: outURL)
            defer { try? outHandle.close() }
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = args
            process.standardOutput = outHandle
            process.standardError = mergingStandardError ? outHandle : FileHandle.nullDevice
            process.standardInput = FileHandle.nullDevice
            let finished = DispatchSemaphore(value: 0)
            process.terminationHandler = { _ in finished.signal() }
            try process.run()
            if finished.wait(timeout: .now() + timeout) == .timedOut {
                process.terminate()
                if finished.wait(timeout: .now() + Self.terminateGrace) == .timedOut {
                    kill(process.processIdentifier, SIGKILL)
                    _ = finished.wait(timeout: .now() + Self.terminateGrace)
                }
                return ("", Self.timedOutExitCode)
            }
            let reading = try FileHandle(forReadingFrom: outURL)
            defer { try? reading.close() }
            let data = try reading.read(upToCount: Self.maximumOutput + 1) ?? Data()
            guard data.count <= Self.maximumOutput else { return ("", Self.tooLongExitCode) }
            return (String(decoding: data, as: UTF8.self), process.terminationStatus)
        } catch {
            return ("", -1)
        }
    }
}


public enum SecurityCheckCategory: String, Codable, Sendable, CaseIterable, Hashable {
    case system
    case network
    case updates
    case exposure
    case persistence
}

public enum Severity: String, Codable, Sendable, CaseIterable, Hashable {
    case info
    case low
    case medium
    case high
    case critical

    var rank: Int {
        switch self {
        case .info: return 0
        case .low: return 1
        case .medium: return 2
        case .high: return 3
        case .critical: return 4
        }
    }
}

extension Severity: Comparable {
    public static func < (lhs: Severity, rhs: Severity) -> Bool { lhs.rank < rhs.rank }
}

public enum Status: String, Codable, Sendable, CaseIterable, Hashable {
    case pass
    case warn
    case fail
    case skipped
}

public struct SecurityCheckItem: Codable, Sendable, Equatable, Hashable {
    public var id: String
    public var title: String
    public var category: SecurityCheckCategory
    public var severity: Severity
    public var status: Status
    public var detail: String
    public var fix: String?

    public init(id: String, title: String, category: SecurityCheckCategory,
                severity: Severity, status: Status, detail: String, fix: String? = nil) {
        self.id = id
        self.title = title
        self.category = category
        self.severity = severity
        self.status = status
        self.detail = detail
        self.fix = fix
    }
}

public struct SecurityCheckupReport: Codable, Sendable, Equatable {
    public var items: [SecurityCheckItem]

    public init(items: [SecurityCheckItem]) {
        self.items = items
    }
}


public enum SecurityCheckup {


    public static func run(runner: SecurityCommandRunner) -> SecurityCheckupReport {
        var items: [SecurityCheckItem] = []
        items.append(sipStatus(runner: runner))
        items.append(fileVaultStatus(runner: runner))
        items.append(gatekeeperStatus(runner: runner))
        items.append(automaticUpdatesStatus(runner: runner))
        items.append(wifiSecurity(runner: runner))
        return SecurityCheckupReport(items: sortedItems(items))
    }


    public static func sipStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.csrutil, ["status"])
        let answer = MacCheckAnswer(.integrity, output: code == 0 ? out : nil)
        let texts: (detail: String, fix: String?) = switch answer.meaning {
        case .didNotRun: (tr("csrutil status could not run (exit \(Int(code)))."), nil)
        case .on: (tr("System Integrity Protection is enabled."), nil)
        case .off: (tr("System Integrity Protection is disabled."), tr("Re-enable SIP from Recovery OS: csrutil enable"))
        case .filesystemOff: (tr("System Integrity Protection runs a custom configuration with filesystem protections disabled."),
                              tr("Re-enable SIP from Recovery OS: csrutil enable"))
        case .partlyOff: (tr("System Integrity Protection runs a custom configuration: some protections are turned off."),
                          tr("Restore the full configuration from Recovery OS: csrutil enable"))
        case .unrecognized, .incomplete: (tr("Unrecognized csrutil output: \(preview(out))"), tr("Verify SIP manually with csrutil status."))
        }
        return item("sip", tr("System Integrity Protection (SIP)"), .system, answer.severity, answer.status, texts)
    }

    public static func fileVaultStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.fdesetup, ["status"])
        let answer = MacCheckAnswer(.fileVault, output: code == 0 ? out : nil)
        let texts: (detail: String, fix: String?) = switch answer.meaning {
        case .didNotRun: (tr("fdesetup status could not run (exit \(Int(code)))."), nil)
        case .on: (tr("FileVault is on."), nil)
        case .off: (tr("FileVault is off: the disk is not encrypted at rest."),
                    tr("Enable in System Settings → Privacy & Security → FileVault."))
        default: (tr("Unrecognized fdesetup output: \(preview(out))"),
                  tr("Verify FileVault manually in System Settings → Privacy & Security."))
        }
        return item("filevault", tr("FileVault disk encryption"), .system, answer.severity, answer.status, texts)
    }

    public static func gatekeeperStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.spctl, ["--status"])
        let answer = MacCheckAnswer(.gatekeeper, output: code == 0 ? out : nil)
        let texts: (detail: String, fix: String?) = switch answer.meaning {
        case .didNotRun: (tr("spctl --status could not run (exit \(Int(code)))."), nil)
        case .on: (tr("Gatekeeper assessments are enabled."), nil)
        case .off: (tr("Gatekeeper is disabled: unsigned software can run."), tr("Re-enable with: spctl --master-enable"))
        default: (tr("Unrecognized spctl output: \(preview(out))"), tr("Verify manually with spctl --status."))
        }
        return item("gatekeeper", "Gatekeeper", .system, answer.severity, answer.status, texts)
    }

    public static func automaticUpdatesStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.defaults, ["read", SecurityCheckCommands.softwareUpdateDomain])
        let answer = MacCheckAnswer(.updates, output: code == 0 ? out : nil)
        let texts: (detail: String, fix: String?)
        switch answer.meaning {
        case .didNotRun: texts = (tr("defaults read could not run (exit \(Int(code)))."), nil)
        case .on: texts = (tr("Automatic updates are fully enabled (check, download, install)."), nil)
        case .incomplete:
            var details: [String] = []
            if !answer.missing.isEmpty { details.append(tr("Automatic update key(s) missing: \(answer.missing.joined(separator: ", ")).")) }
            if !answer.switchedOff.isEmpty { details.append(tr("Automatic update setting(s) disabled: \(answer.switchedOff.joined(separator: ", ")).")) }
            texts = (details.joined(separator: " "), tr("Verify in System Settings → General → Software Update."))
        default: texts = (tr("Could not recognize SoftwareUpdate preference keys in defaults output."),
                          tr("Check System Settings → General → Software Update."))
        }
        return item("updates", tr("Automatic updates"), .updates, answer.severity, answer.status, texts)
    }

    public static func wifiSecurity(runner: SecurityCommandRunner, interface: String? = nil) -> SecurityCheckItem {
        func result(_ tool: String, _ args: [String]) -> String? {
            let (out, code) = runner.run(tool, args)
            return code == 0 ? out : nil
        }
        func skipped(_ detail: String) -> SecurityCheckItem {
            item("wifi", tr("Wi-Fi security"), .network, .info, .skipped, (detail, nil))
        }
        var found = interface
        if found == nil {
            let (out, code) = runner.run(SecurityCheckCommands.networksetup, ["-listallhardwareports"])
            guard code == 0 else { return skipped(tr("networksetup -listallhardwareports could not run (exit \(Int(code))).")) }
            found = WiFiAnswer.port(in: out)
        }
        guard let found else { return skipped(tr("No Wi-Fi hardware port found on this machine.")) }
        let ipconfig = result(SecurityCheckCommands.ipconfig, ["getsummary", found])
        let networksetup = result(SecurityCheckCommands.networksetup, ["-getairportnetwork", found])
        var answer = WiFiAnswer(ipconfig: ipconfig, networksetup: networksetup, profiler: .notAsked)
        var source = "ipconfig", profilerCode: Int32 = 0
        if answer.meaning == .askProfiler {
            let (out, code) = runner.run(SecurityCheckCommands.systemProfiler, ["SPAirPortDataType"])
            (source, profilerCode) = ("system_profiler", code)
            answer = WiFiAnswer(ipconfig: ipconfig, networksetup: networksetup, profiler: code == 0 ? .printed(out) : .failed)
        }
        return item("wifi", tr("Wi-Fi security"), .network, answer.severity, answer.status, wifiTexts(answer, source: source, profilerCode: Int(profilerCode)))
    }

    private static func wifiTexts(_ answer: WiFiAnswer, source: String, profilerCode: Int) -> (detail: String, fix: String?) {
        let ssid = answer.network, label = answer.label, raw = answer.printed
        switch answer.meaning {
        case .askProfiler, .notJoined:
            return (tr("Not currently associated with a Wi-Fi network: nothing to evaluate."), nil)
        case .profilerFailed:
            return (ssid.map { ssid in tr("Associated with '\(ssid)', but system_profiler could not run (exit \(profilerCode)), so the security mode is unknown.") }
                        ?? tr("Associated with the current network, but system_profiler could not run (exit \(profilerCode)), so the security mode is unknown."),
                    tr("Check System Settings → Wi-Fi → Details for the network's security."))
        case .open:
            return (ssid.map { ssid in tr("Connected to open network '\(ssid)': traffic is unencrypted.") }
                        ?? tr("The current network is open: traffic is unencrypted."),
                    tr("Avoid open Wi-Fi for sensitive traffic; use a WPA2/WPA3 network or a VPN."))
        case .wep:
            return (ssid.map { ssid in tr("Connected to '\(ssid)' with WEP, which is broken and can be read by anyone nearby.") }
                        ?? tr("Connected to the current network with WEP, which is broken and can be read by anyone nearby."),
                    tr("Switch the network to WPA2 or WPA3; until then use a VPN."))
        case .protected:
            return (ssid.map { ssid in tr("Connected to '\(ssid)' with \(label) protection (\(raw)).") }
                        ?? tr("Connected to the current network with \(label) protection (\(raw))."), nil)
        case .unknown:
            return (ssid.map { ssid in tr("Associated with '\(ssid)', but the security mode could not be determined from \(source) output.") }
                        ?? tr("Associated with the current network, but the security mode could not be determined from \(source) output."),
                    tr("Check System Settings → Wi-Fi → Details for the network's security."))
        }
    }


    private static func sortedItems(_ items: [SecurityCheckItem]) -> [SecurityCheckItem] {
        items.sorted { lhs, rhs in
            if lhs.severity != rhs.severity { return lhs.severity > rhs.severity }
            let lhsOrder = SecurityCheckCategory.allCases.firstIndex(of: lhs.category) ?? 0
            let rhsOrder = SecurityCheckCategory.allCases.firstIndex(of: rhs.category) ?? 0
            if lhsOrder != rhsOrder { return lhsOrder < rhsOrder }
            return lhs.id < rhs.id
        }
    }

    private static func item(_ id: String, _ title: String, _ category: SecurityCheckCategory, _ severity: Severity, _ status: Status,
                             _ texts: (detail: String, fix: String?)) -> SecurityCheckItem {
        SecurityCheckItem(id: id, title: title, category: category, severity: severity, status: status, detail: texts.detail, fix: texts.fix)
    }

    private static func preview(_ text: String, limit: Int = 120) -> String {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.count > limit ? String(trimmed.prefix(limit)) + "…" : trimmed
    }
}


enum SecurityCheckCommands {
    static let csrutil = "/usr/bin/csrutil"
    static let fdesetup = "/usr/bin/fdesetup"
    static let spctl = "/usr/sbin/spctl"
    static let socketfilterfw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    static let defaults = "/usr/bin/defaults"
    static let softwareUpdateDomain = "/Library/Preferences/com.apple.SoftwareUpdate"
    static let networksetup = "/usr/sbin/networksetup"
    static let systemProfiler = "/usr/sbin/system_profiler"
    static let ipconfig = "/usr/sbin/ipconfig"
}