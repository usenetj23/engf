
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
            let data = (try? Data(contentsOf: outURL)) ?? Data()
            return (String(data: data, encoding: .utf8) ?? "", process.terminationStatus)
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
        guard code == 0 else {
            return skipped("sip", "System Integrity Protection (SIP)", .system,
                           "csrutil status could not run (exit \(code)).")
        }
        let lowered = out.lowercased()
        let statusLine = lowered.split(separator: "\n")
            .first { $0.contains("system integrity protection status") }.map(String.init) ?? lowered
        if statusLine.contains("custom configuration") {
            if lowered.contains("filesystem protections: disabled") {
                return makeItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system,
                                severity: .critical, status: .fail,
                                detail: "System Integrity Protection runs a custom configuration with filesystem protections disabled.",
                                fix: "Re-enable SIP from Recovery OS: csrutil enable")
            }
            return makeItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system,
                            severity: .high, status: .warn,
                            detail: "System Integrity Protection runs a custom configuration: some protections are turned off.",
                            fix: "Restore the full configuration from Recovery OS: csrutil enable")
        }
        if statusLine.contains("disabled") {
            return makeItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system,
                            severity: .critical, status: .fail,
                            detail: "System Integrity Protection is disabled.",
                            fix: "Re-enable SIP from Recovery OS: csrutil enable")
        }
        if statusLine.contains("enabled") {
            return makeItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system,
                            severity: .info, status: .pass,
                            detail: "System Integrity Protection is enabled.")
        }
        return makeItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system,
                        severity: .medium, status: .warn,
                        detail: "Unrecognized csrutil output: \(preview(out))",
                        fix: "Verify SIP manually with csrutil status.")
    }

    public static func fileVaultStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.fdesetup, ["status"])
        guard code == 0 else {
            return skipped("filevault", "FileVault disk encryption", .system,
                           "fdesetup status could not run (exit \(code)).")
        }
        let lowered = out.lowercased()
        if lowered.contains("off") {
            return makeItem(id: "filevault", title: "FileVault disk encryption", category: .system,
                            severity: .high, status: .fail,
                            detail: "FileVault is off: the disk is not encrypted at rest.",
                            fix: "Enable in System Settings → Privacy & Security → FileVault.")
        }
        if lowered.contains("on") {
            return makeItem(id: "filevault", title: "FileVault disk encryption", category: .system,
                            severity: .info, status: .pass,
                            detail: "FileVault is on.")
        }
        return makeItem(id: "filevault", title: "FileVault disk encryption", category: .system,
                        severity: .medium, status: .warn,
                        detail: "Unrecognized fdesetup output: \(preview(out))",
                        fix: "Verify FileVault manually in System Settings → Privacy & Security.")
    }

    public static func gatekeeperStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.spctl, ["--status"])
        guard code == 0 else {
            return skipped("gatekeeper", "Gatekeeper", .system,
                           "spctl --status could not run (exit \(code)).")
        }
        let lowered = out.lowercased()
        if lowered.contains("disabled") {
            return makeItem(id: "gatekeeper", title: "Gatekeeper", category: .system,
                            severity: .high, status: .fail,
                            detail: "Gatekeeper is disabled: unsigned software can run.",
                            fix: "Re-enable with: spctl --master-enable")
        }
        if lowered.contains("enabled") {
            return makeItem(id: "gatekeeper", title: "Gatekeeper", category: .system,
                            severity: .info, status: .pass,
                            detail: "Gatekeeper assessments are enabled.")
        }
        return makeItem(id: "gatekeeper", title: "Gatekeeper", category: .system,
                        severity: .medium, status: .warn,
                        detail: "Unrecognized spctl output: \(preview(out))",
                        fix: "Verify manually with spctl --status.")
    }

    public static func automaticUpdatesStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.defaults,
                                     ["read", SecurityCheckCommands.softwareUpdateDomain])
        guard code == 0 else {
            return skipped("updates", "Automatic updates", .updates,
                           "defaults read could not run (exit \(code)).")
        }
        var values: [String: String] = [:]
        for raw in out.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard let equals = line.firstIndex(of: "=") else { continue }
            let key = String(line[line.startIndex..<equals]).trimmingCharacters(in: .whitespaces)
            var value = String(line[line.index(after: equals)...]).trimmingCharacters(in: .whitespaces)
            if value.hasSuffix(";") { value.removeLast() }
            values[key] = value
        }
        let required = ["AutomaticDownload", "AutomaticallyInstallMacOSUpdates", "CriticalUpdateInstall"]
        let keys = ["AutomaticCheckEnabled"] + required
        let known = keys.filter { values[$0] != nil }
        guard !known.isEmpty else {
            return makeItem(id: "updates", title: "Automatic updates", category: .updates,
                            severity: .medium, status: .warn,
                            detail: "Could not recognize SoftwareUpdate preference keys in defaults output.",
                            fix: "Check System Settings → General → Software Update.")
        }
        let missing = required.filter { values[$0] == nil }
        let disabled = keys.filter { key in
            guard let value = values[key]?.lowercased() else { return false }
            return !(value == "1" || value == "true" || value == "yes")
        }
        if missing.isEmpty && disabled.isEmpty {
            return makeItem(id: "updates", title: "Automatic updates", category: .updates,
                            severity: .info, status: .pass,
                            detail: "Automatic updates are fully enabled (check, download, install).")
        }
        var detail = ""
        if !missing.isEmpty {
            detail += "Automatic update key(s) missing: \(missing.joined(separator: ", ")). "
        }
        if !disabled.isEmpty {
            detail += "Automatic update setting(s) disabled: \(disabled.joined(separator: ", "))."
        }
        let severity: Severity = disabled.isEmpty ? .low : .medium
        return makeItem(id: "updates", title: "Automatic updates", category: .updates,
                        severity: severity, status: .warn,
                        detail: detail.trimmingCharacters(in: .whitespaces),
                        fix: "Verify in System Settings → General → Software Update.")
    }

    public static func wifiSecurity(runner: SecurityCommandRunner, interface: String? = nil) -> SecurityCheckItem {
        var iface = interface
        if iface == nil {
            let (out, code) = runner.run(SecurityCheckCommands.networksetup, ["-listallhardwareports"])
            guard code == 0 else {
                return skipped("wifi", "Wi-Fi security", .network,
                               "networksetup -listallhardwareports could not run (exit \(code)).")
            }
            guard let discovered = Self.wifiInterface(in: out) else {
                return skipped("wifi", "Wi-Fi security", .network,
                               "No Wi-Fi hardware port found on this machine.")
            }
            iface = discovered
        }
        guard let wifiInterface = iface else {
            return skipped("wifi", "Wi-Fi security", .network, "No Wi-Fi interface to evaluate.")
        }
        let (summaryOut, summaryCode) = runner.run(SecurityCheckCommands.ipconfig, ["getsummary", wifiInterface])
        let summary = summaryCode == 0 ? WiFiSummary(ipconfigSummary: summaryOut) : WiFiSummary()
        let (netOut, netCode) = runner.run(SecurityCheckCommands.networksetup, ["-getairportnetwork", wifiInterface])
        let ssid = summary.ssid ?? (netCode == 0 ? Self.currentSSID(in: netOut) : nil)
        if let security = summary.security {
            return wifiItem(mode: WiFiSecurityMode(security), raw: security, ssid: ssid, source: "ipconfig")
        }
        let (profOut, profCode) = runner.run(SecurityCheckCommands.systemProfiler, ["SPAirPortDataType"])
        let hasCurrentNetwork = profCode == 0
            && profOut.range(of: "current network information:", options: .caseInsensitive) != nil
        guard ssid != nil || hasCurrentNetwork else {
            return skipped("wifi", "Wi-Fi security", .network,
                           "Not currently associated with a Wi-Fi network: nothing to evaluate.")
        }
        guard profCode == 0 else {
            return makeItem(id: "wifi", title: "Wi-Fi security", category: .network,
                            severity: .medium, status: .warn,
                            detail: "Associated with \(networkName(ssid)), but system_profiler could not run (exit \(profCode)), so the security mode is unknown.",
                            fix: "Check System Settings → Wi-Fi → Details for the network's security.")
        }
        let raw = WiFiSummary.securityLine(in: Self.currentNetworkSection(in: profOut))
        return wifiItem(mode: raw.map(WiFiSecurityMode.init) ?? .unknown, raw: raw ?? "", ssid: ssid, source: "system_profiler")
    }

    private static func networkName(_ ssid: String?) -> String {
        ssid.map { "'\($0)'" } ?? "the current network"
    }

    private static func wifiItem(mode: WiFiSecurityMode, raw: String, ssid: String?, source: String) -> SecurityCheckItem {
        let name = networkName(ssid)
        switch mode {
        case .open:
            return makeItem(id: "wifi", title: "Wi-Fi security", category: .network,
                            severity: .high, status: .fail,
                            detail: "Connected to open network \(name): traffic is unencrypted.",
                            fix: "Avoid open Wi-Fi for sensitive traffic; use a WPA2/WPA3 network or a VPN.")
        case .wep:
            return makeItem(id: "wifi", title: "Wi-Fi security", category: .network,
                            severity: .high, status: .fail,
                            detail: "Connected to \(name) with WEP, which is broken and can be read by anyone nearby.",
                            fix: "Switch the network to WPA2 or WPA3; until then use a VPN.")
        case .protected(let label):
            return makeItem(id: "wifi", title: "Wi-Fi security", category: .network,
                            severity: .info, status: .pass,
                            detail: "Connected to \(name) with \(label) protection (\(raw)).")
        case .unknown:
            return makeItem(id: "wifi", title: "Wi-Fi security", category: .network,
                            severity: .medium, status: .warn,
                            detail: "Associated with \(name), but the security mode could not be determined from \(source) output.",
                            fix: "Check System Settings → Wi-Fi → Details for the network's security.")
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

    private static func makeItem(id: String, title: String, category: SecurityCheckCategory,
                                 severity: Severity, status: Status, detail: String,
                                 fix: String? = nil) -> SecurityCheckItem {
        SecurityCheckItem(id: id, title: title, category: category, severity: severity,
                          status: status, detail: detail, fix: fix)
    }

    private static func skipped(_ id: String, _ title: String, _ category: SecurityCheckCategory,
                                _ detail: String) -> SecurityCheckItem {
        makeItem(id: id, title: title, category: category, severity: .info, status: .skipped, detail: detail)
    }

    private static func preview(_ text: String, limit: Int = 120) -> String {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.count > limit ? String(trimmed.prefix(limit)) + "…" : trimmed
    }

    static func currentNetworkSection(in output: String) -> String {
        guard let start = output.range(of: "current network information:", options: .caseInsensitive) else { return output }
        let rest = output[start.upperBound...]
        if let end = rest.range(of: "other local wi-fi networks:", options: .caseInsensitive) {
            return String(rest[..<end.lowerBound])
        }
        return String(rest)
    }

    private static func wifiInterface(in output: String) -> String? {
        var port: String?
        for raw in output.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            let lowered = line.lowercased()
            if lowered.hasPrefix("hardware port:") {
                port = String(line.dropFirst("hardware port:".count)).trimmingCharacters(in: .whitespaces)
            } else if lowered.hasPrefix("device:"), let current = port?.lowercased(),
                      current.contains("wi-fi") || current.contains("airport") {
                let device = String(line.dropFirst("device:".count)).trimmingCharacters(in: .whitespaces)
                if !device.isEmpty { return device }
            }
        }
        return nil
    }

    private static func currentSSID(in output: String) -> String? {
        for raw in output.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard let range = line.range(of: "Current Wi-Fi Network:", options: [.caseInsensitive]) else { continue }
            let ssid = String(line[range.upperBound...]).trimmingCharacters(in: .whitespaces)
            return WiFiSummary.isNamed(ssid) ? ssid : nil
        }
        return nil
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