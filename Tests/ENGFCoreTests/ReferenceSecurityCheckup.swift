import Foundation
@testable import ENGFCore

enum ReferenceSecurityCheckup {

    static func run(runner: SecurityCommandRunner) -> SecurityCheckupReport {
        var items: [SecurityCheckItem] = []
        items.append(sipStatus(runner: runner))
        items.append(fileVaultStatus(runner: runner))
        items.append(gatekeeperStatus(runner: runner))
        items.append(automaticUpdatesStatus(runner: runner))
        items.append(wifiSecurity(runner: runner))
        return SecurityCheckupReport(items: sortedItems(items))
    }


    static func sipStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.csrutil, ["status"])
        guard code == 0 else {
            return skipped("sip", tr("System Integrity Protection (SIP)"), .system,
                           tr("csrutil status could not run (exit \(Int(code)))."))
        }
        let lowered = out.lowercased()
        let statusLine = lowered.split(separator: "\n")
            .first { $0.contains("system integrity protection status") }.map(String.init) ?? lowered
        if statusLine.contains("custom configuration") {
            if lowered.contains("filesystem protections: disabled") {
                return makeItem(id: "sip", title: tr("System Integrity Protection (SIP)"), category: .system,
                                severity: .critical, status: .fail,
                                detail: tr("System Integrity Protection runs a custom configuration with filesystem protections disabled."),
                                fix: tr("Re-enable SIP from Recovery OS: csrutil enable"))
            }
            return makeItem(id: "sip", title: tr("System Integrity Protection (SIP)"), category: .system,
                            severity: .high, status: .warn,
                            detail: tr("System Integrity Protection runs a custom configuration: some protections are turned off."),
                            fix: tr("Restore the full configuration from Recovery OS: csrutil enable"))
        }
        if statusLine.contains("disabled") {
            return makeItem(id: "sip", title: tr("System Integrity Protection (SIP)"), category: .system,
                            severity: .critical, status: .fail,
                            detail: tr("System Integrity Protection is disabled."),
                            fix: tr("Re-enable SIP from Recovery OS: csrutil enable"))
        }
        if statusLine.contains("enabled") {
            return makeItem(id: "sip", title: tr("System Integrity Protection (SIP)"), category: .system,
                            severity: .info, status: .pass,
                            detail: tr("System Integrity Protection is enabled."))
        }
        return makeItem(id: "sip", title: tr("System Integrity Protection (SIP)"), category: .system,
                        severity: .medium, status: .warn,
                        detail: tr("Unrecognized csrutil output: \(preview(out))"),
                        fix: tr("Verify SIP manually with csrutil status."))
    }

    static func fileVaultStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.fdesetup, ["status"])
        guard code == 0 else {
            return skipped("filevault", tr("FileVault disk encryption"), .system,
                           tr("fdesetup status could not run (exit \(Int(code)))."))
        }
        let lowered = out.lowercased()
        if lowered.contains("off") {
            return makeItem(id: "filevault", title: tr("FileVault disk encryption"), category: .system,
                            severity: .high, status: .fail,
                            detail: tr("FileVault is off: the disk is not encrypted at rest."),
                            fix: tr("Enable in System Settings → Privacy & Security → FileVault."))
        }
        if lowered.contains("filevault is on") {
            return makeItem(id: "filevault", title: tr("FileVault disk encryption"), category: .system,
                            severity: .info, status: .pass,
                            detail: tr("FileVault is on."))
        }
        return makeItem(id: "filevault", title: tr("FileVault disk encryption"), category: .system,
                        severity: .medium, status: .warn,
                        detail: tr("Unrecognized fdesetup output: \(preview(out))"),
                        fix: tr("Verify FileVault manually in System Settings → Privacy & Security."))
    }

    static func gatekeeperStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.spctl, ["--status"])
        guard code == 0 else {
            return skipped("gatekeeper", "Gatekeeper", .system,
                           tr("spctl --status could not run (exit \(Int(code)))."))
        }
        let lowered = out.lowercased()
        if lowered.contains("disabled") {
            return makeItem(id: "gatekeeper", title: "Gatekeeper", category: .system,
                            severity: .high, status: .fail,
                            detail: tr("Gatekeeper is disabled: unsigned software can run."),
                            fix: tr("Re-enable with: spctl --master-enable"))
        }
        if lowered.contains("enabled") {
            return makeItem(id: "gatekeeper", title: "Gatekeeper", category: .system,
                            severity: .info, status: .pass,
                            detail: tr("Gatekeeper assessments are enabled."))
        }
        return makeItem(id: "gatekeeper", title: "Gatekeeper", category: .system,
                        severity: .medium, status: .warn,
                        detail: tr("Unrecognized spctl output: \(preview(out))"),
                        fix: tr("Verify manually with spctl --status."))
    }

    static func automaticUpdatesStatus(runner: SecurityCommandRunner) -> SecurityCheckItem {
        let (out, code) = runner.run(SecurityCheckCommands.defaults,
                                     ["read", SecurityCheckCommands.softwareUpdateDomain])
        guard code == 0 else {
            return skipped("updates", tr("Automatic updates"), .updates,
                           tr("defaults read could not run (exit \(Int(code)))."))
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
            return makeItem(id: "updates", title: tr("Automatic updates"), category: .updates,
                            severity: .medium, status: .warn,
                            detail: tr("Could not recognize SoftwareUpdate preference keys in defaults output."),
                            fix: tr("Check System Settings → General → Software Update."))
        }
        let missing = required.filter { values[$0] == nil }
        let disabled = keys.filter { key in
            guard let value = values[key]?.lowercased() else { return false }
            return !(value == "1" || value == "true" || value == "yes")
        }
        if missing.isEmpty && disabled.isEmpty {
            return makeItem(id: "updates", title: tr("Automatic updates"), category: .updates,
                            severity: .info, status: .pass,
                            detail: tr("Automatic updates are fully enabled (check, download, install)."))
        }
        var details: [String] = []
        if !missing.isEmpty {
            details.append(tr("Automatic update key(s) missing: \(missing.joined(separator: ", "))."))
        }
        if !disabled.isEmpty {
            details.append(tr("Automatic update setting(s) disabled: \(disabled.joined(separator: ", "))."))
        }
        let severity: Severity = disabled.isEmpty ? .low : .medium
        return makeItem(id: "updates", title: tr("Automatic updates"), category: .updates,
                        severity: severity, status: .warn,
                        detail: details.joined(separator: " "),
                        fix: tr("Verify in System Settings → General → Software Update."))
    }

    static func wifiSecurity(runner: SecurityCommandRunner, interface: String? = nil) -> SecurityCheckItem {
        var iface = interface
        if iface == nil {
            let (out, code) = runner.run(SecurityCheckCommands.networksetup, ["-listallhardwareports"])
            guard code == 0 else {
                return skipped("wifi", tr("Wi-Fi security"), .network,
                               tr("networksetup -listallhardwareports could not run (exit \(Int(code)))."))
            }
            guard let discovered = Self.wifiInterface(in: out) else {
                return skipped("wifi", tr("Wi-Fi security"), .network,
                               tr("No Wi-Fi hardware port found on this machine."))
            }
            iface = discovered
        }
        guard let wifiInterface = iface else {
            return skipped("wifi", tr("Wi-Fi security"), .network, tr("No Wi-Fi interface to evaluate."))
        }
        let (summaryOut, summaryCode) = runner.run(SecurityCheckCommands.ipconfig, ["getsummary", wifiInterface])
        let summary = summaryCode == 0 ? ReferenceWiFiSummary(ipconfigSummary: summaryOut) : ReferenceWiFiSummary()
        let (netOut, netCode) = runner.run(SecurityCheckCommands.networksetup, ["-getairportnetwork", wifiInterface])
        let ssid = summary.ssid ?? (netCode == 0 ? Self.currentSSID(in: netOut) : nil)
        if let security = summary.security {
            return wifiItem(mode: ReferenceWiFiSecurityMode(security), raw: security, ssid: ssid, source: "ipconfig")
        }
        let (profOut, profCode) = runner.run(SecurityCheckCommands.systemProfiler, ["SPAirPortDataType"])
        let hasCurrentNetwork = profCode == 0
            && profOut.range(of: "current network information:", options: .caseInsensitive) != nil
        guard ssid != nil || hasCurrentNetwork else {
            return skipped("wifi", tr("Wi-Fi security"), .network,
                           tr("Not currently associated with a Wi-Fi network: nothing to evaluate."))
        }
        guard profCode == 0 else {
            return makeItem(id: "wifi", title: tr("Wi-Fi security"), category: .network,
                            severity: .medium, status: .warn,
                            detail: ssid.map { ssid in tr("Associated with '\(ssid)', but system_profiler could not run (exit \(Int(profCode))), so the security mode is unknown.") }
                                ?? tr("Associated with the current network, but system_profiler could not run (exit \(Int(profCode))), so the security mode is unknown."),
                            fix: tr("Check System Settings → Wi-Fi → Details for the network's security."))
        }
        let raw = ReferenceWiFiSummary.securityLine(in: Self.currentNetworkSection(in: profOut))
        return wifiItem(mode: raw.map(ReferenceWiFiSecurityMode.init) ?? .unknown, raw: raw ?? "", ssid: ssid, source: "system_profiler")
    }

    private static func wifiItem(mode: ReferenceWiFiSecurityMode, raw: String, ssid: String?, source: String) -> SecurityCheckItem {
        switch mode {
        case .open:
            return makeItem(id: "wifi", title: tr("Wi-Fi security"), category: .network,
                            severity: .high, status: .fail,
                            detail: ssid.map { ssid in tr("Connected to open network '\(ssid)': traffic is unencrypted.") }
                                ?? tr("The current network is open: traffic is unencrypted."),
                            fix: tr("Avoid open Wi-Fi for sensitive traffic; use a WPA2/WPA3 network or a VPN."))
        case .wep:
            return makeItem(id: "wifi", title: tr("Wi-Fi security"), category: .network,
                            severity: .high, status: .fail,
                            detail: ssid.map { ssid in tr("Connected to '\(ssid)' with WEP, which is broken and can be read by anyone nearby.") }
                                ?? tr("Connected to the current network with WEP, which is broken and can be read by anyone nearby."),
                            fix: tr("Switch the network to WPA2 or WPA3; until then use a VPN."))
        case .protected(let label):
            return makeItem(id: "wifi", title: tr("Wi-Fi security"), category: .network,
                            severity: .info, status: .pass,
                            detail: ssid.map { ssid in tr("Connected to '\(ssid)' with \(label) protection (\(raw)).") }
                                ?? tr("Connected to the current network with \(label) protection (\(raw))."))
        case .unknown:
            return makeItem(id: "wifi", title: tr("Wi-Fi security"), category: .network,
                            severity: .medium, status: .warn,
                            detail: ssid.map { ssid in tr("Associated with '\(ssid)', but the security mode could not be determined from \(source) output.") }
                                ?? tr("Associated with the current network, but the security mode could not be determined from \(source) output."),
                            fix: tr("Check System Settings → Wi-Fi → Details for the network's security."))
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
        let start = output.range(of: "current network information:", options: .caseInsensitive)
        let rest = output[(start?.upperBound ?? output.startIndex)...]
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
            return ReferenceWiFiSummary.isNamed(ssid) ? ssid : nil
        }
        return nil
    }
}

enum ReferenceWiFiSecurityMode: Equatable, Sendable {
    case open
    case wep
    case protected(String)
    case unknown

    init(_ raw: String) {
        let words = Set(raw.lowercased().split { !$0.isLetter && !$0.isNumber }.map(String.init))
        if words.isEmpty {
            self = .unknown
        } else if words.contains("owe") || (words.contains("enhanced") && words.contains("open")) {
            self = .protected("Enhanced Open (OWE)")
        } else if words.contains("wep") {
            self = .wep
        } else if !words.isDisjoint(with: ["none", "open"]) {
            self = .open
        } else if !words.isDisjoint(with: ["sae", "wpa3"]) {
            self = .protected("WPA3")
        } else if !words.isDisjoint(with: ["wpa2", "rsn"]) {
            self = .protected("WPA2")
        } else if !words.isDisjoint(with: ["wpa", "psk", "eap", "enterprise", "personal", "8021x"]) {
            self = .protected("WPA")
        } else {
            self = .unknown
        }
    }
}

struct ReferenceWiFiSummary: Equatable, Sendable {
    var ssid: String?
    var security: String?

    init(ssid: String? = nil, security: String? = nil) {
        self.ssid = ssid
        self.security = security
    }

    init(ipconfigSummary output: String) {
        let ssid = Self.value(of: "SSID", in: output)
        self.init(ssid: ssid.flatMap { Self.isNamed($0) ? $0 : nil },
                  security: Self.worst(in: output, separator: " : "))
    }

    static func securityLine(in output: String) -> String? {
        worst(in: output, separator: ":")
    }

    private static func worst(in output: String, separator: String) -> String? {
        let all = output.split(whereSeparator: \.isNewline).compactMap { raw -> String? in
            let line = raw.trimmingCharacters(in: .whitespaces), bare = separator.trimmingCharacters(in: .whitespaces)
            if line.lowercased().hasPrefix("security"), line.dropFirst(8).trimmingCharacters(in: .whitespaces) == bare,
               separator == ":" || line.hasSuffix(" :") { return "" }
            guard let range = line.range(of: separator),
                  line[..<range.lowerBound].trimmingCharacters(in: .whitespaces).caseInsensitiveCompare("Security") == .orderedSame else { return nil }
            return line[range.upperBound...].trimmingCharacters(in: .whitespaces)
        }
        guard all.contains(where: { !$0.isEmpty }) else { return nil }
        func rank(_ text: String) -> Int {
            switch ReferenceWiFiSecurityMode(text) {
            case .open, .wep: 0
            case .protected: 2
            case .unknown: 1
            }
        }
        return all.enumerated().min { (rank($0.element), $0.offset) < (rank($1.element), $1.offset) }?.element
    }

    static func isNamed(_ ssid: String) -> Bool {
        let trimmed = ssid.trimmingCharacters(in: .whitespaces)
        return !trimmed.isEmpty && trimmed.lowercased() != "<redacted>"
    }

    private static func value(of key: String, in output: String, separator: String = " : ") -> String? {
        for raw in output.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard let range = line.range(of: separator) else { continue }
            let name = line[..<range.lowerBound].trimmingCharacters(in: .whitespaces)
            guard name.caseInsensitiveCompare(key) == .orderedSame else { continue }
            let value = line[range.upperBound...].trimmingCharacters(in: .whitespaces)
            return value.isEmpty ? nil : value
        }
        return nil
    }
}
