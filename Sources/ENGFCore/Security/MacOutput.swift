import Foundation

enum MacCheckup: UInt8 {
    case integrity, fileVault, gatekeeper, updates
}

enum MacCheckMeaning: UInt8 {
    case didNotRun, unrecognized, on, off, partlyOff, filesystemOff, incomplete
}

struct MacCheckAnswer {
    var status = Status.warn
    var severity = Severity.medium
    var meaning = MacCheckMeaning.unrecognized
    var missing: [String] = []
    var switchedOff: [String] = []

    init(_ check: MacCheckup, output: String?) {
        let answer = Tool.macCheckup.read({ $0.byte(check.rawValue); $0.optionalExactText(output) }) { reader -> MacCheckAnswer? in
            guard let status = Status(place: reader.number()), let severity = Severity(place: reader.number()),
                  let meaning = reader.number(UInt8.self).flatMap(MacCheckMeaning.init),
                  let missing = reader.list({ $0.text() }), let switchedOff = reader.list({ $0.text() }) else { return nil }
            return MacCheckAnswer(status: status, severity: severity, meaning: meaning, missing: missing, switchedOff: switchedOff)
        }
        if let answer { self = answer }
    }

    private init(status: Status, severity: Severity, meaning: MacCheckMeaning, missing: [String], switchedOff: [String]) {
        (self.status, self.severity, self.meaning, self.missing, self.switchedOff) = (status, severity, meaning, missing, switchedOff)
    }
}

enum WiFiMeaning: UInt8 {
    case askProfiler, notJoined, profilerFailed, open, wep, protected, unknown
}

struct WiFiAnswer {
    var status = Status.warn
    var severity = Severity.medium
    var meaning = WiFiMeaning.unknown
    var network: String?
    var label = ""
    var printed = ""

    enum Profiler {
        case notAsked, failed, printed(String)
    }

    static func port(in output: String) -> String? {
        Tool.wiFiPort.read({ $0.exactText(output) }) { $0.text() }
    }

    init(ipconfig: String?, networksetup: String?, profiler: Profiler) {
        var reader = WireReader(Tool.wiFi.bytes {
            $0.optionalExactText(ipconfig)
            $0.optionalExactText(networksetup)
            switch profiler {
            case .notAsked: $0.byte(0)
            case .failed: $0.byte(1)
            case .printed(let output): $0.byte(2); $0.exactText(output)
            }
        })
        guard let status = Status(place: reader.number()), let severity = Severity(place: reader.number()),
              let meaning = reader.number(UInt8.self).flatMap(WiFiMeaning.init),
              let network = reader.optionalText(), let label = reader.text(), let printed = reader.text() else { return }
        (self.status, self.severity, self.meaning, self.network, self.label, self.printed) = (status, severity, meaning, network, label, printed)
    }
}

enum MacSettingSource: UInt8 {
    case firewall, stealthMode, blockAll, signedDownloads, smbGuest, printers, remoteManagement, exports
    case airDrop
    case sshLogins

    func states(_ output: String) -> [MacSettingState] {
        Tool.macSetting.bytes { $0.byte(rawValue); $0.exactText(output) }.map { $0 == 0 ? .on : $0 == 1 ? .off : .unknown }
    }

    func state(_ output: String) -> MacSettingState { states(output).first ?? .unknown }

    func state(_ result: (stdout: String, exitCode: Int32)) -> MacSettingState {
        result.exitCode == 0 ? state(result.stdout) : .unknown
    }
}

private extension CaseIterable where AllCases == [Self] {
    init?(place: UInt8?) {
        guard let place, Int(place) < Self.allCases.count else { return nil }
        self = Self.allCases[Int(place)]
    }
}
