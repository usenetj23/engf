import Foundation

enum WiFiSecurityMode: Equatable, Sendable {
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

struct WiFiSummary: Equatable, Sendable {
    var ssid: String?
    var security: String?

    init(ssid: String? = nil, security: String? = nil) {
        self.ssid = ssid
        self.security = security
    }

    init(ipconfigSummary output: String) {
        let ssid = Self.value(of: "SSID", in: output)
        self.init(ssid: ssid.flatMap { Self.isNamed($0) ? $0 : nil },
                  security: Self.value(of: "Security", in: output))
    }

    static func securityLine(in output: String) -> String? {
        value(of: "Security", in: output, separator: ":")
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
