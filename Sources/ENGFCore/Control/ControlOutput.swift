import Foundation

public enum ControlValue: Equatable, Sendable {
    case text(String)
    case number(Int64)
    case decimal(Double)
    case flag(Bool)
    case none
    case list([ControlValue])
    case object([String: ControlValue])

    var plain: String {
        switch self {
        case .text(let text): text.replacingOccurrences(of: "\t", with: " ").replacingOccurrences(of: "\n", with: " ")
        case .number(let number): String(number)
        case .decimal(let number): String(number)
        case .flag(let on): on ? "yes" : "no"
        case .none: ""
        case .list(let values): values.map(\.plain).joined(separator: ",")
        case .object(let fields): fields.keys.sorted().map { "\($0)=\(fields[$0]?.plain ?? "")" }.joined(separator: ",")
        }
    }

    var foundation: Any {
        switch self {
        case .text(let text): text
        case .number(let number): number
        case .decimal(let number): number
        case .flag(let on): on
        case .none: NSNull()
        case .list(let values): values.map(\.foundation)
        case .object(let fields): fields.mapValues(\.foundation)
        }
    }
}

public enum ControlOutput {
    public static func table(columns: [String], rows: [[ControlValue]], json: Bool) -> String {
        if json {
            let objects = rows.map { row in Dictionary(uniqueKeysWithValues: zip(columns, row).map { ($0, $1.foundation) }) }
            return encode(objects)
        }
        return rows.map { $0.map(\.plain).joined(separator: "\t") }.joined(separator: "\n")
    }

    public static func record(_ fields: [(String, ControlValue)], json: Bool) -> String {
        if json { return encode(Dictionary(fields.map { ($0, $1.foundation) }, uniquingKeysWith: { first, _ in first })) }
        return fields.map { "\($0.0)\t\($0.1.plain)" }.joined(separator: "\n")
    }

    public static func encode(_ value: Any) -> String {
        guard JSONSerialization.isValidJSONObject(value),
              let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
        else { return "null" }
        return String(decoding: data, as: UTF8.self)
    }
}

public enum ControlMask {
    public static func secret(_ value: String) -> String { value.isEmpty ? "not set" : "set" }

    public static func url(_ value: String) -> String {
        guard !value.isEmpty else { return "not set" }
        guard let parts = URLComponents(string: value), let scheme = parts.scheme, let host = parts.host else { return "set" }
        return "\(scheme)://\(host)"
    }
}

public enum ControlValues {
    public static func seconds(_ text: String, maximum: Int) -> Int? {
        guard let unit = text.last.flatMap({ ["m": 60, "h": 3_600, "d": 86_400, "w": 604_800][$0] }),
              let count = Int(text.dropLast()), count > 0, count <= maximum / unit else { return nil }
        return count * unit
    }

    private static let weekdayNames = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]
    private static let fullWeekdayNames = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"]

    public static func weekdays(_ text: String) -> Set<Int>? {
        let words = list(text).map { $0.lowercased() }
        if words.isEmpty || words == ["all"] { return [] }
        var days = Set<Int>()
        for word in words {
            guard let index = weekdayNames.firstIndex(of: String(word.prefix(3))),
                  word.count == 3 || word == fullWeekdayNames[index] else { return nil }
            days.insert(index + 1)
        }
        return days
    }

    public static func weekdayText(_ days: Set<Int>) -> String {
        days.isEmpty ? "all" : days.sorted().compactMap { weekdayNames.indices.contains($0 - 1) ? weekdayNames[$0 - 1] : nil }.joined(separator: ",")
    }

    public static func windows(_ text: String) -> [Schedule.Window]? {
        var out: [Schedule.Window] = []
        for part in list(text) {
            let ends = part.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
            guard ends.count == 2, let start = minutes(ends[0]), let end = minutes(ends[1]), start != end else { return nil }
            out.append(.init(start: start, end: end))
        }
        return out.count <= 24 ? out : nil
    }

    public static func windowText(_ window: Schedule.Window) -> String { "\(clock(window.start))-\(clock(window.end))" }

    private static func minutes(_ text: String) -> Int? {
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2, parts[0].count <= 2, parts[1].count == 2, let hour = Int(parts[0]), let minute = Int(parts[1]),
              (0...23).contains(hour), (0...59).contains(minute) else { return nil }
        return hour * 60 + minute
    }

    private static func clock(_ minutes: Int) -> String { String(format: "%02d:%02d", minutes / 60, minutes % 60) }

    public static func list(_ text: String) -> [String] {
        text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    public static func flag(_ text: String) -> Bool? { text == "on" ? true : text == "off" ? false : nil }
}

public struct ControlSetting: Sendable {
    public enum Kind: Sendable { case flag, number(ClosedRange<Int>), secret, url }

    public let name: String
    public let kind: Kind
    public let isWritable: Bool
    let read: @Sendable (AppSettings) -> ControlValue
    let write: @Sendable (inout AppSettings, ControlValue) -> Void

    private init(_ name: String, _ kind: Kind, writable: Bool, read: @escaping @Sendable (AppSettings) -> ControlValue,
                 write: @escaping @Sendable (inout AppSettings, ControlValue) -> Void = { _, _ in }) {
        self.name = name; self.kind = kind; self.isWritable = writable; self.read = read; self.write = write
    }

    private static func flag(_ name: String, _ path: WritableKeyPath<AppSettings, Bool> & Sendable) -> ControlSetting {
        .init(name, .flag, writable: true, read: { .flag($0[keyPath: path]) }, write: { settings, value in
            if case .flag(let on) = value { settings[keyPath: path] = on }
        })
    }

    private static func number(_ name: String, _ range: ClosedRange<Int>, _ path: WritableKeyPath<AppSettings, Int> & Sendable) -> ControlSetting {
        .init(name, .number(range), writable: true, read: { .number(Int64($0[keyPath: path])) }, write: { settings, value in
            if case .number(let number) = value { settings[keyPath: path] = Int(number) }
        })
    }

    private static func secret(_ name: String, _ path: KeyPath<AppSettings, String> & Sendable) -> ControlSetting {
        .init(name, .secret, writable: false, read: { .text(ControlMask.secret($0[keyPath: path])) })
    }

    private static func url(_ name: String, _ path: KeyPath<AppSettings, String> & Sendable) -> ControlSetting {
        .init(name, .url, writable: false, read: { .text(ControlMask.url($0[keyPath: path])) })
    }

    public static let all: [ControlSetting] = [
        flag("notifications", \.notificationsEnabled), flag("dns-protection", \.dnsProtectionEnabled),
        flag("show-alerts", \.showAlerts), flag("play-alert-sound", \.playAlertSound),
        flag("notify-on-prompts", \.notifyOnPrompts), flag("notify-on-threats", \.notifyOnThreats),
        flag("auto-update-blocklists", \.autoUpdateBlocklists), flag("review-blocklist-updates", \.reviewBlocklistUpdates),
        flag("auto-lockdown-on-critical", \.autoLockdownOnCritical), flag("resolve-host-names", \.resolveHostNames),
        flag("allow-incoming-from-local-network", \.allowIncomingFromLocalNetwork),
        flag("switch-profiles-automatically", \.switchProfilesAutomatically), flag("volume-baseline", \.volumeBaselineEnabled),
        flag("spoof-detection", \.spoofDetectionEnabled), flag("mark-auto-rules-unapproved", \.markAutoRulesUnapproved),
        number("history-retention-days", 1...3_650, \.historyRetentionDays), number("alert-timeout", RuleEngine.Configuration.alertTimeouts, \.alertTimeout),
        number("unused-rule-days", 1...3_650, \.unusedRuleDays),
        .init("dns-upstream", .url, writable: false, read: { .text(ControlMask.url($0.dnsUpstreamURL)) }),
        url("webhook-url", \.webhookURL), secret("threat-intel-key", \.threatIntelAPIKey), secret("shodan-key", \.shodanAPIKey), secret("openhash-token", \.openHashToken),
        secret("censys-token", \.censysToken), secret("urlscan-key", \.urlscanAPIKey),
    ]

    public static func named(_ name: String) -> ControlSetting? { all.first { $0.name == name } }

    public func value(in settings: AppSettings) -> ControlValue { read(settings) }

    public var rangeText: String {
        switch kind {
        case .flag: "on or off"
        case .number(let range): "\(range.lowerBound) to \(range.upperBound)"
        case .secret, .url: "read only"
        }
    }

    public func applying(_ text: String, to settings: AppSettings) -> Result<AppSettings, ControlSettingError> {
        guard isWritable else { return .failure(.readOnly(name)) }
        var updated = settings
        switch kind {
        case .flag:
            guard let on = ControlValues.flag(text) else { return .failure(.invalid(name, rangeText)) }
            write(&updated, .flag(on))
        case .number(let range):
            guard text.count <= 6, let number = Int(text), range.contains(number) else { return .failure(.invalid(name, rangeText)) }
            write(&updated, .number(Int64(number)))
        case .secret, .url: return .failure(.readOnly(name))
        }
        return .success(updated)
    }
}

public enum ControlSettingError: Error, Equatable, Sendable {
    case readOnly(String), invalid(String, String)
    public var message: String {
        switch self {
        case .readOnly(let name): "\(name) cannot be changed from the command line."
        case .invalid(let name, let allowed): "\(name) takes \(allowed)."
        }
    }
}

public extension ControlValue {
    init(json: Any) {
        switch json {
        case let text as String: self = .text(text)
        case let number as NSNumber where CFGetTypeID(number) == CFBooleanGetTypeID(): self = .flag(number.boolValue)
        case let number as NSNumber: self = number.doubleValue == number.doubleValue.rounded() ? .number(number.int64Value) : .decimal(number.doubleValue)
        case let list as [Any]: self = .list(list.map(ControlValue.init(json:)))
        case let fields as [String: Any]: self = .object(fields.mapValues(ControlValue.init(json:)))
        default: self = .none
        }
    }

    init<T: Encodable>(encoding value: T) {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(value), let any = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) else {
            self = .none
            return
        }
        self.init(json: any)
    }
}
