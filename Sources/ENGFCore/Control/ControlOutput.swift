import ENGFRust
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
        case .text(let text): ControlOutput.line(text)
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
    public static func line(_ text: String) -> String { text.throughLibrary { engf_plain_name($0, $1, $2, $3) } }

    static func plain(_ entry: LogEntry) -> LogEntry {
        var plain = entry
        for path in [\LogEntry.appName, \.host, \.ip, \.interface, \.country, \.reason, \.bundleID, \.path, \.signature, \.startedBy] {
            plain[keyPath: path] = line(entry[keyPath: path])
        }
        plain.startedFrom = entry.startedFrom.map(line)
        return plain
    }

    public static func log(_ entries: [LogEntry], header: Bool = true) -> String { LogEntry.csv(entries.map(plain), header: header) }

    public static func findings(_ alerts: [SecurityAlert], state: @escaping (SecurityAlert) -> String) -> String {
        let plain = alerts.map { alert in
            var plain = alert
            (plain.message, plain.entity, plain.appNames) = (line(alert.message), line(alert.entity), alert.appNames.map(line))
            return plain
        }
        return String(decoding: AlertExport.data(plain, as: .csv, state: state), as: UTF8.self)
    }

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
        return escaped(String(decoding: data, as: UTF8.self))
    }

    public static func escaped(_ json: String) -> String { json.throughLibrary { engf_escaped_json($0, $1, $2, $3) } }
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
        var answer = ControlLibrary.seconds.ask { $0.number(Int64(maximum)); $0.exactText(text) }
        return answer?.number(Int64.self).map(Int.init)
    }

    public static func weekdays(_ text: String) -> Set<Int>? {
        var answer = ControlLibrary.weekdays.ask { $0.exactText(text) }
        return answer?.raw().map { Set($0.map(Int.init)) }
    }

    public static func weekdayText(_ days: Set<Int>) -> String {
        let names = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]
        return days.isEmpty ? "all" : days.sorted().compactMap { names.indices.contains($0 - 1) ? names[$0 - 1] : nil }.joined(separator: ",")
    }

    public static func windows(_ text: String) -> [Schedule.Window]? {
        var answer = ControlLibrary.windows.ask { $0.exactText(text) }
        return answer?.list { wire in
            guard let start = wire.number(Int64.self), let end = wire.number(Int64.self) else { return nil }
            return .init(start: Int(start), end: Int(end))
        }
    }

    public static func windowText(_ window: Schedule.Window) -> String { "\(clock(window.start))-\(clock(window.end))" }

    private static func clock(_ minutes: Int) -> String { String(format: "%02d:%02d", minutes / 60, minutes % 60) }

    public static func list(_ text: String) -> [String]? {
        var answer = ControlLibrary.list.ask { $0.exactText(text) }
        return answer?.list { $0.text() }
    }

    public static func flag(_ text: String) -> Bool? { text == "on" ? true : text == "off" ? false : nil }
}

public struct ControlSetting: Sendable {
    private enum Place: Sendable {
        case flag(WritableKeyPath<AppSettings, Bool> & Sendable), number(WritableKeyPath<AppSettings, Int> & Sendable)
        case secret(KeyPath<AppSettings, String> & Sendable), url(KeyPath<AppSettings, String> & Sendable)
    }

    public let name: String
    public let rangeText: String
    public let isWritable: Bool
    private let place: Place

    private static let places: [String: Place] = [
        "notifications": .flag(\.notificationsEnabled), "dns-protection": .flag(\.dnsProtectionEnabled), "show-alerts": .flag(\.showAlerts),
        "block-when-closed": .flag(\.blocksWhenClosed), "play-alert-sound": .flag(\.playAlertSound), "notify-on-prompts": .flag(\.notifyOnPrompts),
        "notify-on-threats": .flag(\.notifyOnThreats), "auto-update-blocklists": .flag(\.autoUpdateBlocklists),
        "review-blocklist-updates": .flag(\.reviewBlocklistUpdates), "auto-lockdown-on-critical": .flag(\.autoLockdownOnCritical),
        "resolve-host-names": .flag(\.resolveHostNames), "allow-incoming-from-local-network": .flag(\.allowIncomingFromLocalNetwork),
        "switch-profiles-automatically": .flag(\.switchProfilesAutomatically), "volume-baseline": .flag(\.volumeBaselineEnabled),
        "spoof-detection": .flag(\.spoofDetectionEnabled), "mark-auto-rules-unapproved": .flag(\.markAutoRulesUnapproved),
        "history-retention-days": .number(\.historyRetentionDays), "alert-timeout": .number(\.alertTimeout), "unused-rule-days": .number(\.unusedRuleDays),
        "dns-upstream": .url(\.dnsUpstreamURL), "webhook-url": .url(\.webhookURL), "threat-intel-key": .secret(\.threatIntelAPIKey),
        "shodan-key": .secret(\.shodanAPIKey), "openhash-token": .secret(\.openHashToken), "censys-token": .secret(\.censysToken),
        "urlscan-key": .secret(\.urlscanAPIKey),
    ]

    public static let all: [ControlSetting] = {
        var answer = ControlLibrary.settings.ask()
        return answer?.list { wire -> ControlSetting? in
            guard let name = wire.text(), let range = wire.text(), let isWritable = wire.flag(), let place = places[name] else { return nil }
            return ControlSetting(name: name, rangeText: range, isWritable: isWritable, place: place)
        } ?? []
    }()

    public static func named(_ name: String) -> ControlSetting? { all.first { $0.name == name } }

    public func value(in settings: AppSettings) -> ControlValue {
        switch place {
        case .flag(let path): .flag(settings[keyPath: path])
        case .number(let path): .number(Int64(settings[keyPath: path]))
        case .secret(let path): .text(ControlMask.secret(settings[keyPath: path]))
        case .url(let path): .text(ControlMask.url(settings[keyPath: path]))
        }
    }

    public func applying(_ text: String, to settings: AppSettings) -> Result<AppSettings, ControlCall.Problem> {
        ControlLibrary.value.judge { $0.exactText(name); $0.exactText(text) }.flatMap { answer in
            var answer = answer, updated = settings
            guard let value = answer.number(Int64.self) else { return .failure(.unknown) }
            switch place {
            case .flag(let path): updated[keyPath: path] = value == 1
            case .number(let path): updated[keyPath: path] = Int(value)
            case .secret, .url: return .failure(.unknown)
            }
            return .success(updated)
        }
    }

    public func loosens(from old: AppSettings, to new: AppSettings) -> Bool {
        let before = value(in: old), after = value(in: new)
        guard before != after else { return false }
        var answer = ControlLibrary.loosens.ask { $0.exactText(name); $0.number(before.whole); $0.number(after.whole) }
        return answer?.flag() ?? true
    }
}

private extension ControlValue {
    var whole: Int64 {
        switch self {
        case .flag(let on): on ? 1 : 0
        case .number(let number): number
        default: 0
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
