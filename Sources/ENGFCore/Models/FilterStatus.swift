import Foundation

public enum FilterStatus: Sendable, Codable, Hashable {
    case active
    case off
    case monitoringOnly
    case unavailable(reason: String)

    public var isFiltering: Bool { self == .active }
    public var isLive: Bool { self == .active || self == .monitoringOnly }

    public var text: String { words.line }
    public var shortText: String { words.word }

    private var words: (line: String, word: String) {
        switch self {
        case .active: ("Filter active", "Active")
        case .off: ("Filter off: not protecting", "Off")
        case .monitoringOnly: ("Monitoring only: not filtering", "Monitoring")
        case .unavailable(let reason): ("Filter unavailable: \(reason)", "Unavailable")
        }
    }
}
