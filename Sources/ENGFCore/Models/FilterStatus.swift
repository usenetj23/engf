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
        case .active: (tr("Filter active"), tr("Active"))
        case .off: (tr("Filter off: not protecting"), tr("Off##filter"))
        case .monitoringOnly: (tr("Monitoring only: not filtering"), tr("Monitoring"))
        case .unavailable(let reason): (tr("Filter unavailable: \(shown(reason))"), tr("Unavailable"))
        }
    }
}
