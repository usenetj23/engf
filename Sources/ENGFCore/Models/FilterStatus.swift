import Foundation

public enum FilterStatus: Sendable, Codable, Hashable {
    case active
    case off
    case monitoringOnly
    case unavailable(reason: String)

    public var isFiltering: Bool { self == .active }
    public var isLive: Bool {
        switch self { case .active, .monitoringOnly: true; case .off, .unavailable: false }
    }

    public var text: String {
        switch self {
        case .active: "Filter active"
        case .off: "Filter off: not protecting"
        case .monitoringOnly: "Monitoring only: not filtering"
        case .unavailable(let reason): "Filter unavailable: \(reason)"
        }
    }
    public var shortText: String {
        switch self { case .active: "Active"; case .off: "Off"; case .monitoringOnly: "Monitoring"; case .unavailable: "Unavailable" }
    }
}
