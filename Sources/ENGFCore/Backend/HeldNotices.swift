import Foundation

public struct HeldNotices: Sendable {
    static let revertLimit = 8
    private var notices: [FilterIPC.Event] = []

    public init() {}

    public var isEmpty: Bool { notices.isEmpty }

    public mutating func keep(_ event: FilterIPC.Event) -> Bool {
        switch event {
        case .configurationFault(let fault):
            notices.removeAll { if case .configurationFault(let old) = $0 { old.kind == fault.kind } else { false } }
            notices.append(event)
        case .configurationReverted:
            notices.append(event)
            let reverts = notices.indices.filter { if case .configurationReverted = notices[$0] { true } else { false } }
            if let oldest = reverts.first, reverts.count > Self.revertLimit { notices.remove(at: oldest) }
        default:
            return false
        }
        return true
    }

    public mutating func take() -> [FilterIPC.Event] {
        defer { notices.removeAll() }
        return notices
    }
}
