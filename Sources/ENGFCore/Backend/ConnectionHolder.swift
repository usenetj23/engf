import Foundation

public struct ConnectionHolder: Sendable {
    public enum Answer: Sendable, Equatable {
        case adopted
        case alreadyHeld
        case refused
    }

    private var holder: (id: ObjectIdentifier, session: Int32)?

    public init() {}

    public mutating func register(_ id: ObjectIdentifier, session: Int32) -> Answer {
        if let holder {
            if holder.id == id { return .alreadyHeld }
            if holder.session != session { return .refused }
        }
        holder = (id, session)
        return .adopted
    }

    public mutating func ended(_ id: ObjectIdentifier) -> Bool {
        guard holds(id) else { return false }
        holder = nil
        return true
    }

    public func holds(_ id: ObjectIdentifier) -> Bool { holder?.id == id }
}
