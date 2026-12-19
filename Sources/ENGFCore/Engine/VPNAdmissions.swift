import Foundation

public struct VPNAdmissions: Sendable {
    public static let capacity = 4_096
    public static let grace: TimeInterval = 2
    public static let heldSeconds: TimeInterval = 600
    public static let declinedSeconds: TimeInterval = 60

    private struct Admission: Sendable {
        var noted: Date
        var letThrough: Date?
    }

    private var admitted: [UUID: Admission] = [:]
    private var declined: [UUID: Date] = [:]

    public init() {}

    public var pending: Int { admitted.count }
    public var isEmpty: Bool { admitted.isEmpty && declined.isEmpty }

    public mutating func admit(_ id: UUID, at now: Date) -> Bool {
        if admitted[id] == nil, admitted.count >= Self.capacity {
            admitted = admitted.filter { !Self.isStale($0.value, at: now) }
            guard admitted.count < Self.capacity else { return false }
        }
        admitted[id] = Admission(noted: now, letThrough: nil)
        return true
    }

    public mutating func letThrough(_ id: UUID, at now: Date) {
        guard admitted[id] != nil, admitted[id]?.letThrough == nil else { return }
        admitted[id]?.letThrough = now
    }

    public func isAdmitted(_ id: UUID) -> Bool { admitted[id] != nil }

    public mutating func take(_ id: UUID) -> Bool {
        admitted.removeValue(forKey: id) != nil
    }

    public mutating func noteDeclined(_ id: UUID, at now: Date) {
        if declined[id] == nil, declined.count >= Self.capacity {
            declined = declined.filter { now.timeIntervalSince($0.value) < Self.declinedSeconds }
            if declined.count >= Self.capacity, let oldest = declined.min(by: { $0.value < $1.value })?.key {
                declined.removeValue(forKey: oldest)
            }
        }
        declined[id] = now
    }

    public mutating func takeDecline(_ id: UUID) -> Bool {
        declined.removeValue(forKey: id) != nil
    }

    public mutating func forget(_ id: UUID) {
        admitted[id] = nil
        declined[id] = nil
    }

    public mutating func overdue(at now: Date) -> [UUID] {
        let late = admitted.filter { $0.value.letThrough.map { now.timeIntervalSince($0) >= Self.grace } ?? false }.map(\.key)
        late.forEach { admitted[$0] = nil }
        admitted = admitted.filter { !Self.isStale($0.value, at: now) }
        declined = declined.filter { now.timeIntervalSince($0.value) < Self.declinedSeconds }
        return late
    }

    private static func isStale(_ admission: Admission, at now: Date) -> Bool {
        admission.letThrough == nil && now.timeIntervalSince(admission.noted) >= heldSeconds
    }
}
