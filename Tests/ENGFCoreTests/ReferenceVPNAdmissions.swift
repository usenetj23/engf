import Foundation

struct ReferenceVPNAdmissions: Sendable {
    static let capacity = 4_096
    static let grace: TimeInterval = 2
    static let heldSeconds: TimeInterval = 900
    static let declinedSeconds: TimeInterval = 60

    private struct Admission: Sendable {
        var noted: TimeInterval
        var letThrough: TimeInterval?
    }

    private var admitted: [UUID: Admission] = [:]
    private var declined: [UUID: TimeInterval] = [:]

    var pending: Int { admitted.count }
    var isEmpty: Bool { admitted.isEmpty && declined.isEmpty }

    mutating func admit(_ id: UUID, at now: TimeInterval) -> Bool {
        if admitted[id] == nil, admitted.count >= Self.capacity {
            admitted = admitted.filter { !Self.isStale($0.value, at: now) }
            guard admitted.count < Self.capacity else { return false }
        }
        admitted[id] = Admission(noted: now, letThrough: nil)
        return true
    }

    mutating func letThrough(_ id: UUID, at now: TimeInterval) {
        guard admitted[id] != nil, admitted[id]?.letThrough == nil else { return }
        admitted[id]?.letThrough = now
    }

    func isAdmitted(_ id: UUID) -> Bool { admitted[id] != nil }

    mutating func take(_ id: UUID) -> Bool {
        admitted.removeValue(forKey: id) != nil
    }

    mutating func noteDeclined(_ id: UUID, at now: TimeInterval) {
        if declined[id] == nil, declined.count >= Self.capacity {
            declined = declined.filter { (now - $0.value) < Self.declinedSeconds }
            if declined.count >= Self.capacity, let oldest = declined.min(by: { $0.value < $1.value })?.key {
                declined.removeValue(forKey: oldest)
            }
        }
        declined[id] = now
    }

    mutating func takeDecline(_ id: UUID) -> Bool {
        declined.removeValue(forKey: id) != nil
    }

    mutating func forget(_ id: UUID) {
        admitted[id] = nil
        declined[id] = nil
    }

    mutating func overdue(at now: TimeInterval) -> [UUID] {
        let late = admitted.filter { $0.value.letThrough.map { (now - $0) >= Self.grace } ?? false }.map(\.key)
        late.forEach { admitted[$0] = nil }
        admitted = admitted.filter { !Self.isStale($0.value, at: now) }
        declined = declined.filter { (now - $0.value) < Self.declinedSeconds }
        return late
    }

    private static func isStale(_ admission: Admission, at now: TimeInterval) -> Bool {
        admission.letThrough == nil && (now - admission.noted) >= heldSeconds
    }
}
