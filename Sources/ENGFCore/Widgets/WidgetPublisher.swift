import Foundation

public struct WidgetPublishThrottle: Sendable {
    public static let minimumInterval: TimeInterval = 30
    private var lastWrite: Date?
    private var lastKey: String?

    public init() {}

    public mutating func shouldPublish(now: Date, key: String) -> Bool {
        defer { lastKey = key }
        guard let lastWrite, let lastKey else { return true }
        return key != lastKey || now < lastWrite || now.timeIntervalSince(lastWrite) >= Self.minimumInterval
    }

    public mutating func didWrite(at now: Date) { lastWrite = now }
    public mutating func reset() { lastWrite = nil; lastKey = nil }
}

public final class WidgetPublisher {
    private let directory: URL
    private let reload: @Sendable () -> Void
    private var throttle = WidgetPublishThrottle()
    private var history: [WidgetSnapshot.RatePoint]
    private var received = 0.0, sent = 0.0, samples = 0
    public private(set) var lastError: String?

    public init(directory: URL, now: Date = Date(), reload: @escaping @Sendable () -> Void) {
        self.directory = directory
        self.reload = reload
        history = WidgetSnapshotStore.read(from: directory).map { WidgetSnapshot.history($0.history, adding: nil, now: now) } ?? []
    }

    public func observeRate(received: Double, sent: Double) {
        self.received += max(0, received); self.sent += max(0, sent); samples += 1
    }

    public func wouldPublish(now: Date, key: String) -> Bool {
        var copy = throttle
        return copy.shouldPublish(now: now, key: key)
    }

    @discardableResult
    public func publish(_ snapshot: WidgetSnapshot, key: String, now: Date) -> Bool {
        guard throttle.shouldPublish(now: now, key: key) else { return false }
        var snapshot = snapshot
        var point: WidgetSnapshot.RatePoint?
        if !snapshot.isContentHidden, samples > 0 {
            point = WidgetSnapshot.RatePoint(at: now, bytesIn: UInt64(received / Double(samples)), bytesOut: UInt64(sent / Double(samples)))
        }
        history = WidgetSnapshot.history(history, adding: point, now: now)
        received = 0; sent = 0; samples = 0
        snapshot.rate = point
        snapshot.history = snapshot.isContentHidden ? [] : history
        do {
            try WidgetSnapshotStore.write(snapshot, to: directory)
            throttle.didWrite(at: now)
            lastError = nil
            reload()
            return true
        } catch {
            throttle.didWrite(at: now)
            lastError = error.localizedDescription
            return false
        }
    }

    public func clear() {
        WidgetSnapshotStore.remove(from: directory)
        history = []; received = 0; sent = 0; samples = 0
        throttle.reset()
        reload()
    }
}
