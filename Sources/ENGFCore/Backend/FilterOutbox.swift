import ENGFRust
import Foundation

public final class FilterOutbox: @unchecked Sendable {
    public static let interval: TimeInterval = 1
    private static let reverts = 8

    private let outbox: OpaquePointer
    private var messages: [UInt64: FilterIPC.Event] = [:]

    public init(limit: Int = FilterLimits.ipcBuffer) {
        outbox = engf_outbox_new(limit, Self.reverts, FilterLimits.sampleApps, Self.interval)
    }

    deinit { engf_outbox_free(outbox) }

    public var count: Int { messages.count }
    public var waits: Bool { engf_outbox_waits(outbox) }

    public func add(_ event: FilterIPC.Event, again: Bool = false) {
        var news = EngfOutboxNews(), key = ""
        switch event {
        case .traffic(let id, let sent, let received, let at):
            (news.kind, key, news.sent, news.received, news.at) = (3, id, sent, received, at.timeIntervalSinceReferenceDate)
        case .sample(let app, let received, let sent, let at):
            (news.kind, key, news.sent, news.received, news.at) = (4, app.id, sent, received, at.timeIntervalSinceReferenceDate)
            news.description = UInt64(bitPattern: Int64(app.hashValue))
        case .closed(let id, _): (news.kind, key) = (2, id)
        case .configurationFault(let fault):
            (news.kind, key) = (5, fault.kind.rawValue)
        case .configurationReverted: news.kind = 6
        default: news.kind = again ? 1 : 0
        }
        let number = key.withCanonicalUTF8 {
            (news.key, news.key_length) = ($0.baseAddress, $0.count)
            return engf_outbox_add(outbox, &news)
        }
        messages[number] = event
        forgetDropped()
    }

    public func release(at now: TimeInterval) {
        engf_outbox_release(outbox, now)
        forgetDropped()
    }

    public func newApp() { engf_outbox_new_app(outbox) }

    public func batch(at now: TimeInterval) -> (data: Data?, leftOut: Int) {
        let batch = taken(at: now)
        guard !batch.isEmpty else { return (nil, 0) }
        if let data = FilterIPC.encode(batch.map(\.event)) { return (data, 0) }
        newApp()
        let sound = batch.map(\.whole).filter { FilterIPC.encode([$0]) != nil }
        return (sound.isEmpty ? nil : FilterIPC.encode(sound), batch.count - sound.count)
    }

    public func take(at now: TimeInterval) -> [FilterIPC.Event] { taken(at: now).map(\.event) }

    private func taken(at now: TimeInterval) -> [(event: FilterIPC.Event, whole: FilterIPC.Event)] {
        let items = [EngfOutboxItem](unsafeUninitializedCapacity: engf_outbox_take(outbox, now)) { buffer, count in
            buffer.initialize(repeating: EngfOutboxItem())
            engf_outbox_read(outbox, buffer.baseAddress, buffer.count)
            count = buffer.count
        }
        return items.compactMap { item in
            let at = Date(timeIntervalSinceReferenceDate: item.at)
            guard let kept = messages.removeValue(forKey: item.number) else { return nil }
            let whole: FilterIPC.Event = switch kept {
            case .traffic(let id, _, _, _): .traffic(id: id, bytesSent: item.sent, bytesReceived: item.received, at: at)
            case .sample(let app, _, _, _): .sample(app: app, bytesIn: item.received, bytesOut: item.sent, at: at)
            default: kept
            }
            guard item.form == 2, case .sample(let app, _, _, _) = kept else { return (whole, whole) }
            return (.appSample(appID: app.id, bytesIn: item.received, bytesOut: item.sent, at: at), whole)
        }
    }

    private func forgetDropped() {
        var numbers = [UInt64](repeating: 0, count: 0)
        while true {
            let count = numbers.withUnsafeMutableBufferPointer { engf_outbox_dropped(outbox, $0.baseAddress, $0.count) }
            for number in numbers.prefix(count) { messages[number] = nil }
            guard count > numbers.count else { return }
            numbers = Array(repeating: 0, count: count)
        }
    }
}
