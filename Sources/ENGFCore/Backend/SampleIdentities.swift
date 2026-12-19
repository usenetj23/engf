import Foundation

public enum SampleIdentities {
    public struct Announcer: Sendable {
        private var sent: [String: AppIdentity] = [:]
        public init() {}

        public mutating func reset() { sent.removeAll() }

        public mutating func compact(_ batch: [FilterIPC.Event]) -> [FilterIPC.Event] {
            batch.map { event in
                guard case .sample(let app, let bytesIn, let bytesOut, let at) = event else { return event }
                if sent[app.id] == app { return .appSample(appID: app.id, bytesIn: bytesIn, bytesOut: bytesOut, at: at) }
                if sent[app.id] != nil || sent.count < FilterLimits.sampleApps { sent[app.id] = app }
                return event
            }
        }
    }

    public struct Resolver: Sendable {
        private var known: [String: AppIdentity] = [:]
        public init() {}

        public mutating func reset() { known.removeAll() }

        public mutating func resolve(_ event: FilterIPC.Event) -> TrafficSampleEvent? {
            switch event {
            case .sample(let app, let bytesIn, let bytesOut, let at):
                if known[app.id] != nil || known.count < FilterLimits.sampleApps { known[app.id] = app }
                return TrafficSampleEvent(app: app, at: at, bytesIn: bytesIn, bytesOut: bytesOut)
            case .appSample(let id, let bytesIn, let bytesOut, let at):
                guard let app = known[id] else { return nil }
                return TrafficSampleEvent(app: app, at: at, bytesIn: bytesIn, bytesOut: bytesOut)
            default:
                return nil
            }
        }
    }
}
