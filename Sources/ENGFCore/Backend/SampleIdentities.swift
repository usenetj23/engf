import Foundation

public enum SampleIdentities {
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
