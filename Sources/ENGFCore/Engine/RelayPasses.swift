import os

public final class RelayPasses: Sendable {
    fileprivate struct Destination: Sendable, Hashable {
        let host: String
        let port: UInt16
        let isUDP: Bool

        init(host: String, port: UInt16, isUDP: Bool) {
            (self.host, self.port, self.isUDP) = (IPAddress(host)?.description ?? DomainName.normalize(host), port, isUDP)
        }
    }

    public struct Pass: Sendable {
        fileprivate let destination: Destination
        fileprivate let number: UInt64
    }

    private struct State {
        var last: UInt64 = 0
        var open: [Destination: [UInt64: Set<String>?]] = [:]
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    public init() {}

    public func add(host: String, port: UInt16, isUDP: Bool, interfaces: Set<String>?) -> Pass {
        let destination = Destination(host: host, port: port, isUDP: isUDP)
        return state.withLock {
            $0.last += 1
            $0.open[destination, default: [:]].updateValue(interfaces, forKey: $0.last)
            return Pass(destination: destination, number: $0.last)
        }
    }

    public func remove(_ pass: Pass) {
        state.withLock {
            $0.open[pass.destination]?.removeValue(forKey: pass.number)
            if $0.open[pass.destination]?.isEmpty == true { $0.open[pass.destination] = nil }
        }
    }

    public func holds(address: String, name: String?, port: UInt16, isUDP: Bool, interface: String) -> Bool {
        let places = [address, name].compactMap { $0 }.map { Destination(host: $0, port: port, isUDP: isUDP) }
        return state.withLock { state in
            places.contains { state.open[$0]?.values.contains { $0?.contains(interface) ?? true } == true }
        }
    }
}
