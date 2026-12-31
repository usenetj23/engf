import Foundation
import Darwin

public struct PingTarget: Sendable, Hashable, Identifiable {
    public enum Role: Sendable, Hashable {
        case gateway, internet, resolver, custom
    }

    public let role: Role
    public let address: String

    public var id: String { address }

    public init(role: Role, address: String) {
        self.role = role
        self.address = address
    }

    public var title: String {
        switch role {
        case .gateway: tr("Router")
        case .internet: tr("Internet")
        case .resolver: tr("DNS resolver")
        case .custom: tr("Other host")
        }
    }

    public static let internetHost = "1.1.1.1"

    public static func build(gateway: String?, resolvers: [String], custom: String?) -> [PingTarget] {
        var seen = Set<String>()
        var targets: [PingTarget] = []
        func add(_ role: Role, _ address: String?) {
            guard let address = address?.trimmingCharacters(in: .whitespaces), isIPv4(address), seen.insert(address).inserted else { return }
            targets.append(PingTarget(role: role, address: address))
        }
        add(.gateway, gateway)
        add(.internet, internetHost)
        add(.resolver, resolvers.first { isIPv4($0) && !seen.contains($0) })
        add(.custom, custom)
        return targets
    }

    public static func isIPv4(_ text: String) -> Bool {
        var address = in_addr()
        return inet_pton(AF_INET, text, &address) == 1
    }
}

public struct PingSample: Sendable, Equatable {
    public let sequence: Int
    public let milliseconds: Double?
    public init(sequence: Int, milliseconds: Double?) {
        self.sequence = sequence
        self.milliseconds = milliseconds
    }
}

public enum PingError: Error, Sendable, Equatable {
    case socket(Int32)
    case invalidAddress
}

public final class PingSession: @unchecked Sendable {
    public static let interval: TimeInterval = 1
    public static let timeout: TimeInterval = 1

    private let descriptor: Int32
    private let destination: sockaddr_in
    private let identifier = UInt16.random(in: .min ... .max)

    public init(target: PingTarget, interface: String? = nil) throws {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, target.address, &address.sin_addr) == 1 else { throw PingError.invalidAddress }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        guard fd >= 0 else { throw PingError.socket(errno) }
        if let interface {
            var index = if_nametoindex(interface)
            guard index != 0, setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
                let code = errno
                close(fd)
                throw PingError.socket(code)
            }
        }
        descriptor = fd
        destination = address
    }

    deinit { close(descriptor) }

    public func ping(sequence: UInt16) -> PingSample {
        let packet = ICMPEcho.request(identifier: identifier, sequence: sequence)
        let start = ContinuousClock.now
        var to = destination
        let sent = packet.withUnsafeBytes { buffer in
            withUnsafePointer(to: &to) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(descriptor, buffer.baseAddress, buffer.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == packet.count else { return PingSample(sequence: Int(sequence), milliseconds: nil) }
        var buffer = [UInt8](repeating: 0, count: 1024)
        while true {
            let elapsed = start.duration(to: .now).milliseconds
            let remaining = Int32(max(0, Self.timeout * 1000 - elapsed))
            var poller = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            guard remaining > 0, poll(&poller, 1, remaining) > 0 else { return PingSample(sequence: Int(sequence), milliseconds: nil) }
            var source = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let count = withUnsafeMutablePointer(to: &source) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(descriptor, &buffer, buffer.count, 0, $0, &length) }
            }
            guard count > 0 else { return PingSample(sequence: Int(sequence), milliseconds: nil) }
            if source.sin_addr.s_addr == destination.sin_addr.s_addr,
               ICMPEcho.replySequence(in: Array(buffer[0..<count]), identifier: identifier) == sequence {
                return PingSample(sequence: Int(sequence), milliseconds: start.duration(to: .now).milliseconds)
            }
        }
    }

    public static func run(target: PingTarget, onSample: @escaping @Sendable (PingSample) -> Void) async throws {
        let session = try PingSession(target: target)
        let worker = Task.detached(priority: .utility) {
            var sequence: UInt16 = 0
            while !Task.isCancelled {
                let started = ContinuousClock.now
                onSample(session.ping(sequence: sequence))
                sequence &+= 1
                let wait = Self.interval * 1000 - started.duration(to: .now).milliseconds
                if wait > 0 { try await Task.sleep(for: .milliseconds(wait)) }
            }
        }
        try await withTaskCancellationHandler { try await worker.value } onCancel: { worker.cancel() }
    }
}
