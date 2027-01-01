import Foundation
#if canImport(Darwin)
import Darwin
#endif

public struct ExitLookup: Sendable {
    public enum Failure: Error, Sendable, Equatable {
        case notAnAddress, noReply, invalidURL
    }

    public typealias Fetch = @Sendable (_ source: ExitLookupSource, _ url: String, _ interface: String?) async throws -> String

    public let fetch: Fetch

    public init(fetch: @escaping Fetch) { self.fetch = fetch }

    public func read(source: ExitLookupSource, url: String, interface: String?, now: Date,
                     country: @Sendable (String) -> String?) async throws -> ExitReading {
        let address = try await fetch(source, url, interface)
        guard ExitAddress.isPublic(address) else { throw Failure.notAnAddress }
        return ExitReading(address: address, country: country(address), at: now)
    }

    public static let live = ExitLookup { source, url, interface in
        switch source {
        case .openDNS:
            let id = UInt16.random(in: 1...UInt16.max)
            guard let packet = try? DNSPacket(id: id, flags: 0x0100, questions: [DNSQuestion(name: ExitAddress.dnsName, type: .a)]) else {
                throw Failure.noReply
            }
            let reply = try await ExitUDPQuery.ask(Data(packet.bytes()), to: ExitAddress.dnsResolver, port: 53, interface: interface)
            guard let address = ExitAddress.fromDNSReply(reply, id: id) else { throw Failure.notAnAddress }
            return address
        case .https:
            guard let target = ExitAddress.validURL(url) else { throw Failure.invalidURL }
            let configuration = URLSessionConfiguration.ephemeral
            configuration.timeoutIntervalForRequest = 10
            configuration.httpCookieStorage = nil
            configuration.urlCache = nil
            configuration.httpShouldSetCookies = false
            var request = URLRequest(url: target)
            request.setValue("text/plain", forHTTPHeaderField: "Accept")
            let session = URLSession(configuration: configuration)
            defer { session.finishTasksAndInvalidate() }
            let (data, response) = try await session.data(for: request, atMost: ExitAddress.maximumBodyBytes, delegate: SameHostRedirects())
            guard (response as? HTTPURLResponse)?.statusCode == 200, let address = ExitAddress.fromBody(data) else { throw Failure.notAnAddress }
            return address
        }
    }
}

enum ExitUDPQuery {
    static let timeoutSeconds = 4

    static func ask(_ query: Data, to host: String, port: UInt16, interface: String?) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                continuation.resume(with: Result { try exchange(query, host: host, port: port, interface: interface) })
            }
        }
    }

    private static func exchange(_ query: Data, host: String, port: UInt16, interface: String?) throws -> Data {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw ExitLookup.Failure.noReply }
        defer { close(fd) }
        if let interface {
            var index = if_nametoindex(interface)
            guard index != 0, setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
                throw ExitLookup.Failure.noReply
            }
        }
        var timeout = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &address.sin_addr) == 1 else { throw ExitLookup.Failure.noReply }
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard connected == 0 else { throw ExitLookup.Failure.noReply }
        let sent = query.withUnsafeBytes { send(fd, $0.baseAddress, query.count, 0) }
        guard sent == query.count else { throw ExitLookup.Failure.noReply }
        var buffer = [UInt8](repeating: 0, count: 1_500)
        let received = recv(fd, &buffer, buffer.count, 0)
        guard received > 0 else { throw ExitLookup.Failure.noReply }
        return Data(buffer.prefix(received))
    }
}
