import Foundation

public struct DNSProbe: Sendable {
    public enum Outcome: Sendable, Equatable {
        case replied(code: Int, milliseconds: Int)
        case noReply(String)
        case notALine
    }

    private let transport: any DNSQueryTransport

    public init(transport: any DNSQueryTransport = NetworkDNSQueryTransport()) { self.transport = transport }

    public func test(line: String) async -> Outcome {
        let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
        let name = DomainName.normalize(fields.first ?? "")
        guard fields.count > 1, DomainName.isValid(name),
              let upstream = DNSUpstreamSet.parse(fields.dropFirst().joined(separator: " ")).set?.upstreams.first else { return .notALine }
        let started = Date()
        do {
            let reply = try await transport.send(Self.query(for: name), to: upstream)
            guard reply.count >= 4, reply[0] == 0x45, reply[1] == 0x47 else { return .noReply(tr("not an answer to the question")) }
            return .replied(code: Int(reply[3] & 0x0f), milliseconds: Int(Date().timeIntervalSince(started) * 1000))
        } catch {
            return .noReply(Self.describe(error))
        }
    }

    static func query(for name: String) -> Data {
        var bytes: [UInt8] = [0x45, 0x47, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in name.split(separator: ".") { bytes.append(UInt8(label.utf8.count)); bytes.append(contentsOf: label.utf8) }
        bytes.append(contentsOf: [0, 0, 1, 0, 1])
        return Data(bytes)
    }

    private static func describe(_ error: Error) -> String {
        switch error as? DNSQueryTransportError {
        case .timedOut?: tr("no reply in time")
        case .hostResolutionFailed?: tr("the resolver’s name could not be found")
        case .emptyResponse?: tr("empty reply")
        default: tr("could not be reached")
        }
    }
}
