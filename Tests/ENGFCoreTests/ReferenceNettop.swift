import Foundation
@testable import ENGFCore


enum ReferenceNettopParser {
    static let arguments = ["-L", "0", "-s", "1", "-c", "-x", "-n", "-J", "interface,state,bytes_in,bytes_out"]

    enum Line: Sendable, Hashable {
        case header
        case process(name: String, pid: Int32)
        case socket(SocketSample)
    }

    static func parse(line: String) -> Line? {
        let fields = line.split(separator: ",", omittingEmptySubsequences: false)
        guard fields.count >= 6 else { return nil }
        let n = fields.count
        let first = fields[0..<(n - 5)].joined(separator: ",")
        if first.isEmpty { return fields[n - 5] == "interface" ? .header : nil }
        let interface = String(fields[n - 5]), state = String(fields[n - 4])
        let bytesIn = UInt64(fields[n - 3]) ?? 0, bytesOut = UInt64(fields[n - 2]) ?? 0

        if let space = first.firstIndex(of: " "), let family = SocketSample.Family(rawValue: String(first[..<space])) {
            let rest = first[first.index(after: space)...]
            guard let arrow = rest.range(of: "<->") else { return nil }
            let v6 = family == .tcp6 || family == .udp6
            let local = endpoint(rest[..<arrow.lowerBound], v6: v6)
            let remote = endpoint(rest[arrow.upperBound...], v6: v6)
            return .socket(SocketSample(family: family, localAddress: local.address, localPort: local.port,
                                        remoteAddress: remote.address, remotePort: remote.port,
                                        interface: interface, state: state, bytesIn: bytesIn, bytesOut: bytesOut))
        }
        if first.contains("<->") { return nil }
        guard let dot = first.lastIndex(of: "."), let pid = Int32(first[first.index(after: dot)...]) else { return nil }
        return .process(name: String(first[..<dot]), pid: pid)
    }

    static func endpoint<S: StringProtocol>(_ text: S, v6: Bool) -> (address: String?, port: UInt16?) {
        guard let separator = text.lastIndex(of: v6 ? "." : ":") else { return (nil, nil) }
        var address = String(text[..<separator])
        let port = UInt16(text[text.index(after: separator)...])
        if let zone = address.firstIndex(of: "%") { address = String(address[..<zone]) }
        return (address == "*" || address.isEmpty ? nil : address, port)
    }
}
