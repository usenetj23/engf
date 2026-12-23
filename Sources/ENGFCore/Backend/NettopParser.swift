import ENGFRust

public struct SocketSample: Sendable, Hashable {
    public enum Family: String, Sendable { case tcp4, tcp6, udp4, udp6 }
    public var family: Family
    public var localAddress: String?
    public var localPort: UInt16?
    public var remoteAddress: String?
    public var remotePort: UInt16?
    public var interface: String
    public var state: String
    public var bytesIn: UInt64
    public var bytesOut: UInt64

    public var isTCP: Bool { family == .tcp4 || family == .tcp6 }
    public var isListening: Bool { state == "Listen" }

    public var key: String {
        func end(_ address: String?, _ port: UInt16?) -> String { "\(address ?? "*"):\(port.map { "\($0)" } ?? "*")" }
        return "\(family.rawValue) \(end(localAddress, localPort))<->\(end(remoteAddress, remotePort))"
    }
}

public struct ProcessSample: Sendable, Hashable {
    public var name: String
    public var pid: Int32
    public var sockets: [SocketSample]
}

public enum NettopParser {
    public static let arguments = ["-L", "0", "-s", "1", "-c", "-x", "-n", "-J", "interface,state,bytes_in,bytes_out"]

    public enum Line: Sendable, Hashable {
        case header
        case process(name: String, pid: Int32)
        case socket(SocketSample)
    }

    private static let families: [SocketSample.Family] = [.tcp4, .tcp6, .udp4, .udp6]

    public static func parse(line: String) -> Line? {
        var line = line
        return line.withUTF8 { bytes -> Line? in
            var read = EngfNettopLine()
            let kind = engf_nettop_line(bytes.baseAddress, bytes.count, &read)
            func text(_ part: EngfPart) -> String? {
                guard part.start >= 0, part.length >= 0 else { return nil }
                let (end, overflow) = part.start.addingReportingOverflow(part.length)
                guard !overflow, end <= bytes.count else { return nil }
                return String(decoding: bytes[part.start..<end], as: UTF8.self)
            }
            func port(_ number: Int32) -> UInt16? { number < 0 ? nil : UInt16(number) }
            switch kind {
            case 1: return .header
            case 2: return text(read.first).map { .process(name: $0, pid: read.pid) }
            case 3:
                guard families.indices.contains(Int(read.family)), let interface = text(read.interface), let state = text(read.state)
                else { return nil }
                let local = read.has_first ? text(read.first) : nil, remote = read.has_remote ? text(read.remote) : nil
                guard local != nil || !read.has_first, remote != nil || !read.has_remote else { return nil }
                return .socket(SocketSample(family: families[Int(read.family)], localAddress: local, localPort: port(read.local_port),
                                            remoteAddress: remote, remotePort: port(read.remote_port), interface: interface, state: state,
                                            bytesIn: read.bytes_in, bytesOut: read.bytes_out))
            default: return nil
            }
        }
    }

    public static func group(_ lines: [Line]) -> [ProcessSample] {
        lines.reduce(into: []) { processes, line in
            switch line {
            case .header: break
            case .process(let name, let pid): processes.append(ProcessSample(name: name, pid: pid, sockets: []))
            case .socket(let socket): if !processes.isEmpty { processes[processes.count - 1].sockets.append(socket) }
            }
        }
    }
}
