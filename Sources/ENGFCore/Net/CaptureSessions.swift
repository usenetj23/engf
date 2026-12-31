import Foundation

public struct CaptureSession: Sendable, Identifiable, Hashable {
    public enum Kind: String, Sendable, CaseIterable, Hashable {
        case dns = "DNS", tls = "TLS", http = "HTTP", quic = "QUIC", tcp = "TCP", udp = "UDP", icmp = "ICMP"
    }

    public struct Packet: Sendable, Identifiable, Hashable {
        public var number: Int
        public var timestamp: Date?
        public var frame: Range<Int>
        public var linkType: UInt32
        public var fromClient: Bool
        public var id: Int { number }
        public var length: Int { frame.count }
    }

    public var id: Int
    public var transport: String
    public var kind: Kind
    public var clientIP: String
    public var clientPort: UInt16
    public var serverIP: String
    public var serverPort: UInt16
    public var host: String?
    public var summary = ""
    public var failed = false
    public var packets: [Packet] = []
    public var packetCount = 0
    public var bytesSent = 0
    public var bytesReceived = 0
    public var first: Date?
    public var last: Date?

    public var bytes: Int { bytesSent + bytesReceived }
    public var started: Date { first ?? .distantPast }
    public var name: String { host ?? serverIP }
    public var client: String { Self.endpoint(clientIP, clientPort) }
    public var server: String { Self.endpoint(serverIP, serverPort) }

    private static func endpoint(_ ip: String, _ port: UInt16) -> String {
        port == 0 ? ip : (ip.contains(":") ? "[\(ip)]:\(port)" : "\(ip):\(port)")
    }
}

public struct CaptureSessions: Sendable {
    public struct Bucket: Sendable, Identifiable, Hashable {
        public var start: Date
        public var bytes: Int
        public var id: Date { start }
    }

    public private(set) var sessions: [CaptureSession] = []
    public private(set) var timeline: [Bucket] = []
    public private(set) var truncated = false

    public init(data: Data, buckets: Int = 120) {
        var block = PcapCore.sessions(data, steps: buckets)
        truncated = block.flag()
        let start = block.time(), width = block.double()
        timeline = block.list { $0.count() }.enumerated().map { Bucket(start: start.addingTimeInterval(Double($0.offset) * width), bytes: $0.element) }
        sessions = block.list(Self.session)
        for place in sessions.indices { sessions[place].id = place }
    }

    private static func session(_ block: inout PcapBlock) -> CaptureSession {
        let transport = block.transport()
        let client = (block.text(), block.number(UInt16.self)), server = (block.text(), block.number(UInt16.self))
        let kind = Int(block.number(UInt8.self)), kinds = CaptureSession.Kind.allCases
        var session = CaptureSession(id: 0, transport: transport, kind: kinds.indices.contains(kind) ? kinds[kind] : .tcp,
                                     clientIP: client.0, clientPort: client.1, serverIP: server.0, serverPort: server.1)
        session.host = block.optional { $0.text() }
        session.failed = block.flag()
        session.summary = summary(&block, transport)
        session.packetCount = block.count(); session.bytesSent = block.count(); session.bytesReceived = block.count()
        if let span = block.optional({ ($0.time(), $0.time()) }) { (session.first, session.last) = span }
        session.packets = block.list {
            CaptureSession.Packet(number: $0.count(), timestamp: $0.optional { $0.time() }, frame: $0.range(), linkType: $0.number(), fromClient: $0.flag())
        }
        return session
    }

    private static func summary(_ block: inout PcapBlock, _ transport: String) -> String {
        let kind = block.number(UInt8.self)
        if kind == 1 { return PacketDecoder.icmpName(block.number(), transport) }
        if kind == 2 { return stored("No reply") }
        if kind == 3 { return stored("Reset") }
        let text = block.text()
        return switch kind {
        case 4: stored("Query \(text)")
        case 5: stored("\(text): not found")
        case 6: stored("\(text): no addresses")
        default: text
        }
    }
}
