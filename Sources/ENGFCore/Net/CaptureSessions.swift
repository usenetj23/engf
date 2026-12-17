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
        var reading = Reading(block.list(Self.session))
        for _ in 0 ..< block.number(UInt32.self) { reading.read(&block, of: data) }
        sessions = reading.finish()
    }

    private struct Course {
        var session: CaptureSession
        var hasSYN = false, hasAnswer = false, hasReset = false
    }

    private static func session(_ block: inout PcapBlock) -> Course {
        let transport = block.transport()
        let client = (block.text(), block.number(UInt16.self)), server = (block.text(), block.number(UInt16.self))
        let kind: CaptureSession.Kind = transport.hasPrefix("ICMP") ? .icmp : (transport == "UDP" ? .udp : .tcp)
        var session = CaptureSession(id: 0, transport: transport, kind: kind, clientIP: client.0, clientPort: client.1,
                                     serverIP: server.0, serverPort: server.1)
        if let type = block.optional({ $0.number(UInt8.self) }) { session.summary = PacketDecoder.icmpName(type, transport) }
        session.packetCount = block.count(); session.bytesSent = block.count(); session.bytesReceived = block.count()
        if let span = block.optional({ ($0.time(), $0.time()) }) { (session.first, session.last) = span }
        if block.flag() { session.kind = .quic }
        var course = Course(session: session, hasSYN: block.flag(), hasAnswer: block.flag(), hasReset: block.flag())
        course.session.packets = block.list {
            CaptureSession.Packet(number: $0.count(), timestamp: $0.optional { $0.time() }, frame: $0.range(), linkType: $0.number(), fromClient: $0.flag())
        }
        return course
    }

    private struct Reading {
        private var courses: [Course]
        private var names: [String: String] = [:]

        init(_ courses: [Course]) { self.courses = courses }

        mutating func read(_ block: inout PcapBlock, of data: Data) {
            let place = block.count(), topic = block.number(UInt8.self), fromClient = block.flag(), range = block.range()
            guard courses.indices.contains(place) else { return }
            switch topic {
            case 0: Self.readDNS(data.bytes(range), names: &names, into: &courses[place].session)
            case 1: courses[place].session.kind = .tls
            case 2: Self.readHello(data.bytes(range), into: &courses[place].session)
            default: Self.readHTTP(data.bytes(range), fromClient: fromClient, into: &courses[place].session)
            }
        }

        private static func readHello(_ payload: [UInt8], into session: inout CaptureSession) {
            session.kind = .tls
            guard let hello = TlsFingerprint.clientHello(payload) else { return }
            if let sni = hello.sni { session.host = sni }
            session.summary = (["TLS \(hello.versionAbbrev)"] + hello.alpnProtocols.prefix(1).map { "ALPN \($0)" }).joined(separator: ", ")
        }

        private static func readHTTP(_ payload: [UInt8], fromClient: Bool, into session: inout CaptureSession) {
            guard let http = PacketDecoder.http(payload[...]) else { return }
            session.kind = .http
            if fromClient {
                if let host = http.host { session.host = host }
                session.summary = http.line
            } else if session.summary.isEmpty {
                session.summary = http.line
            }
        }

        private static func readDNS(_ payload: [UInt8], names: inout [String: String], into session: inout CaptureSession) {
            let message = Data(session.transport == "TCP" ? Array(payload.dropFirst(2)) : payload)
            session.kind = .dns
            if let answer = DNSMessage.answers(in: message) {
                session.host = answer.name
                for address in answer.addresses { names[address] = answer.name }
                session.summary = answer.addresses.isEmpty ? "\(answer.name): no addresses" : "\(answer.name) → \(answer.addresses.prefix(3).joined(separator: ", "))"
                if message.count > 3, message[message.startIndex + 3] & 0x0f != 0 { session.failed = true; session.summary = "\(answer.name): not found" }
            } else if let query = DNSMessage.query(in: message) {
                session.host = query.name
                if session.summary.isEmpty { session.summary = "Query \(query.name)" }
            }
        }

        func finish() -> [CaptureSession] {
            courses.enumerated().map { place, course in
                var session = course.session
                session.id = place
                if session.host == nil { session.host = names[session.serverIP] }
                if course.hasReset { session.failed = true }
                if session.transport == "TCP", course.hasSYN, !course.hasAnswer {
                    session.failed = true
                    session.summary = "No reply"
                }
                if session.summary.isEmpty {
                    session.summary = course.hasReset ? "Reset" : "\(session.clientPort) → \(session.serverPort)"
                }
                return session
            }
        }
    }
}
