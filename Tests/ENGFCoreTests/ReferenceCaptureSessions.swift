import Foundation
@testable import ENGFCore


struct ReferenceCaptureSessions {
    static let maximumSessions = 5_000

    typealias Bucket = CaptureSessions.Bucket
    static let maximumListed = 2_000

    private(set) var sessions: [CaptureSession] = []
    private(set) var timeline: [Bucket] = []
    private(set) var truncated = false

    init(data: Data, buckets: Int = 120) {
        var builder = Builder()
        let stats = ReferencePcapSignals.packets(data) { builder.add($0) }
        sessions = builder.finish()
        truncated = stats.truncated || builder.dropped
        timeline = Self.timeline(builder.samples, buckets: buckets)
    }

    private static func timeline(_ samples: [(Date, Int)], buckets: Int) -> [Bucket] {
        guard let start = samples.map(\.0).min(), let end = samples.map(\.0).max(), buckets > 0 else { return [] }
        let width = max(1, (end.timeIntervalSince(start) / Double(buckets)).rounded(.up))
        var totals = [Int](repeating: 0, count: Int(end.timeIntervalSince(start) / width) + 1)
        for (time, bytes) in samples { totals[Int(time.timeIntervalSince(start) / width)] += bytes }
        return totals.enumerated().map { Bucket(start: start.addingTimeInterval(Double($0.offset) * width), bytes: $0.element) }
    }

    private static let httpMethods = ["GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "PATC", "TRAC", "CONN"]

    private static func http(_ payload: ArraySlice<UInt8>) -> (line: String, host: String?, headers: [PacketDecoder.Field])? {
        guard payload.starts(with: "HTTP/1".utf8) || httpMethods.contains(where: { payload.starts(with: $0.utf8) }) else { return nil }
        let text = String(decoding: payload.prefix(4096), as: UTF8.self)
        guard text.hasPrefix("HTTP/1") || httpMethods.contains(where: { text.hasPrefix($0) }) else { return nil }
        let lines = text.components(separatedBy: "\r\n")
        guard let first = lines.first, first.contains("HTTP/") else { return nil }
        var headers: [PacketDecoder.Field] = []
        for line in lines.dropFirst().prefix(40) {
            guard let colon = line.firstIndex(of: ":") else { break }
            headers.append(PacketDecoder.Field(label: String(line[..<colon]), value: line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)))
        }
        let host = headers.first { $0.label.lowercased() == "host" }?.value
        return (String(first.prefix(300)), host, headers)
    }

    private struct Builder {
        private var sessions: [CaptureSession] = []
        private var places: [String: Int] = [:]
        private var names: [String: String] = [:]
        private var answered: Set<String> = []
        private var synSeen: Set<String> = []
        private var reset: Set<String> = []
        var samples: [(Date, Int)] = []
        var dropped = false
        var addressed: Set<Int> = []

        mutating func add(_ packet: CapturePacket) {
            let a = "\(packet.srcIP)|\(packet.srcPort)", b = "\(packet.dstIP)|\(packet.dstPort)"
            let key = "\(packet.transport)|" + (a < b ? "\(a)|\(b)" : "\(b)|\(a)")
            let place = places[key] ?? sessions.count
            if place == sessions.count {
                guard place < ReferenceCaptureSessions.maximumSessions else { dropped = true; return }
                places[key] = place
                sessions.append(opening(packet))
            }
            var session = sessions[place]
            sessions[place].packets = []
            let fromClient = packet.srcIP == session.clientIP && packet.srcPort == session.clientPort
            if let time = packet.timestamp {
                session.first = session.first.map { min($0, time) } ?? time
                session.last = session.last.map { max($0, time) } ?? time
                samples.append((time, packet.frame.count))
            }
            session.packetCount += 1
            if fromClient { session.bytesSent += packet.frame.count } else { session.bytesReceived += packet.frame.count; answered.insert(key) }
            if session.packets.count < ReferenceCaptureSessions.maximumListed {
                session.packets.append(.init(number: packet.number, timestamp: packet.timestamp, frame: packet.frame,
                                             linkType: packet.linkType, fromClient: fromClient))
            }
            if let flags = packet.tcpFlags {
                if flags & 0x02 != 0, flags & 0x10 == 0 { synSeen.insert(key) }
                if flags & 0x04 != 0 { reset.insert(key) }
            }
            read(packet, fromClient: fromClient, into: &session)
            sessions[place] = session
        }

        private func opening(_ packet: CapturePacket) -> CaptureSession {
            let syn = packet.tcpFlags.map { $0 & 0x12 == 0x02 } ?? false
            let reply = !syn && packet.srcPort < 1024 && packet.dstPort >= 1024
                || packet.tcpFlags.map { $0 & 0x12 == 0x12 } ?? false
            let kind: CaptureSession.Kind = packet.transport.hasPrefix("ICMP") ? .icmp : (packet.transport == "UDP" ? .udp : .tcp)
            return CaptureSession(id: sessions.count, transport: packet.transport, kind: kind,
                                  clientIP: reply ? packet.dstIP : packet.srcIP, clientPort: reply ? packet.dstPort : packet.srcPort,
                                  serverIP: reply ? packet.srcIP : packet.dstIP, serverPort: reply ? packet.srcPort : packet.dstPort)
        }

        private mutating func read(_ packet: CapturePacket, fromClient: Bool, into session: inout CaptureSession) {
            if session.kind == .icmp {
                if session.summary.isEmpty, let type = packet.icmpType { session.summary = PacketDecoder.icmpName(type, packet.transport) }
                return
            }
            guard !packet.payload.isEmpty else { return }
            if session.serverPort == 53 || session.serverPort == 5353 {
                readDNS(packet, into: &session)
                return
            }
            if session.transport == "UDP" {
                if session.serverPort == 443, packet.payload[0] & 0x80 != 0 { session.kind = .quic }
                return
            }
            let payload = packet.payload[0 ..< packet.payload.count]
            if TlsFingerprint.looksLikeTLSRecordHeader(payload) {
                session.kind = .tls
                if fromClient, let hello = TlsFingerprint.clientHello(payload) {
                    if let sni = hello.sni { session.host = sni }
                    session.summary = (["TLS \(hello.versionAbbrev)"] + hello.alpnProtocols.prefix(1).map { "ALPN \($0)" }).joined(separator: ", ")
                }
                return
            }
            guard let http = ReferenceCaptureSessions.http(payload) else { return }
            session.kind = .http
            if fromClient {
                if let host = http.host { session.host = host }
                session.summary = http.line
            } else if session.summary.isEmpty {
                session.summary = http.line
            }
        }

        private mutating func readDNS(_ packet: CapturePacket, into session: inout CaptureSession) {
            let message = Data(session.transport == "TCP" ? Array(packet.payload.dropFirst(2)) : packet.payload)
            session.kind = .dns
            if let answer = DNSMessage.answers(in: message) {
                session.host = answer.name
                for address in answer.addresses { names[address] = answer.name }
                session.summary = "\(answer.name) → \(answer.addresses.prefix(3).joined(separator: ", "))"
                session.failed = false
                addressed.insert(session.id)
            } else if addressed.contains(session.id) {
                return
            } else if message.count > 12, message[2] & 0xfa == 0x80, let asked = DNSMessage.query(in: Data([0, 0, 1, 0]) + message.dropFirst(4)) {
                let isFailed = message[3] & 0x0f != 0
                session.host = asked.name
                if isFailed {
                    session.summary = "\(asked.name): not found"
                    session.failed = true
                } else if [1, 28].contains(Self.kindAsked(message)) {
                    session.summary = "\(asked.name): no addresses"
                } else if session.summary.isEmpty {
                    session.summary = "Query \(asked.name)"
                }
            } else if let query = DNSMessage.query(in: message) {
                session.host = query.name
                if session.summary.isEmpty { session.summary = "Query \(query.name)" }
            }
        }

        private static func kindAsked(_ message: Data) -> Int {
            let bytes = [UInt8](message)
            var place = 12
            while place < bytes.count, bytes[place] != 0 {
                if bytes[place] >= 0xc0 { place += 1; break }
                place += Int(bytes[place]) + 1
            }
            return place + 2 < bytes.count ? Int(bytes[place + 1]) << 8 | Int(bytes[place + 2]) : 0
        }

        mutating func finish() -> [CaptureSession] {
            places.sorted { $0.value < $1.value }.map { key, place in
                var session = sessions[place]
                if session.host == nil { session.host = names[session.serverIP] }
                if reset.contains(key) { session.failed = true }
                if session.transport == "TCP", synSeen.contains(key), !answered.contains(key) {
                    session.failed = true
                    session.summary = "No reply"
                }
                if session.summary.isEmpty {
                    session.summary = reset.contains(key) ? "Reset" : "\(session.clientPort) → \(session.serverPort)"
                }
                return session
            }
        }
    }
}

enum ReferenceTls {
    static func clientHello(_ payload: ArraySlice<UInt8>) -> TlsClientHello? {
        guard var record = boundedRecord(payload, expecting: 0x16) else { return nil }
        guard let handshakeType = record.u8(), handshakeType == 0x01,
              let handshakeLength = record.u24(),
              let helloBody = record.take(Int(handshakeLength)) else { return nil }

        var helloReader = Reader(helloBody)
        guard let legacyVersion = helloReader.u16(),
              helloReader.take(32) != nil,
              let sessionIDLength = helloReader.u8(), helloReader.skip(Int(sessionIDLength)),
              let cipherLength = helloReader.u16(), cipherLength % 2 == 0,
              let cipherBytes = helloReader.take(Int(cipherLength)),
              let compressionLength = helloReader.u8(), helloReader.skip(Int(compressionLength)),
              let extensionsLength = helloReader.u16(),
              let extensionBytes = helloReader.take(Int(extensionsLength)) else { return nil }

        let ciphers = u16List(cipherBytes, greaseFiltered: true)

        var extensions: [UInt16] = []
        var curves: [UInt16] = []
        var pointFormats: [UInt8] = []
        var signatureAlgorithms: [UInt16] = []
        var supportedVersions: [UInt16] = []
        var alpnProtocols: [String] = []
        var keyShareGroups: [UInt16] = []
        var offersECH = false
        var sni: String?

        var extensionReader = Reader(extensionBytes)
        while let type = extensionReader.u16(),
              let length = extensionReader.u16(),
              let data = extensionReader.take(Int(length)) {
            if !isGREASE(Int(type)) { extensions.append(type) }
            switch Int(type) {
            case 0:   sni = sni ?? serverName(data)
            case 10:  curves = u16List(lengthPrefixed(data, width: 2), greaseFiltered: true)
            case 11:  pointFormats = u8List(lengthPrefixed(data, width: 1))
            case 16:  alpnProtocols = protocolNames(data)
            case 13:  signatureAlgorithms = u16List(lengthPrefixed(data, width: 2), greaseFiltered: true)
            case 43:  supportedVersions = u16List(lengthPrefixed(data, width: 1), greaseFiltered: true)
            case 51:  keyShareGroups = keyShareEntries(data)
            case 0xFE0D: offersECH = true
            default:  break
            }
        }

        let ja3String = ja3String(legacyVersion: legacyVersion, ciphers: ciphers, extensions: extensions,
                                  curves: curves, pointFormats: pointFormats)
        return TlsClientHello(legacyVersion: legacyVersion, supportedVersions: supportedVersions,
                              ciphers: ciphers, extensions: extensions, curves: curves,
                              pointFormats: pointFormats, signatureAlgorithms: signatureAlgorithms,
                              alpnProtocols: alpnProtocols, sni: sni,
                              ja3String: ja3String, ja3: TlsFingerprint.md5Hex(ja3String),
                              keyShareGroups: keyShareGroups, offersECH: offersECH)
    }

    static func ja3String(legacyVersion: UInt16, ciphers: [UInt16], extensions: [UInt16],
                                 curves: [UInt16], pointFormats: [UInt8]) -> String {
        "\(legacyVersion),\(decimal(ciphers)),\(decimal(extensions)),\(decimal(curves)),\(decimal(pointFormats))"
    }

    static func isGREASE(_ value: Int) -> Bool {
        (value & 0x0F0F) == 0x0A0A && ((value >> 8) & 0xFF) == (value & 0xFF)
    }


    struct Reader {
        let bytes: ArraySlice<UInt8>
        var at: Int

        init(_ slice: ArraySlice<UInt8>) { bytes = slice; at = slice.startIndex }
        var remaining: Int { bytes.endIndex - at }

        mutating func u8() -> UInt8? {
            guard remaining >= 1 else { return nil }
            defer { at += 1 }
            return bytes[at]
        }

        mutating func u16() -> UInt16? {
            guard remaining >= 2 else { return nil }
            defer { at += 2 }
            return (UInt16(bytes[at]) << 8) | UInt16(bytes[at + 1])
        }

        mutating func u24() -> UInt32? {
            guard remaining >= 3 else { return nil }
            defer { at += 3 }
            return (UInt32(bytes[at]) << 16) | (UInt32(bytes[at + 1]) << 8) | UInt32(bytes[at + 2])
        }

        mutating func take(_ count: Int) -> ArraySlice<UInt8>? {
            guard count >= 0, remaining >= count else { return nil }
            defer { at += count }
            return bytes[at ..< (at + count)]
        }

        @discardableResult
        mutating func skip(_ count: Int) -> Bool {
            guard count >= 0, remaining >= count else { return false }
            at += count
            return true
        }
    }

    private static func boundedRecord(_ payload: ArraySlice<UInt8>, expecting type: UInt8) -> Reader? {
        var probe = Reader(payload)
        guard let recordType = probe.u8(), recordType == type,
              let recordVersion = probe.u16(), recordVersion >> 8 == 3,
              let recordLength = probe.u16(),
              probe.remaining >= Int(recordLength) else { return nil }
        return Reader(probe.take(Int(recordLength))!)
    }

    private static func lengthPrefixed(_ data: ArraySlice<UInt8>, width: Int) -> ArraySlice<UInt8> {
        var r = Reader(data)
        let length: Int?
        switch width {
        case 1: length = r.u8().map(Int.init)
        case 2: length = r.u16().map(Int.init)
        default: length = nil
        }
        guard let length, let block = r.take(length) else { return data[data.startIndex ..< data.startIndex] }
        return block
    }

    private static func u16List(_ block: ArraySlice<UInt8>, greaseFiltered: Bool) -> [UInt16] {
        var r = Reader(block)
        var out: [UInt16] = []
        while let value = r.u16() {
            if greaseFiltered && isGREASE(Int(value)) { continue }
            out.append(value)
        }
        return out
    }

    private static func u8List(_ block: ArraySlice<UInt8>) -> [UInt8] {
        var r = Reader(block)
        var out: [UInt8] = []
        while let value = r.u8() { out.append(value) }
        return out
    }

    private static func serverName(_ data: ArraySlice<UInt8>) -> String? {
        var entries = Reader(lengthPrefixed(data, width: 2))
        while let nameType = entries.u8(), let length = entries.u16(), let name = entries.take(Int(length)) {
            if Int(nameType) == 0, !name.isEmpty {
                return String(decoding: name, as: UTF8.self)
            }
        }
        return nil
    }

    private static func keyShareEntries(_ data: ArraySlice<UInt8>) -> [UInt16] {
        var entries = Reader(lengthPrefixed(data, width: 2))
        var groups: [UInt16] = []
        while let group = entries.u16(), let length = entries.u16(), entries.skip(Int(length)) {
            if !isGREASE(Int(group)) { groups.append(group) }
        }
        return groups
    }

    private static func protocolNames(_ data: ArraySlice<UInt8>) -> [String] {
        var r = Reader(lengthPrefixed(data, width: 2))
        var out: [String] = []
        while let length = r.u8(), let name = r.take(Int(length)), length > 0 {
            out.append(String(decoding: name, as: UTF8.self))
        }
        return out
    }

    private static func decimal<T: BinaryInteger>(_ values: [T]) -> String {
        values.map { String($0) }.joined(separator: "-")
    }

    static func serverHello(_ payload: ArraySlice<UInt8>) -> TlsServerHello? {
        var wire = Reader(payload)
        guard wire.u8() == 0x16, let recordVersion = wire.u16(), recordVersion >> 8 == 3,
              let recordLength = wire.u16(), recordLength > 0,
              let recordBytes = wire.take(min(Int(recordLength), wire.remaining)) else { return nil }
        var record = Reader(recordBytes)
        guard record.u8() == 0x02, let length = record.u24(), let body = record.take(Int(length)) else { return nil }
        var hello = Reader(body)
        guard let legacyVersion = hello.u16(), hello.skip(32),
              let sessionIDLength = hello.u8(), sessionIDLength <= 32, hello.skip(Int(sessionIDLength)),
              let cipherSuite = hello.u16(),
              hello.u8() != nil else { return nil }
        var version = legacyVersion
        if hello.remaining > 0 {
            guard let extensionsLength = hello.u16(), let extensions = hello.take(Int(extensionsLength)) else { return nil }
            var reader = Reader(extensions)
            while let type = reader.u16(), let size = reader.u16() {
                guard let data = reader.take(Int(size)) else { return nil }
                if type == 43 {
                    var selected = Reader(data)
                    guard data.count == 2, let chosen = selected.u16() else { return nil }
                    version = chosen
                }
            }
        }
        return TlsServerHello(version: version, cipherSuite: cipherSuite)
    }
}
