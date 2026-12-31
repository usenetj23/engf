import Foundation


public struct CapturePacket: Sendable, Hashable {
    public let timestamp: Date?
    public let srcIP: String
    public let dstIP: String
    public let transport: String
    public let srcPort: UInt16
    public let dstPort: UInt16
    public let payload: [UInt8]
    public let icmpType: UInt8?
    public let icmpCode: UInt8?
    public internal(set) var tcpFlags: UInt8?
    public internal(set) var frame: Range<Int> = 0 ..< 0
    public internal(set) var linkType: UInt32 = 0
    public internal(set) var number = 0

    public init(timestamp: Date?, srcIP: String, dstIP: String, transport: String,
                srcPort: UInt16, dstPort: UInt16, payload: [UInt8],
                icmpType: UInt8?, icmpCode: UInt8?) {
        self.timestamp = timestamp; self.srcIP = srcIP; self.dstIP = dstIP; self.transport = transport
        self.srcPort = srcPort; self.dstPort = dstPort; self.payload = payload
        self.icmpType = icmpType; self.icmpCode = icmpCode
    }
}

public struct PcapWalkStats: Sendable, Hashable {
    public let packetCount: Int
    public let truncated: Bool

    public init(packetCount: Int, truncated: Bool) {
        self.packetCount = packetCount; self.truncated = truncated
    }
}


public enum PayloadSignalKind: String, Sendable, Hashable, CaseIterable {
    case tlsClientHello, c2Fingerprint, highEntropy, protocolMismatch, icmpTunnel, stratum

    public var title: String {
        switch self {
        case .tlsClientHello: stored("TLS Fingerprint"); case .c2Fingerprint: stored("C2 TLS Fingerprint")
        case .highEntropy: stored("High-Entropy Payload"); case .protocolMismatch: stored("Protocol Mismatch")
        case .icmpTunnel: stored("ICMP Tunnel"); case .stratum: stored("Mining Protocol")
        }
    }
}

public struct PayloadSignal: Sendable, Hashable {
    public let kind: PayloadSignalKind
    public let occurredAt: Date?
    public let srcIP: String
    public let dstIP: String
    public let transport: String
    public let dstPort: UInt16
    public let detail: String
    public let entropyBitsPerByte: Double?
    public let sni: String?
    public let ja3: String?
    public let ja4Lite: String?
    public let tlsVersion: String?
    public let c2: C2Hit?
    public let payloadBytes: Int

    public init(kind: PayloadSignalKind, occurredAt: Date?, srcIP: String, dstIP: String,
                transport: String, dstPort: UInt16, detail: String, entropyBitsPerByte: Double? = nil,
                sni: String? = nil, ja3: String? = nil, ja4Lite: String? = nil, tlsVersion: String? = nil,
                c2: C2Hit? = nil, payloadBytes: Int = 0) {
        self.kind = kind; self.occurredAt = occurredAt; self.srcIP = srcIP; self.dstIP = dstIP
        self.transport = transport; self.dstPort = dstPort; self.detail = detail
        self.entropyBitsPerByte = entropyBitsPerByte; self.sni = sni; self.ja3 = ja3
        self.ja4Lite = ja4Lite; self.tlsVersion = tlsVersion; self.c2 = c2; self.payloadBytes = payloadBytes
    }
}

public struct PcapSignalReport: Sendable, Hashable {
    public let packetCount: Int
    public let truncated: Bool
    public let signals: [PayloadSignal]

    public init(packetCount: Int, truncated: Bool, signals: [PayloadSignal]) {
        self.packetCount = packetCount; self.truncated = truncated; self.signals = signals
    }
}


public enum PcapSignals {

    public static let maxPacketCount = 20_000
    public static let icmpTunnelHits = 3
    public static let icmpTunnelWindow: TimeInterval = 300

    public static let stratumStrongMarkers: [String] = ["mining.", "\"blob\"", "\"job_id\"", "\"seed_hash\""]
    public static let stratumGenericMarkers: [String] = [
        "\"mining.subscribe\"", "\"mining.authorize\"", "\"mining.notify\"", "\"mining.set_difficulty\"",
        "\"mining.submit\"", "\"mining.ping\"", "mining.subscribe", "login", "\"blob\"", "\"job\"", "\"target\"",
    ]
    public static let miningPoolPorts: Set<UInt16> = [3333, 4444, 5555, 7777, 8333, 9999, 14433, 14444, 45560, 45700]

    static let asciiPorts: [UInt16: String] = [21: "FTP", 25: "SMTP", 110: "POP3", 143: "IMAP", 587: "SMTP-submission"]


    public static func packets(_ data: Data, maxPackets: Int = maxPacketCount,
                               into visit: (CapturePacket) -> Void) -> PcapWalkStats {
        var block = PcapCore.packets(data, most: maxPackets)
        let stats = PcapWalkStats(packetCount: block.count(), truncated: block.flag())
        for _ in 0 ..< block.number(UInt32.self) { visit(packet(&block, of: data)) }
        return stats
    }

    private static func packet(_ block: inout PcapBlock, of data: Data) -> CapturePacket {
        let timestamp = block.optional { $0.time() }, src = block.text(), dst = block.text(), transport = block.transport()
        let srcPort = block.number(UInt16.self), dstPort = block.number(UInt16.self), payload = data.bytes(block.range())
        let icmp = block.optional { ($0.number(UInt8.self), $0.number(UInt8.self)) }
        var packet = CapturePacket(timestamp: timestamp, srcIP: src, dstIP: dst, transport: transport, srcPort: srcPort, dstPort: dstPort,
                                   payload: payload, icmpType: icmp?.0, icmpCode: icmp?.1)
        packet.tcpFlags = block.optional { $0.number(UInt8.self) }
        packet.frame = block.range(); packet.linkType = block.number(); packet.number = block.count()
        return packet
    }

    public static func scan(_ data: Data, maxSignals: Int = 400,
                            c2Index: C2Index = C2Fingerprints.index) -> PcapSignalReport {
        var block = PcapCore.scan(data, most: maxSignals) { payload in
            TlsFingerprint.clientHello(payload).map { ($0.ja3, c2Index.lookup(ja3: $0.ja3, ja4: $0.ja4Lite)?.name) }
        }
        let packets = block.count(), truncated = block.flag()
        return PcapSignalReport(packetCount: packets, truncated: truncated,
                                signals: block.list { signal(&$0, of: data, c2Index: c2Index) })
    }

    private static func signal(_ block: inout PcapBlock, of data: Data, c2Index: C2Index) -> PayloadSignal {
        let occurredAt = block.optional { $0.time() }, src = block.text(), dst = block.text(), transport = block.transport()
        let port = block.number(UInt16.self), payload = block.range(), kind = block.number(UInt8.self)
        let hello = kind < 2 ? TlsFingerprint.clientHello(data.bytes(payload)) : nil
        func signal(_ kind: PayloadSignalKind, _ detail: String, entropy: Double? = nil, c2: C2Hit? = nil, bytes: Int) -> PayloadSignal {
            PayloadSignal(kind: kind, occurredAt: occurredAt, srcIP: src, dstIP: dst, transport: transport, dstPort: port,
                          detail: detail, entropyBitsPerByte: entropy, sni: hello?.sni, ja3: hello?.ja3, ja4Lite: hello?.ja4Lite,
                          tlsVersion: hello?.versionAbbrev, c2: c2, payloadBytes: bytes)
        }
        let head = min(payload.count, 64)
        switch kind {
        case 0:
            let version = hello?.versionAbbrev ?? "", ciphers = String(hello?.ciphers.count ?? 0), extensions = String(hello?.extensions.count ?? 0)
            let detail = hello?.alpnProtocols.first.map { stored("ClientHello TLS \(version), \(ciphers) ciphers, \(extensions) extensions, ALPN \($0)") }
                ?? stored("ClientHello TLS \(version), \(ciphers) ciphers, \(extensions) extensions")
            return signal(.tlsClientHello, detail, bytes: payload.count)
        case 1:
            let hit = c2Index.lookup(ja3: hello?.ja3, ja4: hello?.ja4Lite)
            let name = hit?.name ?? "", framework = hit?.framework ?? "", method = hit?.matchedBy.rawValue.uppercased() ?? ""
            return signal(.c2Fingerprint, stored("C2 TLS fingerprint: \(name) (\(framework)) matched by \(method)"), c2: hit, bytes: payload.count)
        case 2:
            let bits = block.double()
            let density = String(format: "%.1f", bits), place = "\(transport)/\(port)"
            return signal(.highEntropy, stored("\(density) bits/byte over \(head) cleartext bytes on \(place)"),
                          entropy: (bits * 100).rounded() / 100, bytes: head)
        case 3:
            return signal(.protocolMismatch, mismatchText(block.number(), port: port) ?? "", bytes: head)
        case 4:
            let size = String(payload.count), hits = String(icmpTunnelHits), window = String(Int(icmpTunnelWindow))
            return signal(.icmpTunnel, stored("repeated fat ICMP echo payloads (\(size) B), hit #\(hits) within \(window) s"), bytes: payload.count)
        default:
            let found = marker(Int(block.number(UInt8.self))), place = "tcp/\(port)"
            return signal(.stratum, miningPoolPorts.contains(port) ? stored("cleartext stratum mining protocol (\(found)) on \(place), known mining-pool port")
                          : stored("cleartext stratum mining protocol (\(found)) on \(place)"), bytes: head)
        }
    }


    public static func shannonEntropy(_ bytes: ArraySlice<UInt8>) -> Double {
        PcapCore.entropy(bytes)
    }

    public static func looksLikeDNS(_ head: ArraySlice<UInt8>) -> Bool {
        PcapCore.looksLikeDNS(head)
    }

    public static func protocolMismatchReason(transport: String, port: UInt16, srcPort: UInt16? = nil,
                                              head: ArraySlice<UInt8>) -> String? {
        mismatchText(PcapCore.mismatch(transport: transport.uppercased(), port: port, from: srcPort, head), port: port)
    }

    private static func mismatchText(_ reason: UInt8, port: UInt16) -> String? {
        switch reason {
        case 1: stored("non-HTTP payload on tcp/80")
        case 2: stored("non-TLS payload on tcp/443 (HTTPS port)")
        case 3: stored("cleartext on tcp/853 (DNS-over-TLS port)")
        case 4: stored("non-SSH payload on tcp/22")
        case 5: stored("non-DNS payload on tcp/53")
        case 6: stored("non-\(asciiPorts[port] ?? "command") payload on tcp/\(String(port)) (expected printable commands)")
        case 7: stored("non-DNS payload on udp/53")
        case 8: stored("HTTP payload on tcp/\(String(port)), not an HTTP port")
        case 9: stored("SSH banner on tcp/\(String(port)), not ssh")
        case 10: stored("TLS record on tcp/\(String(port)), not an HTTPS port")
        case 11: stored("DNS message on udp/\(String(port)), not DNS")
        default: nil
        }
    }

    public static func stratumMarker(in head: ArraySlice<UInt8>) -> String? {
        PcapCore.miningMarker(head).map(marker)
    }

    private static func marker(_ place: Int) -> String {
        place < stratumStrongMarkers.count ? stratumStrongMarkers[place] : stratumGenericMarkers.dropFirst(place - stratumStrongMarkers.count).first ?? ""
    }

    public static func shannonEntropy(_ bytes: [UInt8]) -> Double { shannonEntropy(bytes[0 ..< bytes.count]) }
    public static func looksLikeDNS(_ head: [UInt8]) -> Bool { looksLikeDNS(head[0 ..< head.count]) }
    public static func stratumMarker(in head: [UInt8]) -> String? { stratumMarker(in: head[0 ..< head.count]) }
    public static func protocolMismatchReason(transport: String, port: UInt16, srcPort: UInt16? = nil,
                                              head: [UInt8]) -> String? {
        protocolMismatchReason(transport: transport, port: port, srcPort: srcPort, head: head[0 ..< head.count])
    }
}
