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
        case .tlsClientHello: "TLS Fingerprint"; case .c2Fingerprint: "C2 TLS Fingerprint"
        case .highEntropy: "High-Entropy Payload"; case .protocolMismatch: "Protocol Mismatch"
        case .icmpTunnel: "ICMP Tunnel"; case .stratum: "Mining Protocol"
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

    public static let entropyThreshold = 4.7
    public static let entropyMinHeadBytes = 64
    public static let entropyHeadBytes = 64
    public static let entropyExcludedPorts: Set<UInt16> = [53, 853]
    public static let entropyCooldown: TimeInterval = 600

    public static let protocolMismatchCooldown: TimeInterval = 600
    public static let c2Cooldown: TimeInterval = 300
    public static let stratumCooldown: TimeInterval = 600

    public static let icmpTunnelTypes: Set<UInt8> = [0, 8, 13, 14]
    public static let icmpv6TunnelTypes: Set<UInt8> = [128, 129]
    public static let icmpMinBodyBytes = 24
    public static let icmpTunnelHits = 3
    public static let icmpTunnelWindow: TimeInterval = 300

    public static let stratumStrongMarkers: [String] = ["mining.", "\"blob\"", "\"job_id\"", "\"seed_hash\""]
    public static let stratumGenericMarkers: [String] = [
        "\"mining.subscribe\"", "\"mining.authorize\"", "\"mining.notify\"", "\"mining.set_difficulty\"",
        "\"mining.submit\"", "\"mining.ping\"", "mining.subscribe", "login", "\"blob\"", "\"job\"", "\"target\"",
    ]
    public static let miningPoolPorts: Set<UInt16> = [3333, 4444, 5555, 7777, 8333, 9999, 14433, 14444, 45560, 45700]

    static let httpMethods: [String] = ["GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "PATC", "TRAC", "CONN"]
    static let asciiPorts: [UInt16: String] = [21: "FTP", 25: "SMTP", 110: "POP3", 143: "IMAP", 587: "SMTP-submission"]
    static let httpPorts: Set<UInt16> = [80, 8080]
    static let tlsPorts: Set<UInt16> = [443, 853]


    public static func packets(_ data: Data, maxPackets: Int = maxPacketCount,
                               into visit: (CapturePacket) -> Void) -> PcapWalkStats {
        let bytes = [UInt8](data)
        guard bytes.count >= globalHeaderSize else { return PcapWalkStats(packetCount: 0, truncated: true) }
        switch u32BE(bytes, 0) {
        case 0xa1b2_c3d4: return walkClassic(bytes, bigEndian: true, nanoseconds: false, maxPackets, visit)
        case 0xd4c3_b2a1: return walkClassic(bytes, bigEndian: false, nanoseconds: false, maxPackets, visit)
        case 0xa1b2_3c4d: return walkClassic(bytes, bigEndian: true, nanoseconds: true, maxPackets, visit)
        case 0x4d3c_b2a1: return walkClassic(bytes, bigEndian: false, nanoseconds: true, maxPackets, visit)
        case 0x0a0d_0d0a, 0x1a2b_3c4d, 0x4d3c_2b1a: return walkPcapng(bytes, maxPackets, visit)
        default: return PcapWalkStats(packetCount: 0, truncated: true)
        }
    }

    public static func scan(_ data: Data, maxSignals: Int = 400,
                            c2Index: C2Index = C2Fingerprints.index) -> PcapSignalReport {
        var scanner = Scanner(limit: max(0, maxSignals), c2Index: c2Index)
        let stats = packets(data) { scanner.consume($0) }
        return PcapSignalReport(packetCount: stats.packetCount,
                                truncated: stats.truncated || scanner.capped,
                                signals: scanner.signals)
    }


    public static func shannonEntropy(_ bytes: ArraySlice<UInt8>) -> Double {
        guard !bytes.isEmpty else { return 0 }
        var frequency: [UInt8: Int] = [:]
        for byte in bytes { frequency[byte, default: 0] += 1 }
        let total = Double(bytes.count)
        var sum = 0.0
        for count in frequency.values {
            let p = Double(count) / total
            sum += p * log2(p)
        }
        return sum == 0 ? 0 : -sum
    }

    public static func looksLikeDNS(_ head: ArraySlice<UInt8>) -> Bool {
        guard head.count >= 14 else { return false }
        let qd = Int(u16BE(head, head.startIndex + 4))
        guard (1 ... 32).contains(qd) else { return false }
        var offset = head.startIndex + 12
        for _ in 0 ..< 64 {
            if offset >= head.endIndex { return false }
            let length = Int(head[offset])
            if length == 0 || length & 0xC0 == 0xC0 { return true }
            if length > 63 || offset + 1 + length > head.endIndex { return false }
            offset += 1 + length
        }
        return false
    }

    public static func protocolMismatchReason(transport: String, port: UInt16, srcPort: UInt16? = nil,
                                              head: ArraySlice<UInt8>) -> String? {
        guard !head.isEmpty, port != 0 else { return nil }
        let upper = transport.uppercased()
        let text = String(decoding: head.prefix(64), as: UTF8.self)
        let isHTTPResponse = text.hasPrefix("HTTP/")
        let isHTTP = httpMethods.contains { text.hasPrefix($0) } || isHTTPResponse
        let isTLS = TlsFingerprint.looksLikeTLSRecordHeader(head)
        let isSSH = text.hasPrefix("SSH-")
        let isDNS = looksLikeDNS(head)

        switch upper {
        case "TCP":
            switch port {
            case 80:  if !isHTTP { return "non-HTTP payload on tcp/80" }
            case 443: if !isTLS { return "non-TLS payload on tcp/443 (HTTPS port)" }
            case 853: if !isTLS { return "cleartext on tcp/853 (DNS-over-TLS port)" }
            case 22:  if !isSSH { return "non-SSH payload on tcp/22" }
            case 53:  if !isDNS { return "non-DNS payload on tcp/53" }
            default:
                if let expected = asciiPorts[port] {
                    let printable = head.prefix(64).allSatisfy { (32 ..< 127).contains($0) || [9, 10, 13].contains($0) }
                    if !printable { return "non-\(expected) payload on tcp/\(port) (expected printable commands)" }
                }
            }
        case "UDP":
            if port == 53, !isDNS { return "non-DNS payload on udp/53" }
        default: break
        }

        func sentFrom(_ ports: Set<UInt16>) -> Bool { srcPort.map(ports.contains) ?? false }
        let isDNSResponse = isDNS && head[head.startIndex + 2] & 0x80 != 0
        if isHTTP, !isHTTPResponse, !httpPorts.contains(port), !sentFrom(httpPorts) {
            return "HTTP payload on tcp/\(port), not an HTTP port"
        }
        if isSSH, port != 22, !sentFrom([22]) { return "SSH banner on tcp/\(port), not ssh" }
        if isTLS, !tlsPorts.contains(port), !sentFrom(tlsPorts) {
            return "TLS record on tcp/\(port), not an HTTPS port"
        }
        if isDNS, !isDNSResponse, upper == "UDP", port != 53, !sentFrom([53]) {
            return "DNS message on udp/\(port), not DNS"
        }
        return nil
    }

    public static func stratumMarker(in head: ArraySlice<UInt8>) -> String? {
        guard !head.isEmpty else { return nil }
        let text = String(decoding: head, as: UTF8.self)
        if let strong = stratumStrongMarkers.first(where: { text.contains($0) }) { return strong }
        let hits = stratumGenericMarkers.filter { text.contains($0) }
        return hits.count >= 2 ? hits.first : nil
    }

    public static func shannonEntropy(_ bytes: [UInt8]) -> Double { shannonEntropy(bytes[0 ..< bytes.count]) }
    public static func looksLikeDNS(_ head: [UInt8]) -> Bool { looksLikeDNS(head[0 ..< head.count]) }
    public static func stratumMarker(in head: [UInt8]) -> String? { stratumMarker(in: head[0 ..< head.count]) }
    public static func protocolMismatchReason(transport: String, port: UInt16, srcPort: UInt16? = nil,
                                              head: [UInt8]) -> String? {
        protocolMismatchReason(transport: transport, port: port, srcPort: srcPort, head: head[0 ..< head.count])
    }


    private struct Scanner {
        var signals: [PayloadSignal] = []
        var capped = false
        let limit: Int
        let c2Index: C2Index
        var entropyAt: [String: Date] = [:]
        var mismatchAt: [String: Date] = [:]
        var c2At: [String: Date] = [:]
        var stratumAt: [String: Date] = [:]
        var seenHello: Set<String> = []
        var judgedFlows: Set<String> = []
        var icmpRun: [String: (hits: Int, since: Date?)] = [:]

        init(limit: Int, c2Index: C2Index) { self.limit = limit; self.c2Index = c2Index }

        mutating func consume(_ packet: CapturePacket) {
            guard signals.count < limit else { capped = true; return }
            if packet.transport == "ICMP" || packet.transport == "ICMPv6" { icmp(packet); return }
            guard !packet.payload.isEmpty else { return }
            let flow = "\(packet.transport)|\(packet.srcIP)|\(packet.srcPort)|\(packet.dstIP)|\(packet.dstPort)"
            let isFirstPayload = judgedFlows.insert(flow).inserted

            let full = packet.payload[0 ..< packet.payload.count]
            let head = packet.payload[0 ..< min(packet.payload.count, entropyHeadBytes)]
            if TlsFingerprint.looksLikeTLSRecord(head) { tlsClientHello(packet, payload: full); return }
            if TlsFingerprint.looksLikeTLSRecordHeader(head) { return }
            guard isFirstPayload else { return }

            if packet.transport == "TCP", !entropyExcludedPorts.contains(packet.dstPort),
               head.count >= entropyMinHeadBytes {
                let bits = shannonEntropy(head)
                if bits >= entropyThreshold,
                   Scanner.allow(&entropyAt, packet.dstIP, cooldown: entropyCooldown, at: packet.timestamp) {
                    add(PayloadSignal(kind: .highEntropy, occurredAt: packet.timestamp,
                                      srcIP: packet.srcIP, dstIP: packet.dstIP, transport: packet.transport,
                                      dstPort: packet.dstPort,
                                      detail: "\(String(format: "%.1f", bits)) bits/byte over "
                                            + "\(head.count) cleartext bytes on \(packet.transport)/\(packet.dstPort)",
                                      entropyBitsPerByte: (bits * 100).rounded() / 100,
                                      payloadBytes: head.count))
                }
            }

            if let reason = protocolMismatchReason(transport: packet.transport, port: packet.dstPort,
                                                   srcPort: packet.srcPort, head: head),
               Scanner.allow(&mismatchAt, "\(packet.dstIP)|\(packet.dstPort)",
                             cooldown: protocolMismatchCooldown, at: packet.timestamp) {
                add(PayloadSignal(kind: .protocolMismatch, occurredAt: packet.timestamp,
                                  srcIP: packet.srcIP, dstIP: packet.dstIP, transport: packet.transport,
                                  dstPort: packet.dstPort, detail: reason, payloadBytes: head.count))
            }

            if packet.transport == "TCP", let marker = stratumMarker(in: head),
               Scanner.allow(&stratumAt, packet.dstIP, cooldown: stratumCooldown, at: packet.timestamp) {
                let pool = miningPoolPorts.contains(packet.dstPort) ? ", known mining-pool port" : ""
                add(PayloadSignal(kind: .stratum, occurredAt: packet.timestamp, srcIP: packet.srcIP,
                                  dstIP: packet.dstIP, transport: packet.transport, dstPort: packet.dstPort,
                                  detail: "cleartext stratum mining protocol (\(marker)) on tcp/\(packet.dstPort)\(pool)",
                                  payloadBytes: head.count))
            }
        }

        mutating func tlsClientHello(_ packet: CapturePacket, payload: ArraySlice<UInt8>) {
            guard let hello = TlsFingerprint.clientHello(payload) else { return }
            let hit = c2Index.lookup(ja3: hello.ja3, ja4: hello.ja4Lite)
            if let hit, Scanner.allow(&c2At, "\(packet.dstIP)|\(hit.name)",
                                      cooldown: c2Cooldown, at: packet.timestamp) {
                add(PayloadSignal(kind: .c2Fingerprint, occurredAt: packet.timestamp,
                                  srcIP: packet.srcIP, dstIP: packet.dstIP, transport: packet.transport,
                                  dstPort: packet.dstPort,
                                  detail: "C2 TLS fingerprint: \(hit.name) (\(hit.framework)) matched by "
                                        + hit.matchedBy.rawValue.uppercased(),
                                  sni: hello.sni, ja3: hello.ja3, ja4Lite: hello.ja4Lite,
                                  tlsVersion: hello.versionAbbrev, c2: hit, payloadBytes: payload.count))
            }
            guard seenHello.insert("\(packet.dstIP)|\(hello.ja3)").inserted else { return }
            let alpn = hello.alpnProtocols.first.map { ", ALPN \($0)" } ?? ""
            add(PayloadSignal(kind: .tlsClientHello, occurredAt: packet.timestamp,
                              srcIP: packet.srcIP, dstIP: packet.dstIP, transport: packet.transport,
                              dstPort: packet.dstPort,
                              detail: "ClientHello TLS \(hello.versionAbbrev), \(hello.ciphers.count) ciphers, "
                                    + "\(hello.extensions.count) extensions\(alpn)",
                              sni: hello.sni, ja3: hello.ja3, ja4Lite: hello.ja4Lite,
                              tlsVersion: hello.versionAbbrev, payloadBytes: payload.count))
        }

        mutating func icmp(_ packet: CapturePacket) {
            let tunnelTypes = packet.transport == "ICMPv6" ? icmpv6TunnelTypes : icmpTunnelTypes
            guard let type = packet.icmpType, tunnelTypes.contains(type),
                  packet.payload.count >= icmpMinBodyBytes else { return }
            let key = [packet.srcIP, packet.dstIP].sorted().joined(separator: "|")
            var run = icmpRun[key] ?? (0, nil)
            if let since = run.since, let now = packet.timestamp,
               now.timeIntervalSince(since) > icmpTunnelWindow { run = (0, nil) }
            run.hits += 1
            if run.since == nil { run.since = packet.timestamp }
            icmpRun[key] = run
            guard run.hits == icmpTunnelHits else { return }
            add(PayloadSignal(kind: .icmpTunnel, occurredAt: packet.timestamp, srcIP: packet.srcIP,
                              dstIP: packet.dstIP, transport: packet.transport, dstPort: 0,
                              detail: "repeated fat ICMP echo payloads (\(packet.payload.count) B), "
                                    + "hit #\(run.hits) within \(Int(icmpTunnelWindow)) s",
                              payloadBytes: packet.payload.count))
        }

        private static func allow(_ table: inout [String: Date], _ key: String, cooldown: TimeInterval,
                                  at moment: Date?) -> Bool {
            guard let moment else { return table.updateValue(Date(timeIntervalSince1970: 0), forKey: key) == nil }
            if let last = table[key], moment.timeIntervalSince(last) <= cooldown { return false }
            table[key] = moment
            return true
        }

        mutating func add(_ signal: PayloadSignal) {
            guard signals.count < limit else { capped = true; return }
            signals.append(signal)
        }
    }
}


extension PcapSignals {
    static let rawIPLinkTypes: Set<UInt32> = [101, 12, 14, 228, 229]
    static let ethernetLinkType: UInt32 = 1
    static let nullLinkTypes: Set<UInt32> = [0, 108]
    static let globalHeaderSize = 24
    static let recordHeaderSize = 16

    private static func interpretable(_ linkType: UInt32) -> Bool {
        rawIPLinkTypes.contains(linkType) || linkType == ethernetLinkType || nullLinkTypes.contains(linkType)
    }

    private static func walkClassic(_ bytes: [UInt8], bigEndian: Bool, nanoseconds: Bool,
                                    _ maxPackets: Int, _ visit: (CapturePacket) -> Void) -> PcapWalkStats {
        let linkType = u32File(bytes, 20, bigEndian)
        var truncated = !interpretable(linkType)
        var offset = globalHeaderSize
        var count = 0
        let scale: Double = nanoseconds ? 1_000_000_000 : 1_000_000

        while offset + recordHeaderSize <= bytes.count {
            let seconds = Double(u32File(bytes, offset, bigEndian))
            let subSecond = Double(u32File(bytes, offset + 4, bigEndian))
            let included = Int(u32File(bytes, offset + 8, bigEndian))
            let body = offset + recordHeaderSize
            guard body + included <= bytes.count else { truncated = true; break }

            count += 1
            if interpretable(linkType) {
                let moment = Date(timeIntervalSince1970: seconds + subSecond / scale)
                if var packet = network(bytes, body, body + included, linkType: linkType, timestamp: moment) {
                    packet.frame = body ..< body + included; packet.linkType = linkType; packet.number = count
                    visit(packet)
                }
            }
            offset = body + included
            if count >= maxPackets { truncated = true; break }
        }
        if offset != bytes.count { truncated = true }
        return PcapWalkStats(packetCount: count, truncated: truncated)
    }

    private static func walkPcapng(_ bytes: [UInt8], _ maxPackets: Int,
                                   _ visit: (CapturePacket) -> Void) -> PcapWalkStats {
        var offset = 0, count = 0, truncated = false, bigEndian = false
        var partial = false
        var interfaces: [(linkType: UInt32, scale: Double)] = []

        while offset + 12 <= bytes.count {
            if u32BE(bytes, offset) == 0x0a0d_0d0a {
                switch u32BE(bytes, offset + 8) {
                case 0x1a2b_3c4d: bigEndian = true
                case 0x4d3c_2b1a: bigEndian = false
                default: truncated = true
                }
                interfaces = []
                if truncated { break }
            }
            let type = u32File(bytes, offset, bigEndian)
            let total = Int(u32File(bytes, offset + 4, bigEndian))
            guard total >= 12, offset + total <= bytes.count else { truncated = true; break }

            switch type {
            case 0x0000_0001:
                var scale = 1e-6
                var option = offset + 16
                while option + 4 <= offset + total - 4 {
                    let code = Int(u16File(bytes, option, bigEndian))
                    let length = Int(u16File(bytes, option + 2, bigEndian))
                    guard option + 4 + length <= offset + total - 4 else { truncated = true; break }
                    if code == 9, length >= 1 {
                        let raw = Int(bytes[option + 4])
                        scale = raw & 0x80 != 0 ? pow(2, -Double(raw & 0x7f)) : pow(10, -Double(raw))
                    }
                    option += 4 + ((length + 3) / 4) * 4
                }
                interfaces.append((linkType: UInt32(u16File(bytes, offset + 8, bigEndian)), scale: scale))

            case 0x0000_0006, 0x0000_0003:
                let enhanced = type == 0x0000_0006
                let dataOffset = enhanced ? 28 : 12
                guard total >= dataOffset + 4 else { truncated = true; break }
                let interfaceID = enhanced ? Int(u32File(bytes, offset + 8, bigEndian)) : 0
                let included = enhanced
                    ? Int(u32File(bytes, offset + 20, bigEndian))
                    : min(Int(u32File(bytes, offset + 8, bigEndian)), total - dataOffset - 4)
                guard interfaceID < interfaces.count, !truncated,
                      offset + dataOffset + included <= offset + total - 4 else { truncated = true; break }

                count += 1
                var moment: Date?
                if enhanced {
                    let ticks = Double((UInt64(u32File(bytes, offset + 12, bigEndian)) << 32)
                                     | UInt64(u32File(bytes, offset + 16, bigEndian)))
                    moment = Date(timeIntervalSince1970: ticks * interfaces[interfaceID].scale)
                }
                let linkType = interfaces[interfaceID].linkType
                if !interpretable(linkType) { partial = true }
                else if var packet = network(bytes, offset + dataOffset, offset + dataOffset + included,
                                             linkType: linkType, timestamp: moment) {
                    packet.frame = offset + dataOffset ..< offset + dataOffset + included
                    packet.linkType = linkType; packet.number = count
                    visit(packet)
                }
                if count >= maxPackets { truncated = true }

            default:
                break
            }
            offset += total
            if truncated { break }
        }
        if offset != bytes.count { truncated = true }
        return PcapWalkStats(packetCount: count, truncated: truncated || partial)
    }


    private static func network(_ bytes: [UInt8], _ start: Int, _ end: Int,
                                linkType: UInt32, timestamp: Date?) -> CapturePacket? {
        var ip = start
        if linkType == ethernetLinkType {
            guard end >= start + 14 else { return nil }
            ip = start + 14
            var etherType = Int(u16BE(bytes, start + 12))
            while etherType == 0x8100 || etherType == 0x88a8 {
                guard ip + 4 <= end else { return nil }
                etherType = Int(u16BE(bytes, ip + 2))
                ip += 4
            }
            if etherType == 0x8847 {
                var bottom = false
                while !bottom {
                    guard ip + 4 <= end else { return nil }
                    bottom = bytes[ip + 2] & 0x01 != 0
                    ip += 4
                }
            }
        } else if nullLinkTypes.contains(linkType) {
            ip = start + 4
        }
        guard ip < end else { return nil }
        switch bytes[ip] >> 4 {
        case 4: return ipv4(bytes, ip, end, timestamp)
        case 6: return ipv6(bytes, ip, end, timestamp)
        default: return nil
        }
    }

    private static func ipv4(_ bytes: [UInt8], _ i: Int, _ end: Int, _ stamp: Date?) -> CapturePacket? {
        let headerLength = Int(bytes[i] & 0x0f) * 4
        guard headerLength >= 20, i + headerLength <= end else { return nil }
        let totalLength = Int(u16BE(bytes, i + 2))
        let outer = totalLength >= headerLength ? min(end, i + totalLength) : end
        if Int(u16BE(bytes, i + 6)) & 0x1fff != 0 { return nil }
        return transport(bytes, at: i + headerLength, end: outer, proto: Int(bytes[i + 9]),
                         src: address(bytes[i + 12 ..< i + 16]), dst: address(bytes[i + 16 ..< i + 20]),
                         stamp: stamp)
    }

    private static func ipv6(_ bytes: [UInt8], _ i: Int, _ end: Int, _ stamp: Date?) -> CapturePacket? {
        guard i + 40 <= end else { return nil }
        let src = address(bytes[i + 8 ..< i + 24])
        let dst = address(bytes[i + 24 ..< i + 40])
        let payloadLength = Int(u16BE(bytes, i + 4))
        let outer = payloadLength > 0 ? min(end, i + 40 + payloadLength) : end
        var next = Int(bytes[i + 6])
        var p = i + 40

        while true {
            switch next {
            case 0, 43, 60:
                guard p + 2 <= outer else { return nil }
                let length = (Int(bytes[p + 1]) + 1) * 4
                next = Int(bytes[p]); p += length
            case 51:
                guard p + 2 <= outer else { return nil }
                let length = (Int(bytes[p + 1]) + 2) * 4
                next = Int(bytes[p]); p += length
            case 44:
                guard p + 8 <= outer else { return nil }
                if Int(u16BE(bytes, p + 2)) & 0xfff8 != 0 { return nil }
                next = Int(bytes[p]); p += 8
            case 50: return nil
            default:
                return transport(bytes, at: p, end: outer, proto: next, src: src, dst: dst, stamp: stamp)
            }
            if p > outer { return nil }
        }
    }

    private static func transport(_ bytes: [UInt8], at p: Int, end: Int, proto: Int,
                                  src: String, dst: String, stamp: Date?) -> CapturePacket? {
        switch proto {
        case 6:
            guard p + 4 <= end else { return nil }
            let offset = p + 12 < end ? max(Int(bytes[p + 12] >> 4) * 4, 20) : 20
            let payloadStart = min(p + offset, end)
            var packet = CapturePacket(timestamp: stamp, srcIP: src, dstIP: dst, transport: "TCP",
                                       srcPort: u16BE(bytes, p), dstPort: u16BE(bytes, p + 2),
                                       payload: Array(bytes[payloadStart ..< end]), icmpType: nil, icmpCode: nil)
            packet.tcpFlags = p + 13 < end ? bytes[p + 13] : nil
            return packet
        case 17:
            guard p + 4 <= end else { return nil }
            var payloadEnd = end
            if p + 6 <= end {
                let declared = Int(u16BE(bytes, p + 4))
                if declared >= 8 { payloadEnd = min(end, p + declared) }
            }
            let payloadStart = min(p + 8, end)
            return CapturePacket(timestamp: stamp, srcIP: src, dstIP: dst, transport: "UDP",
                                 srcPort: u16BE(bytes, p), dstPort: u16BE(bytes, p + 2),
                                 payload: Array(bytes[payloadStart ..< max(payloadStart, payloadEnd)]),
                                 icmpType: nil, icmpCode: nil)
        case 1, 58:
            guard p + 2 <= end else { return nil }
            let bodyStart = min(p + 8, end)
            return CapturePacket(timestamp: stamp, srcIP: src, dstIP: dst,
                                 transport: proto == 58 ? "ICMPv6" : "ICMP",
                                 srcPort: 0, dstPort: 0, payload: Array(bytes[bodyStart ..< end]),
                                 icmpType: bytes[p], icmpCode: bytes[p + 1])
        default:
            return nil
        }
    }


    private static func u16BE(_ bytes: [UInt8], _ i: Int) -> UInt16 {
        (UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1])
    }

    private static func u16BE(_ bytes: ArraySlice<UInt8>, _ i: Int) -> UInt16 {
        (UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1])
    }

    private static func u32BE(_ bytes: [UInt8], _ i: Int) -> UInt32 {
        (UInt32(bytes[i]) << 24) | (UInt32(bytes[i + 1]) << 16) | (UInt32(bytes[i + 2]) << 8) | UInt32(bytes[i + 3])
    }

    private static func u32File(_ bytes: [UInt8], _ i: Int, _ bigEndian: Bool) -> UInt32 {
        let value = u32BE(bytes, i)
        return bigEndian ? value
            : (value & 0xff) << 24 | ((value >> 8) & 0xff) << 16 | ((value >> 16) & 0xff) << 8 | ((value >> 24) & 0xff)
    }

    private static func u16File(_ bytes: [UInt8], _ i: Int, _ bigEndian: Bool) -> UInt16 {
        let low = UInt16(bytes[i]), high = UInt16(bytes[i + 1])
        return bigEndian ? (low << 8) | high : (high << 8) | low
    }

    private static func address(_ bytes: ArraySlice<UInt8>) -> String {
        if bytes.count == 4 { return bytes.map(String.init).joined(separator: ".") }
        var groups: [String] = []
        var g = bytes.startIndex
        while g + 1 < bytes.endIndex { groups.append(String(format: "%x", Int(u16BE(bytes, g)))); g += 2 }
        var bestStart = -1, bestLength = 0, start = -1
        for (index, group) in groups.enumerated() {
            if group == "0" {
                if start < 0 { start = index }
                if index - start + 1 > bestLength { bestLength = index - start + 1; bestStart = start }
            } else { start = -1 }
        }
        guard bestLength >= 2 else { return groups.joined(separator: ":") }
        let head = groups.prefix(bestStart).joined(separator: ":")
        let tail = groups.suffix(groups.count - bestStart - bestLength).joined(separator: ":")
        return "\(head)::\(tail)"
    }
}
