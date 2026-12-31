import ENGFRust
import Foundation

enum PcapCore {
    static func summary(_ capture: Data, texts: Int, flows: Int) -> PcapBlock {
        capture.withLibraryBytes { PcapBlock(engf_pcap_summary($0.baseAddress, $0.count, max(0, texts), max(0, flows))) }
    }

    static func packets(_ capture: Data, most: Int) -> PcapBlock {
        capture.withLibraryBytes { PcapBlock(engf_pcap_packets($0.baseAddress, $0.count, Int64(most))) }
    }

    static func sessions(_ capture: Data, steps: Int) -> PcapBlock {
        capture.withLibraryBytes { PcapBlock(engf_pcap_sessions($0.baseAddress, $0.count, max(0, steps))) }
    }

    static func layers(_ frame: [UInt8], link: UInt32) -> PcapBlock {
        frame.withUnsafeBufferPointer { PcapBlock(engf_pcap_layers($0.baseAddress, $0.count, link)) }
    }

    static func scan(_ capture: Data, most: Int, judge: @escaping (ArraySlice<UInt8>) -> (ja3: String, malware: String?)?) -> PcapBlock {
        let context = Judge(judge)
        return withExtendedLifetime(context) {
            capture.withLibraryBytes {
                PcapBlock(engf_pcap_scan($0.baseAddress, $0.count, max(0, most), { context, payload, length, out in
                    guard let context else { return false }
                    return Unmanaged<Judge>.fromOpaque(context).takeUnretainedValue()
                        .fill(&out.pointee, for: UnsafeBufferPointer(start: payload, count: length))
                }, Unmanaged.passUnretained(context).toOpaque()))
            }
        }
    }

    private final class Judge {
        private let ask: (ArraySlice<UInt8>) -> (ja3: String, malware: String?)?
        private var numbers: [String: UInt32] = [:]

        init(_ ask: @escaping (ArraySlice<UInt8>) -> (ja3: String, malware: String?)?) { self.ask = ask }

        func fill(_ out: inout EngfHelloJudgement, for payload: UnsafeBufferPointer<UInt8>) -> Bool {
            guard let (ja3, malware) = ask(Array(payload)[...]) else { return false }
            withUnsafeMutableBytes(of: &out.ja3) { $0.copyBytes(from: ja3.utf8.prefix($0.count)) }
            out.profile = malware.map { name in
                let number = numbers[name] ?? UInt32(numbers.count)
                numbers[name] = number
                return number
            } ?? .max
            return true
        }
    }

    static func entropy(_ bytes: ArraySlice<UInt8>) -> Double {
        bytes.withUnsafeBufferPointer { engf_pcap_entropy($0.baseAddress, $0.count) }
    }

    static func looksLikeDNS(_ head: ArraySlice<UInt8>) -> Bool {
        head.withUnsafeBufferPointer { engf_pcap_looks_like_dns($0.baseAddress, $0.count) }
    }

    static func mismatch(transport: String, port: UInt16, from: UInt16?, _ head: ArraySlice<UInt8>) -> UInt8 {
        let number: UInt8 = switch transport { case "TCP": 0; case "UDP": 1; default: 2 }
        return head.withUnsafeBufferPointer { engf_pcap_mismatch(number, port, from.map(Int32.init) ?? -1, $0.baseAddress, $0.count) }
    }

    static func miningMarker(_ head: ArraySlice<UInt8>) -> Int? {
        let place = head.withUnsafeBufferPointer { engf_pcap_mining_marker($0.baseAddress, $0.count) }
        return place < 0 ? nil : Int(place)
    }

    static func clientHello(_ payload: ArraySlice<UInt8>) -> PcapBlock? {
        payload.withUnsafeBufferPointer { engf_tls_client_hello($0.baseAddress, $0.count).map { PcapBlock($0) } }
    }

    static func serverHello(_ payload: ArraySlice<UInt8>) -> (version: UInt16, cipherSuite: UInt16)? {
        let both = payload.withUnsafeBufferPointer { engf_tls_server_hello($0.baseAddress, $0.count) }
        return both < 0 ? nil : (UInt16(truncatingIfNeeded: both >> 16), UInt16(truncatingIfNeeded: both))
    }

    static func ja3Text(version: UInt16, ciphers: [UInt16], extensions: [UInt16], curves: [UInt16], pointFormats: [UInt8]) -> String {
        var block = PcapBlock(engf_tls_ja3_text(version, ciphers, ciphers.count, extensions, extensions.count,
                                                curves, curves.count, pointFormats, pointFormats.count))
        return block.text()
    }

    static func isGREASE(_ value: UInt16) -> Bool { engf_tls_is_grease(value) }
}

private extension Data {
    func withLibraryBytes<T>(_ body: (UnsafeBufferPointer<UInt8>) -> T) -> T {
        withUnsafeBytes { body($0.bindMemory(to: UInt8.self)) }
    }
}

struct PcapBlock {
    private let bytes: [UInt8]
    private var at = 0

    init(_ block: OpaquePointer) {
        let length = engf_pcap_block_length(block)
        bytes = [UInt8](unsafeUninitializedCapacity: length) { buffer, count in
            engf_pcap_block_copy(block, buffer.baseAddress, length)
            count = length
        }
        engf_pcap_block_free(block)
    }

    mutating func number<N: FixedWidthInteger>(_: N.Type = N.self) -> N {
        let size = MemoryLayout<N>.size
        guard bytes.count - at >= size else { at = bytes.count; return 0 }
        defer { at += size }
        return N(littleEndian: bytes.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: at, as: N.self) })
    }

    mutating func count() -> Int { Int(clamping: number(UInt64.self)) }
    mutating func flag() -> Bool { number(UInt8.self) != 0 }
    mutating func double() -> Double { Double(bitPattern: number()) }
    mutating func time() -> Date { Date(timeIntervalSinceReferenceDate: double()) }

    mutating func raw() -> ArraySlice<UInt8> {
        let length = min(Int(number(UInt32.self)), bytes.count - at)
        defer { at += length }
        return bytes[at ..< at + length]
    }

    mutating func text() -> String { String(decoding: raw(), as: UTF8.self) }

    mutating func range() -> Range<Int> {
        let start = count()
        return start ..< start + count()
    }

    mutating func optional<T>(_ read: (inout PcapBlock) -> T) -> T? { flag() ? read(&self) : nil }

    mutating func list<T>(_ read: (inout PcapBlock) -> T) -> [T] {
        (0 ..< min(Int(number(UInt32.self)), bytes.count - at)).map { _ in read(&self) }
    }

    mutating func transport() -> String {
        switch number(UInt8.self) { case 0: "TCP"; case 1: "UDP"; case 2: "ICMP"; default: "ICMPv6" }
    }
}

extension Data {
    func bytes(_ range: Range<Int>) -> [UInt8] { [UInt8](dropFirst(range.lowerBound).prefix(range.count)) }
}
