import CryptoKit
import Foundation


public struct TlsClientHello: Sendable, Hashable {
    public let legacyVersion: UInt16
    public let supportedVersions: [UInt16]
    public let ciphers: [UInt16]
    public let extensions: [UInt16]
    public let curves: [UInt16]
    public let pointFormats: [UInt8]
    public let signatureAlgorithms: [UInt16]
    public let alpnProtocols: [String]
    public let sni: String?
    public let ja3String: String
    public let ja3: String
    public let keyShareGroups: [UInt16]
    public let offersECH: Bool

    public init(legacyVersion: UInt16, supportedVersions: [UInt16], ciphers: [UInt16],
                extensions: [UInt16], curves: [UInt16], pointFormats: [UInt8],
                signatureAlgorithms: [UInt16], alpnProtocols: [String], sni: String?,
                ja3String: String, ja3: String, keyShareGroups: [UInt16] = [], offersECH: Bool = false) {
        self.keyShareGroups = keyShareGroups; self.offersECH = offersECH
        self.legacyVersion = legacyVersion; self.supportedVersions = supportedVersions
        self.ciphers = ciphers; self.extensions = extensions; self.curves = curves
        self.pointFormats = pointFormats; self.signatureAlgorithms = signatureAlgorithms
        self.alpnProtocols = alpnProtocols; self.sni = sni
        self.ja3String = ja3String; self.ja3 = ja3
    }

    public var ja4Lite: String { TlsFingerprint.ja4Lite(self) }

    public var version: UInt16 { supportedVersions.max() ?? legacyVersion }

    public var versionAbbrev: String { TlsFingerprint.versionAbbrev(version) }

    public var alpnCode: String { TlsFingerprint.alpnCode(alpnProtocols.first) }
}


public enum TlsFingerprint {

    public static func clientHello(_ payload: ArraySlice<UInt8>) -> TlsClientHello? {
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
                              ja3String: ja3String, ja3: md5Hex(ja3String),
                              keyShareGroups: keyShareGroups, offersECH: offersECH)
    }

    public static func clientHello(_ payload: [UInt8]) -> TlsClientHello? {
        clientHello(payload[0 ..< payload.count])
    }

    public static func looksLikeTLSRecord(_ payload: ArraySlice<UInt8>) -> Bool {
        payload.count >= 2 && payload[payload.startIndex] == 0x16 && payload[payload.startIndex + 1] == 0x03
    }

    public static func looksLikeTLSRecordHeader(_ payload: ArraySlice<UInt8>) -> Bool {
        payload.count >= 2 && (0x14 ... 0x17).contains(payload[payload.startIndex])
            && payload[payload.startIndex + 1] == 0x03
    }

    public static func looksLikeTLSRecord(_ payload: [UInt8]) -> Bool {
        looksLikeTLSRecord(payload[0 ..< payload.count])
    }

    public static func serverHelloVersion(_ payload: [UInt8]) -> UInt16? {
        serverHelloVersion(payload[0 ..< payload.count])
    }

    public static func serverHelloVersion(_ payload: ArraySlice<UInt8>) -> UInt16? {
        guard var record = boundedRecord(payload, expecting: 0x16) else { return nil }
        guard let handshakeType = record.u8(), handshakeType == 0x02,
              let handshakeLength = record.u24(),
              let body = record.take(Int(handshakeLength)) else { return nil }
        var r = Reader(body)
        guard let legacyVersion = r.u16(), r.take(32) != nil,
              let sessionIDLength = r.u8(), r.skip(Int(sessionIDLength)),
              r.u16() != nil,
              let compressionLength = r.u8(), r.skip(Int(compressionLength)),
              let extensionsLength = r.u16(),
              let extensionBytes = r.take(Int(extensionsLength)) else { return nil }

        var extensionReader = Reader(extensionBytes)
        while let type = extensionReader.u16(),
              let length = extensionReader.u16(),
              let data = extensionReader.take(Int(length)) {
            if Int(type) == 43, let first = u16List(lengthPrefixed(data, width: 1), greaseFiltered: true).first {
                return first
            }
        }
        return legacyVersion
    }


    public static func ja3String(legacyVersion: UInt16, ciphers: [UInt16], extensions: [UInt16],
                                 curves: [UInt16], pointFormats: [UInt8]) -> String {
        "\(legacyVersion),\(decimal(ciphers)),\(decimal(extensions)),\(decimal(curves)),\(decimal(pointFormats))"
    }

    public static func md5Hex(_ text: String) -> String {
        Insecure.MD5.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    public static let noSNIPlaceholder = "000000000000"
    public static let noALPNPlaceholder = "000000"
    public static let maxSNILabel = 12
    public static let maxALPNPrefix = 6

    public static func ja4Lite(_ hello: TlsClientHello) -> String {
        let sniFlag = hello.sni.map { isIPAddressLiteral($0) ? "i" : "d" } ?? "i"
        let cipherCount = String(format: "%02d", min(hello.ciphers.count, 99))
        let extensionCount = String(format: "%02d", min(hello.extensions.count, 99))
        let part1 = "t\(hello.versionAbbrev)\(sniFlag)\(cipherCount)\(extensionCount)\(hello.alpnCode)"

        let sniLabel = hello.sni.flatMap { name in
            name.split(separator: ".").first.map { String($0).lowercased() }
        } ?? noSNIPlaceholder
        let alpnPrefix = hello.alpnProtocols.first.map { proto in
            String(proto.lowercased().replacingOccurrences(of: ".", with: "-").prefix(maxALPNPrefix))
        } ?? noALPNPlaceholder
        return "\(part1)_\(sniLabel.prefix(maxSNILabel))_\(alpnPrefix)"
    }

    public static func isGREASE(_ value: Int) -> Bool {
        (value & 0x0F0F) == 0x0A0A && ((value >> 8) & 0xFF) == (value & 0xFF)
    }

    public static func versionAbbrev(_ version: UInt16) -> String {
        switch version {
        case 0x0304: "13"; case 0x0303: "12"; case 0x0302: "11"; case 0x0301: "10"; case 0x0300: "s3"
        default: "00"
        }
    }

    public static func alpnCode(_ firstProtocol: String?) -> String {
        guard let proto = firstProtocol, let first = proto.first else { return "00" }
        guard proto.count >= 2 else { return "\(first)0" }
        return "\(first)\(proto.last!)"
    }

    public static func isIPAddressLiteral(_ sni: String) -> Bool {
        IPAddress(sni.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))) != nil
    }


    private struct Reader {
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
}
