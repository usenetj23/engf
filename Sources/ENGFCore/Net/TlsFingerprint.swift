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
        guard var block = PcapCore.clientHello(payload) else { return nil }
        func numbers() -> [UInt16] { block.list { $0.number() } }
        let legacyVersion = block.number(UInt16.self), versions = numbers(), ciphers = numbers(), extensions = numbers()
        let curves = numbers(), signatures = numbers(), keyShares = numbers(), pointFormats = Array(block.raw())
        let protocols = block.list { $0.text() }, sni = block.optional { $0.text() }, offersECH = block.flag(), ja3 = block.text()
        return TlsClientHello(legacyVersion: legacyVersion, supportedVersions: versions, ciphers: ciphers, extensions: extensions,
                              curves: curves, pointFormats: pointFormats, signatureAlgorithms: signatures, alpnProtocols: protocols,
                              sni: sni, ja3String: ja3, ja3: md5Hex(ja3), keyShareGroups: keyShares, offersECH: offersECH)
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
        TlsServerHello.parse(payload)?.version
    }


    public static func ja3String(legacyVersion: UInt16, ciphers: [UInt16], extensions: [UInt16],
                                 curves: [UInt16], pointFormats: [UInt8]) -> String {
        PcapCore.ja3Text(version: legacyVersion, ciphers: ciphers, extensions: extensions, curves: curves, pointFormats: pointFormats)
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
        PcapCore.isGREASE(UInt16(truncatingIfNeeded: value))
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
}
