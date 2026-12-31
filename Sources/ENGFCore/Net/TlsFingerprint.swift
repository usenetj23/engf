import CryptoKit
import ENGFRust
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
        payload.withUnsafeBufferPointer { engf_tls_record($0.baseAddress, $0.count) } == 2
    }

    public static func looksLikeTLSRecordHeader(_ payload: ArraySlice<UInt8>) -> Bool {
        payload.withUnsafeBufferPointer { engf_tls_record($0.baseAddress, $0.count) } != 0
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

    public static func ja4Lite(_ hello: TlsClientHello) -> String {
        var block = withOptional(hello.sni) { name in
            withOptional(hello.alpnProtocols.first) { first in
                PcapBlock(engf_tls_ja4_lite(hello.version, hello.ciphers.count, hello.extensions.count, name.baseAddress, name.count, first.baseAddress, first.count))
            }
        }
        return block.text()
    }

    private static func withOptional<T>(_ text: String?, _ body: (UnsafeBufferPointer<UInt8>) -> T) -> T {
        guard var text else { return body(UnsafeBufferPointer(start: nil, count: 0)) }
        return text.withUTF8(body)
    }

    private static func short(_ write: (UnsafeMutablePointer<UInt8>?, Int) -> Int) -> String {
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 8) { room in
            room.initialize(repeating: 0)
            return String(decoding: room.prefix(write(room.baseAddress, room.count)), as: UTF8.self)
        }
    }

    public static func isGREASE(_ value: Int) -> Bool {
        PcapCore.isGREASE(UInt16(truncatingIfNeeded: value))
    }

    public static func versionAbbrev(_ version: UInt16) -> String {
        short { engf_tls_version_tag(version, $0, $1) }
    }

    public static func alpnCode(_ firstProtocol: String?) -> String {
        withOptional(firstProtocol) { first in short { engf_tls_alpn_code(first.baseAddress, first.count, $0, $1) } }
    }

    public static func isIPAddressLiteral(_ sni: String) -> Bool {
        withOptional(sni) { engf_tls_names_address($0.baseAddress, $0.count) }
    }
}
