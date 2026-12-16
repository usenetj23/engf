import Foundation

public struct TlsServerHello: Sendable, Hashable {
    public let version: UInt16
    public let cipherSuite: UInt16

    public init(version: UInt16, cipherSuite: UInt16) {
        self.version = version; self.cipherSuite = cipherSuite
    }

    public static func parse(_ payload: ArraySlice<UInt8>) -> TlsServerHello? {
        var wire = TlsFingerprint.Reader(payload)
        guard wire.u8() == 0x16, let recordVersion = wire.u16(), recordVersion >> 8 == 3,
              let recordLength = wire.u16(), recordLength > 0,
              let recordBytes = wire.take(min(Int(recordLength), wire.remaining)) else { return nil }
        var record = TlsFingerprint.Reader(recordBytes)
        guard record.u8() == 0x02, let length = record.u24(), let body = record.take(Int(length)) else { return nil }
        var hello = TlsFingerprint.Reader(body)
        guard let legacyVersion = hello.u16(), hello.skip(32),
              let sessionIDLength = hello.u8(), sessionIDLength <= 32, hello.skip(Int(sessionIDLength)),
              let cipherSuite = hello.u16(),
              hello.u8() != nil else { return nil }
        var version = legacyVersion
        if hello.remaining > 0 {
            guard let extensionsLength = hello.u16(), let extensions = hello.take(Int(extensionsLength)) else { return nil }
            var reader = TlsFingerprint.Reader(extensions)
            while let type = reader.u16(), let size = reader.u16() {
                guard let data = reader.take(Int(size)) else { return nil }
                if type == 43 {
                    var selected = TlsFingerprint.Reader(data)
                    guard data.count == 2, let chosen = selected.u16() else { return nil }
                    version = chosen
                }
            }
        }
        return TlsServerHello(version: version, cipherSuite: cipherSuite)
    }

    public static func parse(_ payload: [UInt8]) -> TlsServerHello? {
        parse(payload[0 ..< payload.count])
    }

    public var weakness: String? {
        var parts: [String] = []
        if let old = Self.weakVersion(version) { parts.append(old) }
        if let suite = Self.weakSuite(cipherSuite) { parts.append("\(suite) cipher suite \(String(format: "0x%04X", cipherSuite))") }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }

    static func weakVersion(_ version: UInt16) -> String? {
        switch version {
        case 0x0302: "TLS 1.1"
        case 0x0301: "TLS 1.0"
        case 0x0300: "SSL 3.0"
        case ..<0x0300: "SSL 2 or older"
        default: nil
        }
    }

    static func weakSuite(_ suite: UInt16) -> String? {
        if exportSuites.contains(suite) { return "Export" }
        if nullSuites.contains(suite) { return "NULL" }
        if rc4Suites.contains(suite) { return "RC4" }
        return nil
    }

    static let exportSuites: Set<UInt16> = [0x0003, 0x0006, 0x0008, 0x000B, 0x000E, 0x0011, 0x0014, 0x0017, 0x0019,
                                            0x0026, 0x0027, 0x0028, 0x0029, 0x002A, 0x002B]
    static let nullSuites: Set<UInt16> = [0x0000, 0x0001, 0x0002, 0x002C, 0x002D, 0x002E, 0x003B, 0x00B0, 0x00B1, 0x00B4,
                                          0x00B5, 0x00B8, 0x00B9, 0xC001, 0xC006, 0xC00B, 0xC010, 0xC015, 0xC039, 0xC03A,
                                          0xC03B, 0xC0B4, 0xC0B5]
    static let rc4Suites: Set<UInt16> = [0x0004, 0x0005, 0x0018, 0x0020, 0x0024, 0x008A, 0x008E, 0x0092, 0xC002, 0xC007,
                                         0xC00C, 0xC011, 0xC016, 0xC033]
}
