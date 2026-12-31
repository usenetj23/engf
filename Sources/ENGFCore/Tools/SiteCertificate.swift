import ENGFRust
import Foundation

public struct SiteCertificate: Sendable, Equatable {
    public var subject: String?
    public var issuer: String?
    public var notBefore: Date?
    public var notAfter: Date?

    public init(subject: String?, issuer: String?, notBefore: Date?, notAfter: Date?) {
        self.subject = subject; self.issuer = issuer; self.notBefore = notBefore; self.notAfter = notAfter
    }

    public init?(der: Data) {
        let read = der.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return WireReader.filled { engf_certificate_read(bytes.baseAddress, bytes.count, $0, $1) }
        }
        var reader = WireReader(read)
        guard let subject = reader.optionalText(), let issuer = reader.optionalText(),
              let start = reader.optionalWhole(), let end = reader.optionalWhole() else { return nil }
        self.init(subject: subject, issuer: issuer, notBefore: start.map { Date(timeIntervalSince1970: Double($0)) },
                  notAfter: end.map { Date(timeIntervalSince1970: Double($0)) })
    }
}
