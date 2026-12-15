import Foundation

public struct SiteCertificate: Sendable, Equatable {
    public var subject: String?
    public var issuer: String?
    public var notBefore: Date?
    public var notAfter: Date?

    private struct Element { var tag: UInt8; var body: Range<Int> }

    public init(subject: String?, issuer: String?, notBefore: Date?, notAfter: Date?) {
        self.subject = subject; self.issuer = issuer; self.notBefore = notBefore; self.notAfter = notAfter
    }

    public init?(der: Data) {
        let bytes = [UInt8](der)
        guard let cert = Self.element(bytes, at: 0, limit: bytes.count), cert.tag == 0x30,
              let tbs = Self.element(bytes, at: cert.body.lowerBound, limit: cert.body.upperBound), tbs.tag == 0x30 else { return nil }
        var position = tbs.body.lowerBound
        var fields: [Element] = []
        while position < tbs.body.upperBound, fields.count < 7, let e = Self.element(bytes, at: position, limit: tbs.body.upperBound) {
            fields.append(e)
            position = e.body.upperBound
        }
        let offset = fields.first?.tag == 0xA0 ? 1 : 0
        guard fields.count >= offset + 5 else { return nil }
        let issuerElement = fields[offset + 2], validity = fields[offset + 3], subjectElement = fields[offset + 4]
        let times = Self.children(bytes, of: validity)
        guard times.count == 2 else { return nil }
        issuer = Self.name(bytes, issuerElement)
        subject = Self.name(bytes, subjectElement)
        notBefore = Self.time(bytes, times[0])
        notAfter = Self.time(bytes, times[1])
    }


    private static func element(_ b: [UInt8], at start: Int, limit: Int) -> Element? {
        guard start + 2 <= limit, limit <= b.count else { return nil }
        let tag = b[start]
        var length = Int(b[start + 1])
        var body = start + 2
        if length & 0x80 != 0 {
            let count = length & 0x7f
            guard count >= 1, count <= 4, body + count <= limit else { return nil }
            length = 0
            for i in 0..<count { length = length << 8 | Int(b[body + i]) }
            body += count
        }
        guard length >= 0, body + length <= limit else { return nil }
        return Element(tag: tag, body: body..<(body + length))
    }

    private static func children(_ b: [UInt8], of parent: Element) -> [Element] {
        var result: [Element] = []
        var position = parent.body.lowerBound
        while position < parent.body.upperBound, let e = element(b, at: position, limit: parent.body.upperBound) {
            result.append(e)
            position = e.body.upperBound
        }
        return result
    }

    private static let commonName: [UInt8] = [0x55, 0x04, 0x03]
    private static let organization: [UInt8] = [0x55, 0x04, 0x0A]

    private static func name(_ b: [UInt8], _ sequence: Element) -> String? {
        var found: [String: String] = [:]
        for set in children(b, of: sequence) {
            for pair in children(b, of: set) {
                let parts = children(b, of: pair)
                guard parts.count == 2, parts[0].tag == 0x06 else { continue }
                let oid = Array(b[parts[0].body])
                let key = oid == commonName ? "cn" : oid == organization ? "o" : nil
                if let key, let text = string(b, parts[1]) { found[key] = text }
            }
        }
        return found["cn"] ?? found["o"]
    }

    private static func string(_ b: [UInt8], _ e: Element) -> String? {
        let raw = Array(b[e.body])
        switch e.tag {
        case 0x1E:
            return String(data: Data(raw), encoding: .utf16BigEndian)
        case 0x0C, 0x13, 0x16, 0x14, 0x1B:
            return String(decoding: raw, as: UTF8.self)
        default:
            return nil
        }
    }

    private static func time(_ b: [UInt8], _ e: Element) -> Date? {
        let text = String(decoding: b[e.body], as: UTF8.self)
        let digits: String
        switch e.tag {
        case 0x17:
            guard text.count >= 12, let year = Int(text.prefix(2)) else { return nil }
            digits = (year >= 50 ? "19" : "20") + text.prefix(12)
        case 0x18:
            guard text.count >= 14 else { return nil }
            digits = String(text.prefix(14))
        default:
            return nil
        }
        let n = digits.compactMap { $0.wholeNumberValue }
        guard n.count == 14 else { return nil }
        func v(_ r: Range<Int>) -> Int { n[r].reduce(0) { $0 * 10 + $1 } }
        var parts = DateComponents()
        parts.year = v(0..<4); parts.month = v(4..<6); parts.day = v(6..<8)
        parts.hour = v(8..<10); parts.minute = v(10..<12); parts.second = v(12..<14)
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar.date(from: parts)
    }
}
