import Foundation
@testable import ENGFCore


enum ReferenceDNS {
    static let maxMessageBytes = 64 * 1024
    static let headerBytes = 12
    static let maxNameBytes = 255
    static let maxLabelBytes = 63
    static let maxNameLabels = 127
    static let maxQuestions = 64
    static let maxPointerJumps = 16

    static func u16(_ bytes: [UInt8], _ at: Int) -> UInt16 { UInt16(bytes[at]) << 8 | UInt16(bytes[at + 1]) }

    static func u32(_ bytes: [UInt8], _ at: Int) -> UInt32 {
        UInt32(bytes[at]) << 24 | UInt32(bytes[at + 1]) << 16 | UInt32(bytes[at + 2]) << 8 | UInt32(bytes[at + 3])
    }

    static func put16(_ value: UInt16, into out: inout [UInt8]) {
        out.append(UInt8(truncatingIfNeeded: value >> 8)); out.append(UInt8(truncatingIfNeeded: value))
    }

    static func put32(_ value: UInt32, into out: inout [UInt8]) {
        out.append(UInt8(truncatingIfNeeded: value >> 24)); out.append(UInt8(truncatingIfNeeded: value >> 16))
        out.append(UInt8(truncatingIfNeeded: value >> 8)); out.append(UInt8(truncatingIfNeeded: value))
    }

    static let maxNameTextBytes = 253

    static func validate(name: String) throws {
        guard name.utf8.count <= maxNameTextBytes else { throw DNSPacketError.nameTooLong(seen: name.utf8.count) }
        guard !name.isEmpty else { return }
        let labels = name.utf8.split(separator: 0x2e, omittingEmptySubsequences: false)
        guard labels.count <= maxNameLabels else { throw DNSPacketError.tooManyLabels(seen: labels.count) }
        var wireBytes = 1
        for label in labels {
            let size = label.count
            guard size > 0 else { throw DNSPacketError.emptyLabel }
            guard size <= maxLabelBytes else { throw DNSPacketError.labelTooLong(seen: size) }
            wireBytes += size + 1
        }
        guard wireBytes <= maxNameBytes else { throw DNSPacketError.nameTooLong(seen: wireBytes) }
    }

    struct Packet {
        var id: UInt16
        var flags: UInt16
        var questions: [DNSQuestion]
        var records: [DNSResourceRecord]

        func check() throws {
            for question in questions {
                try ReferenceDNS.validate(name: question.name)
                try ReferenceDNS.validate(name: question.nameToWrite)
            }
            for record in records {
                try ReferenceDNS.validate(name: record.name)
                guard record.data.count <= 0xffff else { throw DNSPacketError.recordTooLarge(seen: record.data.count) }
            }
            let size = bytes().count
            guard size <= ReferenceDNS.maxMessageBytes else { throw DNSPacketError.oversized(seen: size) }
        }

        func bytes() -> [UInt8] {
            var out: [UInt8] = []
            out.reserveCapacity(questions.count * 24 + records.count * 40 + ReferenceDNS.headerBytes)
            ReferenceDNS.put16(id, into: &out); ReferenceDNS.put16(flags, into: &out)
            ReferenceDNS.put16(UInt16(truncatingIfNeeded: questions.count), into: &out)
            ReferenceDNS.put16(UInt16(truncatingIfNeeded: records.count), into: &out)
            ReferenceDNS.put16(0, into: &out); ReferenceDNS.put16(0, into: &out)
            for question in questions {
                writeName(question.nameToWrite, into: &out)
                ReferenceDNS.put16(question.type.rawValue, into: &out); ReferenceDNS.put16(question.classCode.rawValue, into: &out)
            }
            for record in records {
                writeName(record.name, into: &out)
                ReferenceDNS.put16(record.type.rawValue, into: &out); ReferenceDNS.put16(record.classCode.rawValue, into: &out)
                ReferenceDNS.put32(record.ttl, into: &out)
                ReferenceDNS.put16(UInt16(truncatingIfNeeded: record.data.count), into: &out)
                out.append(contentsOf: record.data)
            }
            return out
        }

        private func writeName(_ name: String, into out: inout [UInt8]) {
            guard !name.isEmpty else { out.append(0); return }
            for label in name.utf8.split(separator: 0x2e, omittingEmptySubsequences: false) {
                let raw = [UInt8](label)
                precondition(raw.count > 0 && raw.count <= ReferenceDNS.maxLabelBytes, "unvalidated DNS name \(name)")
                out.append(UInt8(raw.count)); out.append(contentsOf: raw)
            }
            out.append(0)
        }
    }

    static func parse(_ bytes: [UInt8]) throws -> Packet {
        guard bytes.count <= ReferenceDNS.maxMessageBytes else { throw DNSPacketError.oversized(seen: bytes.count) }
        guard bytes.count >= ReferenceDNS.headerBytes else { throw DNSPacketError.tooShort(seen: bytes.count) }
        let id = ReferenceDNS.u16(bytes, 0), flags = ReferenceDNS.u16(bytes, 2)
        let questionCount = Int(ReferenceDNS.u16(bytes, 4)), answerCount = Int(ReferenceDNS.u16(bytes, 6))
        let unmodelledCount = Int(ReferenceDNS.u16(bytes, 8)) + Int(ReferenceDNS.u16(bytes, 10))
        guard questionCount > 0 || flags & 0x8000 != 0 else { throw DNSPacketError.noQuestion }
        guard questionCount <= ReferenceDNS.maxQuestions else { throw DNSPacketError.tooManyQuestions(seen: questionCount) }

        var offset = ReferenceDNS.headerBytes
        var questions: [DNSQuestion] = []
        for _ in 0..<questionCount {
            let (name, wireName) = try readNameKeepingCase(bytes, &offset)
            guard offset + 4 <= bytes.count else { throw DNSPacketError.truncated(at: offset, needs: 4) }
            let type = DNSRecordType(rawValue: ReferenceDNS.u16(bytes, offset))
            let classCode = DNSClass(rawValue: ReferenceDNS.u16(bytes, offset + 2))
            offset += 4
            var question = DNSQuestion(name: name, type: type, classCode: classCode)
            question.wireName = wireName
            questions.append(question)
        }

        var records: [DNSResourceRecord] = []
        for _ in 0..<answerCount {
            let name = try readName(bytes, &offset)
            guard offset + 10 <= bytes.count else { throw DNSPacketError.truncated(at: offset, needs: 10) }
            let type = DNSRecordType(rawValue: ReferenceDNS.u16(bytes, offset))
            let classCode = DNSClass(rawValue: ReferenceDNS.u16(bytes, offset + 2))
            let ttl = ReferenceDNS.u32(bytes, offset + 4)
            let dataLength = Int(ReferenceDNS.u16(bytes, offset + 8))
            offset += 10
            guard offset + dataLength <= bytes.count else { throw DNSPacketError.truncated(at: offset, needs: dataLength) }
            records.append(DNSResourceRecord(name: name, type: type, classCode: classCode, ttl: ttl,
                                             data: Array(bytes[offset..<offset + dataLength])))
            offset += dataLength
        }

        guard unmodelledCount > 0 || offset == bytes.count else { throw DNSPacketError.trailingBytes(seen: bytes.count - offset) }
        return Packet(id: id, flags: flags, questions: questions, records: records)
    }

    private static func readName(_ bytes: [UInt8], _ offset: inout Int) throws -> String {
        try readNameKeepingCase(bytes, &offset).name
    }

    private static func readNameKeepingCase(_ bytes: [UInt8], _ offset: inout Int) throws -> (name: String, wireName: String) {
        var labels: [String] = []
        var position = offset
        var resume: Int?
        var wireBytes = 0, jumps = 0
        while true {
            guard position < bytes.count else { throw DNSPacketError.truncated(at: position, needs: 1) }
            let length = Int(bytes[position])
            if length == 0 { position += 1; wireBytes += 1; break }
            if length & 0xc0 == 0xc0 {
                guard position + 1 < bytes.count else { throw DNSPacketError.truncated(at: position, needs: 2) }
                let target = (length & 0x3f) << 8 | Int(bytes[position + 1])
                guard target >= ReferenceDNS.headerBytes, target < position else { throw DNSPacketError.pointerLoop(at: position, target: target) }
                jumps += 1
                guard jumps <= ReferenceDNS.maxPointerJumps else { throw DNSPacketError.pointerLoop(at: position, target: target) }
                if resume == nil { resume = position + 2 }
                wireBytes += 2
                guard wireBytes <= ReferenceDNS.maxNameBytes else { throw DNSPacketError.nameTooLong(seen: wireBytes) }
                position = target
                continue
            }
            guard length & 0xc0 == 0 else { throw DNSPacketError.reservedLabelOctet(bytes[position]) }
            guard length <= ReferenceDNS.maxLabelBytes else { throw DNSPacketError.labelTooLong(seen: length) }
            guard position + 1 + length <= bytes.count else { throw DNSPacketError.truncated(at: position, needs: 1 + length) }
            let label = bytes[(position + 1)..<(position + 1 + length)]
            guard !label.contains(0x2e) else { throw DNSPacketError.embeddedDot }
            labels.append(String(decoding: label, as: UTF8.self))
            guard labels.count <= ReferenceDNS.maxNameLabels else { throw DNSPacketError.tooManyLabels(seen: labels.count) }
            wireBytes += 1 + length
            guard wireBytes <= ReferenceDNS.maxNameBytes else { throw DNSPacketError.nameTooLong(seen: wireBytes) }
            position += 1 + length
        }
        offset = resume ?? position
        let raw = labels.joined(separator: ".")
        let name = DomainName.normalize(raw)
        try ReferenceDNS.validate(name: name)
        let wireName = (try? ReferenceDNS.validate(name: raw)) != nil ? raw : name
        return (name, wireName)
    }
}

enum ReferenceDNSMessage {
    static func query(in data: Data) -> DNSQuery? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }
        let flags = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
        guard flags & 0x8000 == 0, flags & 0x7800 == 0 else { return nil }
        guard (Int(bytes[4]) << 8 | Int(bytes[5])) == 1 else { return nil }
        var offset = 12
        guard let name = readName(bytes, &offset), DomainName.isValid(name) else { return nil }
        return DNSQuery(id: UInt16(bytes[0]) << 8 | UInt16(bytes[1]), name: DomainName.normalize(name))
    }

    static func answers(in data: Data) -> DNSAnswer? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }
        let flags = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
        guard flags & 0x8000 != 0, flags & 0x7800 == 0, flags & 0x0200 == 0, flags & 0x000f == 0 else { return nil }
        let questions = Int(bytes[4]) << 8 | Int(bytes[5]), answerCount = Int(bytes[6]) << 8 | Int(bytes[7])
        guard questions == 1, answerCount > 0 else { return nil }

        var offset = 12
        guard let name = readName(bytes, &offset), !name.isEmpty, offset + 4 <= bytes.count else { return nil }
        offset += 4

        var addresses: [String] = []
        for _ in 0..<answerCount {
            guard skipName(bytes, &offset), offset + 10 <= bytes.count else { break }
            let type = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
            let recordClass = Int(bytes[offset + 2]) << 8 | Int(bytes[offset + 3])
            let length = Int(bytes[offset + 8]) << 8 | Int(bytes[offset + 9])
            offset += 10
            guard offset + length <= bytes.count else { break }
            if recordClass == 1, let address = address(type: type, bytes[offset..<offset + length]) { addresses.append(address) }
            offset += length
        }
        guard !addresses.isEmpty, DomainName.isValid(name) else { return nil }
        return DNSAnswer(id: UInt16(bytes[0]) << 8 | UInt16(bytes[1]), name: DomainName.normalize(name), addresses: addresses)
    }

    private static func address(type: Int, _ data: ArraySlice<UInt8>) -> String? {
        switch (type, data.count) {
        case (1, 4):
            return IPAddress(data.map(String.init).joined(separator: "."))?.description
        case (28, 16):
            let groups = stride(from: data.startIndex, to: data.endIndex, by: 2).map { String(UInt16(data[$0]) << 8 | UInt16(data[$0 + 1]), radix: 16) }
            return IPAddress(groups.joined(separator: ":"))?.description
        default:
            return nil
        }
    }

    private static func readName(_ bytes: [UInt8], _ offset: inout Int) -> String? {
        var labels: [String] = []
        var position = offset
        var end: Int?
        var jumps = 0
        while true {
            guard position < bytes.count else { return nil }
            let length = Int(bytes[position])
            if length == 0 { position += 1; break }
            if length & 0xc0 == 0xc0 {
                guard position + 1 < bytes.count, jumps < 16 else { return nil }
                if end == nil { end = position + 2 }
                position = (length & 0x3f) << 8 | Int(bytes[position + 1])
                jumps += 1
                continue
            }
            guard length & 0xc0 == 0, position + 1 + length <= bytes.count else { return nil }
            labels.append(String(decoding: bytes[position + 1..<position + 1 + length], as: UTF8.self))
            position += 1 + length
            guard labels.count <= 127 else { return nil }
        }
        offset = end ?? position
        return labels.joined(separator: ".")
    }

    private static func skipName(_ bytes: [UInt8], _ offset: inout Int) -> Bool {
        while offset < bytes.count {
            let length = Int(bytes[offset])
            if length == 0 { offset += 1; return true }
            if length & 0xc0 == 0xc0 { offset += 2; return offset <= bytes.count }
            guard length & 0xc0 == 0 else { return false }
            offset += 1 + length
        }
        return false
    }
}

enum ReferenceDNSResponseWire {
    struct Summary {
        var rcode: Int
        var answerCount: Int
        var ttlOffsets: [Int]
        var minimumAnswerTTL: UInt32?
        var negativeTTL: UInt32?
    }

    static func summary(_ b: [UInt8]) -> Summary? {
        guard b.count >= 12, b[2] & 0x80 != 0, b[2] & 0x78 == 0, b[2] & 0x02 == 0 else { return nil }
        let questions = Int(b[4]) << 8 | Int(b[5]), counts = [Int(b[6]) << 8 | Int(b[7]), Int(b[8]) << 8 | Int(b[9]), Int(b[10]) << 8 | Int(b[11])]
        guard questions == 1 else { return nil }
        var at = 12
        for _ in 0..<questions { guard let n = skipName(b, at), n + 4 <= b.count else { return nil }; at = n + 4 }
        var result = Summary(rcode: Int(b[3] & 0x0F), answerCount: counts[0], ttlOffsets: [], minimumAnswerTTL: nil, negativeTTL: nil)
        for (section, count) in counts.enumerated() {
            for _ in 0..<count {
                guard let n = skipName(b, at), n + 10 <= b.count else { return nil }
                let type = Int(b[n]) << 8 | Int(b[n + 1]), ttl = u32(b, n + 4), length = Int(b[n + 8]) << 8 | Int(b[n + 9])
                let end = n + 10 + length
                guard end <= b.count else { return nil }
                if type != 41 { result.ttlOffsets.append(n + 4) }
                if section == 0, type != 41 { result.minimumAnswerTTL = min(result.minimumAnswerTTL ?? ttl, ttl) }
                if section == 1, type == 6, length >= 4 {
                    let negative = min(ttl, u32(b, end - 4))
                    result.negativeTTL = min(result.negativeTTL ?? negative, negative)
                }
                at = end
            }
        }
        return result
    }

    static func answers(_ response: [UInt8], query: [UInt8]) -> Bool {
        guard response.count >= 12, query.count >= 12, response[4] == 0, response[5] == 1, query[4] == 0, query[5] == 1,
              let r = skipName(response, 12), let q = skipName(query, 12), r + 4 <= response.count, q + 4 <= query.count,
              r == q else { return false }
        let lower: (UInt8) -> UInt8 = { (65...90).contains($0) ? $0 + 32 : $0 }
        return (12..<(r + 4)).allSatisfy { lower(response[$0]) == lower(query[$0]) }
    }

    private static func u32(_ b: [UInt8], _ i: Int) -> UInt32 { UInt32(b[i]) << 24 | UInt32(b[i + 1]) << 16 | UInt32(b[i + 2]) << 8 | UInt32(b[i + 3]) }

    private static func skipName(_ b: [UInt8], _ start: Int) -> Int? {
        var i = start
        while i < b.count {
            let length = Int(b[i])
            if length == 0 { return i + 1 }
            if length & 0xC0 == 0xC0 { return i + 2 <= b.count ? i + 2 : nil }
            if length & 0xC0 != 0 { return nil }
            i += 1 + length
        }
        return nil
    }

    static func age(_ b: inout [UInt8], _ offsets: [Int], elapsed: UInt32, remaining: UInt32) {
        for offset in offsets {
            let ttl = UInt32(b[offset]) << 24 | UInt32(b[offset + 1]) << 16 | UInt32(b[offset + 2]) << 8 | UInt32(b[offset + 3])
            let aged = min(ttl > elapsed ? ttl - elapsed : 0, remaining)
            b[offset] = UInt8(aged >> 24); b[offset + 1] = UInt8((aged >> 16) & 0xFF); b[offset + 2] = UInt8((aged >> 8) & 0xFF); b[offset + 3] = UInt8(aged & 0xFF)
        }
    }
}
