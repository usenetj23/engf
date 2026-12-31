import ENGFRust
import Foundation

public enum DNSWire {
    public static let maxMessageBytes = 64 * 1024
    static let maxNameBytes = 255
    static let maxLabelBytes = 63
    static let maxNameLabels = 127
    private static let maxNameText = 253
    private static let maxAliasText = 8 * 254
    private static let usualEntries = 16, usualText = 2_048, usualAddresses = 32

    static func read(_ bytes: [UInt8]) throws -> (id: UInt16, flags: UInt16, questions: [DNSQuestion], records: [DNSResourceRecord]) {
        var entryRoom = usualEntries, textRoom = usualText
        while true {
            var message = EngfDNSMessage(), fault = EngfDNSFault(), text: [UInt8] = []
            let entries = [EngfDNSEntry](unsafeUninitializedCapacity: entryRoom) { entries, entryCount in
                text = [UInt8](unsafeUninitializedCapacity: textRoom) { text, textCount in
                    fault = engf_dns_read(bytes, bytes.count, &message, entries.baseAddress, entryRoom, text.baseAddress, textRoom)
                    textCount = min(textRoom, message.text)
                }
                entryCount = min(entryRoom, message.entries)
            }
            if let error = DNSPacketError(fault) { throw error }
            guard message.entries <= entryRoom, message.text <= textRoom else {
                (entryRoom, textRoom) = (message.entries, message.text)
                continue
            }
            func name(_ span: EngfDNSSpan) -> String { String(decoding: text[span.start..<span.start + span.length], as: UTF8.self) }
            let questions = entries.prefix(message.questions).map { entry in
                var question = DNSQuestion(name: name(entry.name), type: DNSRecordType(rawValue: entry.type), classCode: DNSClass(rawValue: entry.class_code))
                if (entry.wire.start, entry.wire.length) != (entry.name.start, entry.name.length) { question.wireName = name(entry.wire) }
                return question
            }
            let records = entries.dropFirst(message.questions).map { entry in
                DNSResourceRecord(name: name(entry.name), type: DNSRecordType(rawValue: entry.type), classCode: DNSClass(rawValue: entry.class_code),
                                  ttl: entry.ttl, data: Array(bytes[entry.data.start..<entry.data.start + entry.data.length]))
            }
            return (message.id, message.flags, questions, records)
        }
    }

    static func write(id: UInt16, flags: UInt16, questions: [DNSQuestion], records: [DNSResourceRecord]) throws -> [UInt8] {
        var text: [UInt8] = [], entries: [EngfDNSEntry] = []
        func put(_ bytes: some Collection<UInt8>) -> EngfDNSSpan {
            let start = text.count
            text.append(contentsOf: bytes)
            return EngfDNSSpan(start: start, length: text.count - start)
        }
        for question in questions {
            entries.append(EngfDNSEntry(name: put(question.name.utf8), wire: put(question.nameToWrite.utf8), data: EngfDNSSpan(), ttl: 0,
                                        type: question.type.rawValue, class_code: question.classCode.rawValue))
        }
        for record in records {
            entries.append(EngfDNSEntry(name: put(record.name.utf8), wire: EngfDNSSpan(), data: put(record.data), ttl: record.ttl,
                                        type: record.type.rawValue, class_code: record.classCode.rawValue))
        }
        let room = 12 + text.count + 12 * entries.count
        var fault = EngfDNSFault()
        let message = [UInt8](unsafeUninitializedCapacity: room) { out, count in
            fault = engf_dns_write(id, flags, questions.count, entries, entries.count, text, text.count, out.baseAddress, room, &count)
            count = min(count, room)
        }
        if let error = DNSPacketError(fault) { throw error }
        return message
    }

    static func replyFlags(to query: UInt16, code: DNSResponseCode) -> UInt16 { engf_dns_reply_flags(query, code.rawValue) }

    static func query(in data: Data) -> DNSQuery? {
        var id: UInt16 = 0
        let name = data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            String(unsafeUninitializedCapacity: maxNameText) { name in
                min(maxNameText, engf_dns_query(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &id, name.baseAddress, maxNameText))
            }
        }
        return name.isEmpty ? nil : DNSQuery(id: id, name: name)
    }

    static func aliases(in data: Data) -> [String] {
        let text = data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            String(unsafeUninitializedCapacity: maxAliasText) { out in
                min(maxAliasText, engf_dns_aliases(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, out.baseAddress, maxAliasText))
            }
        }
        return text.split(separator: "\n").map(String.init)
    }

    static func answers(in data: Data) -> DNSAnswer? {
        data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            var room = usualAddresses
            while true {
                var id: UInt16 = 0, found = 0, name = ""
                let addresses = [EngfDNSAddress](unsafeUninitializedCapacity: room) { addresses, count in
                    name = String(unsafeUninitializedCapacity: maxNameText) { name in
                        var length = 0
                        found = engf_dns_answers(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &id, name.baseAddress, maxNameText, &length,
                                                 addresses.baseAddress, room)
                        return min(maxNameText, length)
                    }
                    count = min(room, found)
                }
                guard found > 0 else { return nil }
                guard found <= room else { room = found; continue }
                return DNSAnswer(id: id, name: name, addresses: addresses.map { address in
                    IPAddress(rawBytes: withUnsafeBytes(of: address.bytes) { Array($0.prefix(address.length)) }).description
                })
            }
        }
    }
}

extension DNSPacketError {
    fileprivate init?(_ fault: EngfDNSFault) {
        switch fault.kind {
        case 0: return nil
        case 1: self = .tooShort(seen: fault.first)
        case 2: self = .oversized(seen: fault.first)
        case 3: self = .truncated(at: fault.first, needs: fault.second)
        case 4: self = .reservedLabelOctet(UInt8(truncatingIfNeeded: fault.first))
        case 5: self = .labelTooLong(seen: fault.first)
        case 6: self = .pointerLoop(at: fault.first, target: fault.second)
        case 7: self = .nameTooLong(seen: fault.first)
        case 8: self = .tooManyLabels(seen: fault.first)
        case 9: self = .embeddedDot
        case 10: self = .noQuestion
        case 11: self = .emptyLabel
        case 12: self = .trailingBytes(seen: fault.first)
        case 13: self = .recordTooLarge(seen: fault.first)
        default: self = .tooManyQuestions(seen: fault.first)
        }
    }
}

enum DNSResponseWire {
    struct Summary {
        var rcode: Int
        var answerCount: Int
        var ttlOffsets: [Int]
        var minimumAnswerTTL: UInt32?
        var negativeTTL: UInt32?
    }

    private static let smallestRecord = 11

    static func summary(_ bytes: [UInt8]) -> Summary? {
        let room = bytes.count / smallestRecord
        var summary = EngfDNSSummary(), found = -1
        let offsets = [Int](unsafeUninitializedCapacity: room) { offsets, count in
            found = engf_dns_summary(bytes, bytes.count, &summary, offsets.baseAddress, room)
            count = max(0, min(room, found))
        }
        guard found >= 0 else { return nil }
        return Summary(rcode: Int(summary.code), answerCount: Int(summary.answers), ttlOffsets: offsets,
                       minimumAnswerTTL: summary.has_ttl ? summary.ttl : nil, negativeTTL: summary.has_negative_ttl ? summary.negative_ttl : nil)
    }

    static func answers(_ response: [UInt8], query: [UInt8]) -> Bool {
        engf_dns_is_answer(response, response.count, query, query.count)
    }

    static func age(_ bytes: inout [UInt8], ttlOffsets: [Int], elapsed: UInt32, remaining: UInt32) {
        engf_dns_age(&bytes, bytes.count, ttlOffsets, ttlOffsets.count, elapsed, remaining)
    }
}
