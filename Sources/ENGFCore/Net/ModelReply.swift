import Foundation

public enum ModelReply {
    static let maximumBytes = 100_000

    public static func json(in text: String) -> Any? {
        let answer = text.range(of: "</think>", options: .backwards).map { text[$0.upperBound...] } ?? text[...]
        let bytes = Array(answer.utf8)
        guard bytes.count <= maximumBytes else { return nil }
        var depth = 0, start = 0, isText = false, isEscaped = false
        var found: ClosedRange<Int>?
        for (index, byte) in bytes.enumerated() {
            if isText {
                if isEscaped { isEscaped = false } else if byte == UInt8(ascii: "\\") { isEscaped = true } else if byte == UInt8(ascii: "\"") { isText = false }
                continue
            }
            switch byte {
            case UInt8(ascii: "\""): isText = depth > 0
            case UInt8(ascii: "{"), UInt8(ascii: "["):
                if depth == 0 { start = index }
                depth += 1
            case UInt8(ascii: "}"), UInt8(ascii: "]"):
                guard depth > 0 else { continue }
                depth -= 1
                guard depth == 0 else { continue }
                if found != nil { return nil }
                found = start...index
            default: break
            }
        }
        guard depth == 0, let found else { return nil }
        return try? JSONSerialization.jsonObject(with: Data(bytes[found]))
    }
}
