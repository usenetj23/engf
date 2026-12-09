import Foundation

public enum Punycode {
    private static let base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128
    private static let maxLabelLength = 63

    public static func decode(_ label: String) -> String? {
        let input = Array(label.lowercased().utf8)
        guard !input.isEmpty, input.count <= maxLabelLength, input.allSatisfy({ $0 < 128 }) else { return nil }
        let dash = input.lastIndex(of: UInt8(ascii: "-"))
        var output: [Int] = dash.map { input[..<$0].map(Int.init) } ?? []
        var position = dash.map { $0 + 1 } ?? 0
        guard position < input.count else { return nil }
        var n = initialN, i = 0, bias = initialBias
        while position < input.count {
            let old = i
            var weight = 1, k = base
            while true {
                guard position < input.count, let digit = value(input[position]) else { return nil }
                position += 1
                i += digit * weight
                guard i <= Int(Int32.max) else { return nil }
                let threshold = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias)
                if digit < threshold { break }
                weight *= base - threshold
                k += base
                guard weight <= Int(Int32.max) else { return nil }
            }
            let length = output.count + 1
            bias = adapt(i - old, length, first: old == 0)
            n += i / length
            i %= length
            guard n <= 0x10FFFF, length <= maxLabelLength else { return nil }
            output.insert(n, at: i)
            i += 1
        }
        var scalars = String.UnicodeScalarView()
        for code in output {
            guard let scalar = Unicode.Scalar(code) else { return nil }
            scalars.append(scalar)
        }
        return String(scalars)
    }

    private static func value(_ byte: UInt8) -> Int? {
        switch byte {
        case UInt8(ascii: "a")...UInt8(ascii: "z"): Int(byte - UInt8(ascii: "a"))
        case UInt8(ascii: "0")...UInt8(ascii: "9"): Int(byte - UInt8(ascii: "0")) + 26
        default: nil
        }
    }

    private static func adapt(_ delta: Int, _ length: Int, first: Bool) -> Int {
        var delta = first ? delta / damp : delta / 2
        delta += delta / length
        var k = 0
        while delta > ((base - tMin) * tMax) / 2 {
            delta /= base - tMin
            k += base
        }
        return k + (base - tMin + 1) * delta / (delta + skew)
    }
}
