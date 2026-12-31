import Foundation
import os

public enum Formatting {
    private static let sizeUnits = ["B", "KB", "MB", "GB", "TB", "PB"]

    public static func bytes(_ value: UInt64) -> String {
        var scaled = Double(value)
        var step = sizeUnits.startIndex
        while scaled >= 1000 && step < sizeUnits.index(before: sizeUnits.endIndex) {
            scaled /= 1000
            step += 1
        }
        let decimals = fractionDigits(of: scaled, step: step)
        return decimal(scaled, digits: decimals) + " " + sizeUnits[step]
    }

    public static func decimal(_ value: Double, digits: Int) -> String {
        let text = String(format: "%.*f", Int32(digits), value)
        let mark = NumberMarks.current.decimal
        return mark == "." ? text : text.replacingOccurrences(of: ".", with: mark)
    }

    static func fractionDigits(of scaled: Double, step: Int) -> Int {
        guard step >= 2 else { return 0 }
        let wholeDigits = scaled < 10 ? 1 : (scaled < 100 ? 2 : 3)
        return min(step == 2 ? 1 : 2, 3 - wholeDigits)
    }

    public static func rate(_ bytesPerSecond: Double) -> String {
        rate(bytesPerSecond, inBits: ratesInBits.withLock { $0 })
    }

    public static func setRatesInBits(_ inBits: Bool) { ratesInBits.withLock { $0 = inBits } }

    private static let ratesInBits = OSAllocatedUnfairLock(initialState: false)

    public static func rate(_ bytesPerSecond: Double, inBits: Bool) -> String {
        let value = UInt64(max(0, bytesPerSecond))
        guard inBits else { return bytes(value) + "/s" }
        let text = bytes(value &* 8)
        return text.dropLast() + "b/s"
    }

    public static func rateParts(_ bytesPerSecond: Double) -> (value: String, unit: String) {
        let text = rate(bytesPerSecond)
        guard let space = text.firstIndex(of: " ") else { return (text, "") }
        return (String(text[..<space]), String(text[text.index(after: space)...]))
    }

    public static func count(_ n: Int) -> String {
        let marks = NumberMarks.current
        guard n.magnitude >= marks.leastGrouped else { return String(n) }
        var groups: [String] = []
        var remaining = n.magnitude
        repeat {
            let group = String(remaining % 1000)
            remaining /= 1000
            groups.append(remaining > 0 ? String(repeating: "0", count: 3 - group.count) + group : group)
        } while remaining > 0
        return (n < 0 ? "-" : "") + groups.reversed().joined(separator: marks.group)
    }
}

private struct NumberMarks {
    let decimal: String, group: String
    let leastGrouped: UInt

    private static let english = NumberMarks(decimal: ".", group: ",", leastGrouped: 1_000)
    private static let known = OSAllocatedUnfairLock(initialState: [String: NumberMarks]())

    static var current: NumberMarks {
        let language = Localization.language
        guard !language.hasPrefix("en") else { return english }
        return known.withLock { known in
            if let marks = known[language] { return marks }
            let locale = Localization.locale
            let isLoose = ["pl", "es", "pt"].contains(String(language.prefix(2)))
            let marks = NumberMarks(decimal: locale.decimalSeparator ?? ".", group: locale.groupingSeparator ?? ",", leastGrouped: isLoose ? 10_000 : 1_000)
            known[language] = marks
            return marks
        }
    }
}
