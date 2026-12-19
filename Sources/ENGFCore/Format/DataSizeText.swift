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
        return String(format: "%.*f", Int32(decimals), scaled) + " " + sizeUnits[step]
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
        var groups: [String] = []
        var remaining = n.magnitude
        repeat {
            let group = String(remaining % 1000)
            remaining /= 1000
            groups.append(remaining > 0 ? String(repeating: "0", count: 3 - group.count) + group : group)
        } while remaining > 0
        return (n < 0 ? "-" : "") + groups.reversed().joined(separator: ",")
    }
}
