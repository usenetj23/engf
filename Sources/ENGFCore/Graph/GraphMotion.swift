import Foundation
import CoreGraphics

public enum GraphMotion {
    public static let pulsePeriod: TimeInterval = 2.4

    public static func pulseCount(bytes: UInt64) -> Int {
        switch bytes {
        case 0: 0
        case ..<100_000: 1
        case ..<2_000_000: 2
        default: 3
        }
    }

    public static func pulsePositions(count: Int, at time: TimeInterval, id: String) -> [CGFloat] {
        guard count > 0 else { return [] }
        let base = time / pulsePeriod + Double(seed(of: id) % 100) / 100
        return (0..<count).map { CGFloat((base + Double($0) / Double(count)).truncatingRemainder(dividingBy: 1)) }
    }

    private static func seed(of id: String) -> UInt64 {
        id.utf8.reduce(0xcbf2_9ce4_8422_2325) { ($0 ^ UInt64($1)) &* 0x100_0000_01b3 }
    }
}
