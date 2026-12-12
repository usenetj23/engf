import Foundation
import CoreGraphics

public enum GraphMotion {
    public static let driftAmplitude: CGFloat = 3
    public static let pulsePeriod: TimeInterval = 2.4

    public static func drift(_ id: String, at time: TimeInterval) -> CGSize {
        let seed = seed(of: id)
        let speed = 0.25 + Double(seed % 7) * 0.04
        let phase = Double(seed % 628) / 100
        return CGSize(width: driftAmplitude * CGFloat(sin(time * speed + phase)),
                      height: driftAmplitude * CGFloat(cos(time * speed * 0.8 + phase)))
    }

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
