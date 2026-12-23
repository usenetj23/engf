import SwiftUI

public extension Font {
    static var egMono: Font { .system(.body, design: .monospaced) }
    static var egMonoSmall: Font { .system(.callout, design: .monospaced) }
    static var egSectionTitle: Font { .system(.subheadline, design: .default, weight: .semibold) }
    static var egStat: Font { .system(size: 26, weight: .semibold, design: .default).monospacedDigit() }
    static let egBadge = Font.system(size: 10, weight: .semibold)
    static let egHero = Font.system(size: 34)
    static func egMapLabel(_ weight: Font.Weight = .medium) -> Font { .system(size: egMapLabelSize, weight: weight) }
    static let egMapLabelSize: CGFloat = 11
}
