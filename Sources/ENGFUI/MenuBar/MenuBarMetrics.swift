import CoreGraphics

enum MenuBarMetrics {
    static let width: CGFloat = 344
    static let padding: CGFloat = 12
    static let spacing: CGFloat = 8

    static let header: CGFloat = 54
    static let footer: CGFloat = 30

    static let cardInset: CGFloat = 10
    private static let cardTitle: CGFloat = 16
    static let activeRow: CGFloat = 28
    static let rowCount = 5
    static let topAppRows = 3
    static let findingRow: CGFloat = 36
    static let findingRows = 2
    static let denied: CGFloat = 40
    static let tile: CGFloat = 46
    static let line: CGFloat = 40

    static let chart: CGFloat = 96
    static let chartAxis: CGFloat = 16
    static let chartRates: CGFloat = 16

    static var activity: CGFloat { cardInset * 2 + chart + chartAxis + spacing + rows(rowCount, of: activeRow) }
    static var tiles: CGFloat { stacked([tile, tile]) }
    static var topApps: CGFloat { titledCard(rows: rows(topAppRows, of: activeRow)) }
    static var findings: CGFloat { titledCard(rows: rows(findingRows, of: findingRow)) }

    static var sectionsArea: CGFloat { stacked([activity, denied, tiles, tile]) }
    static var contentHeight: CGFloat { stacked([header, sectionsArea, footer]) }
    static var height: CGFloat { padding + contentHeight + padding }

    static func stacked(_ heights: [CGFloat]) -> CGFloat {
        heights.reduce(0, +) + spacing * CGFloat(max(heights.count - 1, 0))
    }

    private static func rows(_ count: Int, of height: CGFloat) -> CGFloat { CGFloat(count) * height }
    private static func titledCard(rows: CGFloat) -> CGFloat { cardInset + cardTitle + rows + cardInset }
}
