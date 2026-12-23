import SwiftUI

nonisolated struct ChartPoint: Equatable, Sendable {
    var x: Double
    var y: Double
}

nonisolated struct ChartCurve: Shape {
    let points: [ChartPoint]
    let isFilled: Bool
    var isStraight = false

    private static var dot: CGFloat { 1.5 }

    func path(in rect: CGRect) -> Path {
        let inner = rect.insetBy(dx: 0, dy: 1)
        let place = { (x: Double, y: Double) in CGPoint(x: inner.minX + x * inner.width, y: inner.maxY - y * inner.height) }
        if points.count == 1, !isFilled, let only = points.first {
            let at = place(only.x, only.y)
            return Path(ellipseIn: CGRect(x: at.x - Self.dot, y: at.y - Self.dot, width: Self.dot * 2, height: Self.dot * 2))
        }
        guard points.count > 1 else { return Path() }
        return Path { path in
            let curve = points.map { place($0.x, $0.y) }
            path.move(to: curve[0])
            if isStraight { curve.dropFirst().forEach { path.addLine(to: $0) } } else { add(curve, to: &path) }
            guard isFilled else { return }
            path.addLine(to: place(points[points.count - 1].x, 0))
            path.addLine(to: place(points[0].x, 0))
            path.closeSubpath()
        }
    }

    private func add(_ curve: [CGPoint], to path: inout Path) {
        let slopes = zip(curve, curve.dropFirst()).map { $1.x == $0.x ? 0 : ($1.y - $0.y) / ($1.x - $0.x) }
        let tangents = curve.indices.map { i -> CGFloat in
            guard i > 0, i < slopes.count else { return slopes[min(i, slopes.count - 1)] }
            let a = slopes[i - 1], b = slopes[i]
            return a * b > 0 ? 2 * a * b / (a + b) : 0
        }
        for i in slopes.indices {
            let a = curve[i], b = curve[i + 1], third = (b.x - a.x) / 3
            if !isFilled, points[i].y == 0, points[i + 1].y == 0 {
                path.move(to: b)
                continue
            }
            path.addCurve(to: b, control1: CGPoint(x: a.x + third, y: a.y + third * tangents[i]),
                          control2: CGPoint(x: b.x - third, y: b.y - third * tangents[i + 1]))
        }
    }
}
