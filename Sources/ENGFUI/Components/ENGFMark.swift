import SwiftUI
import AppKit

nonisolated public struct ENGFMark: Shape {
    public static let viewBox = CGRect(x: 0, y: 0, width: 90, height: 100)
    public static let strokeWidth: CGFloat = 8

    public init() {}

    public func path(in rect: CGRect) -> Path {
        let vb = Self.viewBox
        let s = min(rect.width / vb.width, rect.height / vb.height)
        let ox = rect.minX + (rect.width - vb.width * s) / 2
        let oy = rect.minY + (rect.height - vb.height * s) / 2
        func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: ox + (x - vb.minX) * s, y: oy + (y - vb.minY) * s) }
        var path = Path()
        path.move(to: p(45, 5))
        path.addLine(to: p(85, 19))
        path.addLine(to: p(85, 52))
        path.addCurve(to: p(45, 95), control1: p(85, 73), control2: p(69, 86))
        path.addCurve(to: p(5, 52), control1: p(21, 86), control2: p(5, 73))
        path.addLine(to: p(5, 19))
        path.closeSubpath()
        for x in [35.0, 55.0] { path.move(to: p(x, 28)); path.addLine(to: p(x, 72)) }
        for y in [40.0, 59.0] { path.move(to: p(24, y)); path.addLine(to: p(66, y)) }
        return path
    }
}

public struct ENGFMarkView<S: ShapeStyle>: View {
    let height: CGFloat
    let style: S

    public init(height: CGFloat = 22, style: S) { self.height = height; self.style = style }

    public var body: some View {
        ENGFMark()
            .stroke(style, style: StrokeStyle(lineWidth: ENGFMark.strokeWidth * height / ENGFMark.viewBox.height, lineCap: .butt, lineJoin: .round))
            .frame(width: height * ENGFMark.viewBox.width / ENGFMark.viewBox.height, height: height)
            .accessibilityHidden(true)
    }
}

public extension ENGFMarkView where S == HierarchicalShapeStyle {
    init(height: CGFloat = 22) { self.init(height: height, style: .primary) }
}

public extension ENGFMark {
    @MainActor static func menuBarImage(height: CGFloat = 16) -> NSImage {
        let width = height * viewBox.width / viewBox.height
        let image = NSImage(size: NSSize(width: width, height: height), flipped: true) { rect in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            ctx.setStrokeColor(NSColor.black.cgColor)
            ctx.setLineWidth(strokeWidth * height / viewBox.height)
            ctx.setLineJoin(.round)
            ctx.addPath(ENGFMark().path(in: rect).cgPath)
            ctx.strokePath()
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = "eNGF"
        return image
    }
}

struct ENGFAppIcon: View {
    var size: CGFloat = 56

    var body: some View {
        Image(nsImage: NSApplication.shared.applicationIconImage)
            .resizable()
            .interpolation(.high)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}
