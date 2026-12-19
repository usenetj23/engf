import SwiftUI
import AppKit

nonisolated public struct ENGFMark: Shape {
    public static let viewBox = CGRect(x: 0, y: 0, width: 90, height: 100)
    public static let strokeWidth: CGFloat = 8

    public init() {}

    private static let outline: Path = {
        var mark = Path()
        mark.addLines([CGPoint(x: 45, y: 5), CGPoint(x: 85, y: 19), CGPoint(x: 85, y: 52)])
        mark.addCurve(to: CGPoint(x: 45, y: 95), control1: CGPoint(x: 85, y: 73), control2: CGPoint(x: 69, y: 86))
        mark.addCurve(to: CGPoint(x: 5, y: 52), control1: CGPoint(x: 21, y: 86), control2: CGPoint(x: 5, y: 73))
        mark.addLine(to: CGPoint(x: 5, y: 19))
        mark.closeSubpath()
        let posts: [CGFloat] = [35, 55], rails: [CGFloat] = [40, 59]
        for x in posts { mark.addLines([CGPoint(x: x, y: 28), CGPoint(x: x, y: 72)]) }
        for y in rails { mark.addLines([CGPoint(x: 24, y: y), CGPoint(x: 66, y: y)]) }
        return mark
    }()

    public func path(in rect: CGRect) -> Path {
        let box = Self.viewBox
        let scale = min(rect.width / box.width, rect.height / box.height)
        let origin = CGPoint(x: rect.midX - box.width * scale / 2, y: rect.midY - box.height * scale / 2)
        let fit = CGAffineTransform(translationX: -box.minX, y: -box.minY)
            .concatenating(CGAffineTransform(scaleX: scale, y: scale))
            .concatenating(CGAffineTransform(translationX: origin.x, y: origin.y))
        return Self.outline.applying(fit)
    }

    static func lineWidth(forHeight height: CGFloat) -> CGFloat { strokeWidth * height / viewBox.height }

    static func width(forHeight height: CGFloat) -> CGFloat { height * viewBox.width / viewBox.height }
}

public struct ENGFMarkView<S: ShapeStyle>: View {
    let height: CGFloat
    let style: S

    public init(height: CGFloat = 22, style: S) {
        self.height = height
        self.style = style
    }

    public var body: some View {
        ENGFMark()
            .stroke(style, style: StrokeStyle(lineWidth: ENGFMark.lineWidth(forHeight: height), lineCap: .butt, lineJoin: .round))
            .frame(width: ENGFMark.width(forHeight: height), height: height)
            .accessibilityHidden(true)
    }
}

public extension ENGFMarkView where S == HierarchicalShapeStyle {
    init(height: CGFloat = 22) { self.init(height: height, style: .primary) }
}

public extension ENGFMark {
    @MainActor static func menuBarImage(height: CGFloat = 16) -> NSImage {
        let size = NSSize(width: width(forHeight: height), height: height)
        let image = NSImage(size: size, flipped: true) { bounds in
            let stroke = NSBezierPath(cgPath: ENGFMark().path(in: bounds).cgPath)
            stroke.lineWidth = lineWidth(forHeight: height)
            stroke.lineJoinStyle = .round
            NSColor.black.setStroke()
            stroke.stroke()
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
