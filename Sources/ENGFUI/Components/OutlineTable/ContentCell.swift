import AppKit

final class ContentCell: NSTableCellView {
    static let identifier = NSUserInterfaceItemIdentifier("content")

    var perform: (String) -> Void = { _ in }

    var content = CellContent() {
        didSet {
            guard content != oldValue else { return }
            needsDisplay = true
            if content.help != oldValue.help { toolTip = content.help }
            if content.parts.contains(where: { $0.action != nil }) || oldValue.parts.contains(where: { $0.action != nil }) {
                window?.invalidateCursorRects(for: self)
            }
        }
    }

    private static let gap: CGFloat = 5
    private static let inset: CGFloat = 2
    private static let capsulePadding: CGFloat = 6
    private static let symbolRoom: CGFloat = 1.35
    private static let checkboxSize: CGFloat = 15
    private static let tagOpacity: CGFloat = 0.14
    private static let choiceSymbol = "chevron.up.chevron.down", choiceSize: CGFloat = 9

    override init(frame: NSRect) {
        super.init(frame: frame)
        clipsToBounds = true
    }

    @available(*, unavailable) required init?(coder: NSCoder) { nil }

    override var isFlipped: Bool { true }
    override var backgroundStyle: NSView.BackgroundStyle { didSet { if backgroundStyle != oldValue { needsDisplay = true } } }
    override func setFrameSize(_ size: NSSize) {
        if size != frame.size { needsDisplay = true }
        super.setFrameSize(size)
    }


    static func width(of content: CellContent) -> CGFloat {
        content.parts.reduce(CGFloat(max(0, content.parts.count - 1)) * gap) { $0 + size(of: $1).width } + inset * 2
    }

    static func shares(of wanted: [CGFloat], in room: CGFloat) -> [CGFloat] {
        var shares = wanted, left = max(0, room), waiting = wanted.count
        for index in wanted.indices.sorted(by: { wanted[$0] < wanted[$1] }) {
            shares[index] = min(wanted[index], left / CGFloat(waiting))
            left -= shares[index]
            waiting -= 1
        }
        return shares
    }

    private func placed() -> [(part: CellContent.Part, rect: NSRect)] {
        let parts = content.parts, sizes = parts.map(Self.size)
        let texts = parts.indices.filter { Self.shrinks(parts[$0]) }
        let room = bounds.width - Self.inset * 2 - CGFloat(max(0, parts.count - 1)) * Self.gap
        let fixed = parts.indices.reduce(CGFloat(0)) { $0 + (Self.shrinks(parts[$1]) ? 0 : sizes[$1].width) }
        let shares = Self.shares(of: texts.map { sizes[$0].width }, in: room - fixed)
        var widths = sizes.map(\.width)
        for (index, share) in zip(texts, shares) { widths[index] = share }
        var x = Self.inset + (content.isTrailing ? max(0, room - widths.reduce(0, +)) : 0)
        return parts.indices.map { index in
            defer { x += widths[index] + Self.gap }
            return (parts[index], NSRect(x: x, y: ((bounds.height - sizes[index].height) / 2).rounded(), width: widths[index], height: sizes[index].height))
        }
    }

    private static func shrinks(_ part: CellContent.Part) -> Bool {
        switch part { case .text, .link, .lines, .choice: true; default: false }
    }

    private static func size(of part: CellContent.Part) -> CGSize {
        switch part {
        case .text(let text, _, let font), .link(let text, let font, _): return size(text, self.font(font))
        case .capsule(let text):
            let size = size(text, small)
            return CGSize(width: size.width + capsulePadding * 2, height: size.height + 2)
        case .symbol(let name, _, let size):
            let drawn = symbol(name, size: size).size
            return CGSize(width: max(drawn.width, (size * symbolRoom).rounded(.up)), height: drawn.height)
        case .tag(let text, _):
            let size = size(text, small)
            return CGSize(width: size.width + capsulePadding * 2, height: size.height + 2)
        case .lines(let lines):
            let sizes = lines.map { size($0.text, font(of: $0)) }
            return CGSize(width: sizes.map(\.width).max() ?? 0, height: sizes.reduce(0) { $0 + $1.height })
        case .choice(let text, _):
            let size = size(text, regular)
            return CGSize(width: size.width + gap + symbol(choiceSymbol, size: choiceSize).size.width, height: size.height)
        case .number(let text, let width): return CGSize(width: width, height: size(text, small).height)
        case .space(let width): return CGSize(width: width, height: 0)
        case .button(let name, _, let size, _): return symbol(name, size: size).size
        case .checkbox: return symbol("checkmark.square.fill", size: checkboxSize).size
        case .icon(_, let size), .tile(_, _, let size), .dot(_, let size), .halves(_, _, let size): return CGSize(width: size, height: size)
        case .flag(_, _, let width): return CGSize(width: width, height: width * 0.75)
        case .bars(let bars): return bars.size
        }
    }

    static func line(_ text: String) -> String {
        text.contains(where: \.isNewline) ? text.split(whereSeparator: \.isNewline).joined(separator: " ") : text
    }

    private static func size(_ text: String, _ font: NSFont) -> CGSize {
        let size = (line(text) as NSString).size(withAttributes: [.font: font])
        return CGSize(width: size.width.rounded(.up), height: size.height.rounded(.up))
    }


    override func draw(_ dirtyRect: NSRect) {
        guard let context = NSGraphicsContext.current?.cgContext else { return }
        context.setAlpha(content.opacity)
        for (part, rect) in placed() { draw(part, in: rect, context) }
    }

    private func ink(_ color: NSColor) -> NSColor { backgroundStyle == .emphasized ? .alternateSelectedControlTextColor : color }

    private func draw(_ part: CellContent.Part, in rect: NSRect, _ context: CGContext) {
        switch part {
        case .text(let text, let color, let font): draw(text, ink(color), Self.font(font), in: rect)
        case .link(let text, let font, _): draw(text, ink(.linkColor), Self.font(font), in: rect)
        case .choice(let text, _):
            let mark = Self.symbol(Self.choiceSymbol, size: Self.choiceSize), end = rect.maxX - mark.size.width
            draw(text, ink(.labelColor), Self.regular, in: NSRect(x: rect.minX, y: rect.minY, width: max(0, end - Self.gap - rect.minX), height: rect.height))
            draw(mark, ink(.secondaryLabelColor), in: NSRect(x: end, y: rect.midY - mark.size.height / 2, width: mark.size.width, height: mark.size.height), context)
        case .capsule(let text):
            NSColor.quaternaryLabelColor.setFill()
            NSBezierPath(roundedRect: rect, xRadius: rect.height / 2, yRadius: rect.height / 2).fill()
            draw(text, ink(.secondaryLabelColor), Self.small, in: rect.insetBy(dx: Self.capsulePadding, dy: 1))
        case .symbol(let name, let color, let size):
            let image = Self.symbol(name, size: size)
            draw(image, ink(color), in: NSRect(x: rect.midX - image.size.width / 2, y: rect.minY, width: image.size.width, height: rect.height), context)
        case .button(let name, let color, let size, _): draw(Self.symbol(name, size: size), ink(color), in: rect, context)
        case .checkbox(let isOn, _): draw(Self.symbol(isOn ? "checkmark.square.fill" : "square", size: Self.checkboxSize), ink(isOn ? .controlAccentColor : .tertiaryLabelColor), in: rect, context)
        case .tag(let text, let color):
            ink(color).withAlphaComponent(Self.tagOpacity).setFill()
            NSBezierPath(roundedRect: rect, xRadius: rect.height / 2, yRadius: rect.height / 2).fill()
            draw(text, ink(color), Self.small, in: rect.insetBy(dx: Self.capsulePadding, dy: 1))
        case .lines(let lines):
            var top = rect.minY
            for line in lines {
                let font = Self.font(of: line), size = Self.size(line.text, font), width = min(size.width, rect.width)
                draw(line.text, ink(line.color), font, in: NSRect(x: content.isTrailing ? rect.maxX - width : rect.minX, y: top, width: width, height: size.height))
                top += size.height
            }
        case .number(let text, _):
            let width = min(Self.size(text, Self.small).width, rect.width)
            draw(text, ink(.secondaryLabelColor), Self.small, in: NSRect(x: rect.maxX - width, y: rect.minY, width: width, height: rect.height))
        case .space: break
        case .icon(let image, _): draw(image, in: rect)
        case .flag(let image, let isRectangular, let width):
            guard isRectangular else { draw(image, in: rect); return }
            let radius = max(2, width * 0.12)
            context.saveGState()
            NSBezierPath(roundedRect: rect, xRadius: radius, yRadius: radius).addClip()
            draw(image, in: rect)
            context.restoreGState()
            NSColor.labelColor.withAlphaComponent(0.12).setStroke()
            let edge = NSBezierPath(roundedRect: rect.insetBy(dx: 0.25, dy: 0.25), xRadius: radius, yRadius: radius)
            edge.lineWidth = 0.5
            edge.stroke()
        case .tile(let letter, let color, let size):
            color.setFill()
            let radius = size * Theme.Radius.tile
            NSBezierPath(roundedRect: rect, xRadius: radius, yRadius: radius).fill()
            let font = NSFont.systemFont(ofSize: size * 0.55, weight: .semibold)
            let text = Self.size(letter, font)
            (letter as NSString).draw(at: NSPoint(x: rect.midX - text.width / 2, y: rect.midY - text.height / 2), withAttributes: [.font: font, .foregroundColor: NSColor.white])
        case .dot(let color, _):
            color.setFill()
            NSBezierPath(ovalIn: rect).fill()
        case .halves(let left, let right, _):
            right.setFill()
            NSBezierPath(ovalIn: rect).fill()
            context.saveGState()
            NSRect(x: rect.minX, y: rect.minY, width: rect.width / 2, height: rect.height).clip()
            left.setFill()
            NSBezierPath(ovalIn: rect).fill()
            context.restoreGState()
        case .bars(let bars): draw(bars, in: rect)
        }
    }

    private func draw(_ text: String, _ color: NSColor, _ font: NSFont, in rect: NSRect) {
        let style = NSMutableParagraphStyle()
        style.lineBreakMode = content.truncatesMiddle ? .byTruncatingMiddle : .byTruncatingTail
        (Self.line(text) as NSString).draw(with: rect, options: [.usesLineFragmentOrigin, .truncatesLastVisibleLine],
                                attributes: [.font: font, .foregroundColor: color, .paragraphStyle: style])
    }

    private func draw(_ image: NSImage, in rect: NSRect) {
        image.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1, respectFlipped: true, hints: [.interpolation: NSImageInterpolation.high.rawValue])
    }

    private func draw(_ symbol: NSImage, _ color: NSColor, in rect: NSRect, _ context: CGContext) {
        context.beginTransparencyLayer(in: rect, auxiliaryInfo: nil)
        symbol.draw(in: rect, from: .zero, operation: .sourceOver, fraction: 1, respectFlipped: true, hints: nil)
        color.setFill()
        rect.fill(using: .sourceIn)
        context.endTransparencyLayer()
    }

    private func draw(_ bars: CellContent.Bars, in rect: NSRect) {
        var top = rect.minY
        for row in bars.rows {
            for (slot, value) in row.values.enumerated() {
                let track = NSRect(x: rect.minX + CGFloat(slot) * (CellContent.Bars.width + CellContent.Bars.gap), y: top, width: CellContent.Bars.width, height: CellContent.Bars.track)
                NSColor.quaternaryLabelColor.setFill()
                track.fill(using: .sourceOver)
                guard value > 0 else { continue }
                let height = max(1, track.height * min(1, value))
                row.color.setFill()
                NSRect(x: track.minX, y: track.maxY - height, width: track.width, height: height).fill()
            }
            top += CellContent.Bars.track + CellContent.Bars.rowGap
        }
    }


    private static let regular = NSFont.monospacedDigitSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
    private static let semibold = NSFont.monospacedDigitSystemFont(ofSize: NSFont.systemFontSize, weight: .semibold)
    private static let monospaced = NSFont.monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
    private static let small = NSFont.monospacedDigitSystemFont(ofSize: NSFont.smallSystemFontSize - 1, weight: .medium)
    private static let fine = NSFont.monospacedDigitSystemFont(ofSize: NSFont.smallSystemFontSize - 1, weight: .regular)
    private static var symbols: [String: NSImage] = [:]

    private static func font(_ font: CellContent.Font) -> NSFont {
        switch font { case .regular: regular; case .semibold: semibold; case .monospaced: monospaced }
    }

    private static func font(of line: CellContent.Line) -> NSFont { line.isTitle ? regular : fine }

    private static func symbol(_ name: String, size: CGFloat) -> NSImage {
        let key = "\(name) \(size)"
        if let known = symbols[key] { return known }
        let image = NSImage(systemSymbolName: name, accessibilityDescription: nil)?.withSymbolConfiguration(.init(pointSize: size, weight: .regular)) ?? NSImage()
        symbols[key] = image
        return image
    }


    func action(at location: NSPoint) -> CellContent.Action? {
        let point = convert(location, from: nil)
        return placed().first { $0.part.action != nil && $0.rect.insetBy(dx: -2, dy: -4).contains(point) }?.part.action
    }

    override func resetCursorRects() {
        for case (.link, let rect) in placed() { addCursorRect(rect, cursor: .pointingHand) }
    }


    private var checkbox: (isOn: Bool, action: CellContent.Action)? {
        guard content.parts.count == 1, case .checkbox(let isOn, let action) = content.parts.first else { return nil }
        return (isOn, action)
    }

    override func isAccessibilityElement() -> Bool { true }
    override func accessibilityRole() -> NSAccessibility.Role? { checkbox == nil ? .staticText : .checkBox }
    override func accessibilityLabel() -> String? { checkbox?.action.label }
    override func accessibilityValue() -> Any? { checkbox.map { NSNumber(value: $0.isOn) } ?? content.spoken }
    override func accessibilityPerformPress() -> Bool {
        guard let checkbox else { return false }
        perform(checkbox.action.id)
        return true
    }
    override func accessibilityHelp() -> String? { content.help }
    override func accessibilityCustomActions() -> [NSAccessibilityCustomAction]? {
        guard checkbox == nil else { return nil }
        return content.parts.compactMap(\.action).map { action in
            NSAccessibilityCustomAction(name: action.label) { [weak self] in self?.perform(action.id); return self != nil }
        }
    }
}
