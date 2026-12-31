import AppKit
import SwiftUI
import ENGFCore

public struct RatePoint: Sendable, Hashable {
    public var received: Double
    public var sent: Double
}

struct MenuBarItemState {
    var history: [RatePoint]
    var received: Double
    var sent: Double
    var mode: OperatingMode
    var paused: Bool
    var locked: Bool
    var blocked: Int
    var alerts = 0
    var filtering = true
    var stalled = false
    var monitoring = false
    var profile: String?
    var flashing = false
}

enum MenuBarItemImage {
    static let historyLength = 30

    private static let height: CGFloat = 22
    private static let rowHeight: CGFloat = 11
    private static let spacing: CGFloat = 4
    static let barCount = 10
    private static let halfMinute: TimeInterval = 30
    private static let flashMargin: CGFloat = 3
    private static let barWidth: CGFloat = 2
    private static let graphWidth: CGFloat = 29
    private static let traceHeight: CGFloat = 8
    private static let combinedTraceHeight: CGFloat = 18
    static let averageLevel = 0.25
    private static let symbolWidth: CGFloat = 16
    private static let markHeight: CGFloat = 15
    private static let valueFont = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .semibold)
    private static let unitFont = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .regular)
    private static let countFont = NSFont.monospacedDigitSystemFont(ofSize: 11, weight: .medium)
    private static let valueWidth = widest(["999", "99.9"], font: valueFont)
    private static let unitWidth = widest(["B/s", "KB/s", "MB/s", "GB/s", "TB/s", "PB/s", "Kb/s", "Mb/s", "Gb/s", "Tb/s", "Pb/s"], font: unitFont)
    private static let countWidth = widest(["999+"], font: countFont)
    private static let badgeFont = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .bold)
    private static let arrowWidth = widest(["↑", "↓"], font: valueFont)
    private static let badgeWidth = widest(["9+"], font: badgeFont) + 8

    private struct Part {
        let width: CGFloat
        let draw: (_ x: CGFloat) -> Void
    }

    static func image(style: MenuBarItemStyle, state: MenuBarItemState) -> NSImage? {
        guard !style.isPlain || state.locked else { return nil }
        let parts = parts(style: style, state: state)
        let margin: CGFloat = style.blockedFlash == .off ? 0 : flashMargin
        let width = parts.reduce(0) { $0 + $1.width } + spacing * CGFloat(parts.count - 1) + margin * 2
        let image = NSImage(size: NSSize(width: width, height: height), flipped: true) { _ in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            if state.paused || state.stalled { ctx.setAlpha(0.4) }
            ctx.beginTransparencyLayer(auxiliaryInfo: nil)
            var x = margin
            for part in parts {
                part.draw(x)
                x += part.width + spacing
            }
            if state.flashing, style.blockedFlash != .off { drawFlash(colored: style.blockedFlash == .colored, width: width) }
            ctx.endTransparencyLayer()
            return true
        }
        image.accessibilityDescription = accessibilityText(style: style, state: state)
        return image
    }

    private static func drawFlash(colored: Bool, width: CGFloat) {
        let bounds = NSRect(x: 0, y: 0, width: width, height: height)
        NSColor.white.setFill()
        bounds.fill(using: .sourceIn)
        NSGraphicsContext.current?.compositingOperation = .destinationOver
        (colored ? NSColor(Theme.denied) : NSColor.systemGray).setFill()
        NSBezierPath(roundedRect: bounds, xRadius: 5, yRadius: 5).fill()
    }

    static func accessibilityText(style: MenuBarItemStyle, state: MenuBarItemState) -> String {
        var texts = ["eNGF"]
        if state.locked { texts.append(tr("lockdown is on")) }
        if state.paused { texts.append(tr("protection paused")) }
        if style.mode || silentMode(style, state: state) != nil { texts.append(state.mode.title) }
        if state.stalled {
            texts.append(state.monitoring ? tr("not filtering, monitoring only") : tr("not filtering"))
        } else if style.filterOffMark != .off, !state.filtering {
            texts.append(tr("network filter is off"))
        }
        if style.speed {
            switch style.speedDirection {
            case .both: texts.append(tr("upload \(Formatting.rate(state.sent)), download \(Formatting.rate(state.received))"))
            case .upload: texts.append(tr("upload \(Formatting.rate(state.sent))"))
            case .download: texts.append(tr("download \(Formatting.rate(state.received))"))
            }
        }
        if style.alertBadge, state.alerts > 0 { texts.append(tr("\(state.alerts) alerts waiting")) }
        if style.profileName, let name = state.profile, !name.isEmpty { texts.append(tr("profile \(name)")) }
        if style.blocked { texts.append(tr("\(state.blocked) blocked in the last 5 minutes")) }
        return texts.joined(separator: ", ")
    }

    private static func parts(style: MenuBarItemStyle, state: MenuBarItemState) -> [Part] {
        var parts: [Part] = []
        if (!style.speed && style.graph == .none) || style.iconWithValues { parts.append(icon(style, state: state)) }
        if style.speed { parts.append(rates(style: style, sent: state.sent, received: state.received)) }
        if style.graph != .none { parts.append(graph(style, history: state.history, now: RatePoint(received: state.received, sent: state.sent))) }
        if state.locked {
            parts.append(symbol("lock.fill", color: NSColor(Theme.denied)))
        } else if style.mode {
            parts.append(symbol(state.mode.symbolName, color: NSColor(state.mode.tint)))
        } else if let mode = silentMode(style, state: state) {
            let colored = style.silentMark == .colored
            parts.append(symbol(mode.symbolName + (colored ? ".fill" : ""), color: colored ? NSColor(mode.tint) : .labelColor, glyph: colored ? .white : nil))
        }
        if style.filterOffMark != .off, !state.filtering {
            let colored = style.filterOffMark == .colored
            parts.append(symbol("exclamationmark.triangle" + (colored ? ".fill" : ""), color: colored ? .systemYellow : .labelColor, glyph: colored ? .black : nil))
        }
        if style.blocked { parts.append(count(state.blocked)) }
        if style.alertBadge, state.alerts > 0 || style.fixedWidth { parts.append(badge(state.alerts)) }
        if style.profileName, let name = state.profile, !name.isEmpty { parts.append(profile(name)) }
        return parts
    }

    private static func silentMode(_ style: MenuBarItemStyle, state: MenuBarItemState) -> OperatingMode? {
        style.silentMark != .off && state.mode != .alert ? state.mode : nil
    }

    private static func icon(_ style: MenuBarItemStyle, state: MenuBarItemState) -> Part {
        let color = style.colorByState ? NSColor(MenuBarTone.of(state).color) : NSColor.labelColor
        if let name = style.icon.symbolName { return symbol(name, color: color) }
        return mark(color: color)
    }

    private static func badge(_ alerts: Int) -> Part {
        let text = MenuBarItemText.badge(alerts)
        return Part(width: badgeWidth) { x in
            guard alerts > 0 else { return }
            let rect = NSRect(x: x, y: (height - 14) / 2, width: badgeWidth, height: 14)
            NSColor(Theme.attention).setFill()
            NSBezierPath(roundedRect: rect, xRadius: 7, yRadius: 7).fill()
            let size = (text as NSString).size(withAttributes: [.font: badgeFont])
            (text as NSString).draw(at: NSPoint(x: x + (badgeWidth - size.width) / 2, y: rect.minY + (14 - size.height) / 2),
                                    withAttributes: [.font: badgeFont, .foregroundColor: NSColor.white])
        }
    }

    private static func profile(_ name: String) -> Part {
        let text = MenuBarItemText.shortProfile(name)
        let textWidth = ceil(width(text, font: countFont))
        return Part(width: textWidth) { x in
            draw(text, font: countFont, color: .labelColor, x: x, top: (height - rowHeight) / 2)
        }
    }

    private static func mark(color: NSColor) -> Part {
        let width = markHeight * ENGFMark.viewBox.width / ENGFMark.viewBox.height
        return Part(width: width) { x in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return }
            ctx.saveGState()
            ctx.setStrokeColor(color.cgColor)
            ctx.setLineWidth(ENGFMark.strokeWidth * markHeight / ENGFMark.viewBox.height)
            ctx.setLineJoin(.round)
            ctx.addPath(ENGFMark().path(in: CGRect(x: x, y: (height - markHeight) / 2, width: width, height: markHeight)).cgPath)
            ctx.strokePath()
            ctx.restoreGState()
        }
    }

    private static func rates(style: MenuBarItemStyle, sent: Double, received: Double) -> Part {
        let rows = MenuBarItemText.speedRows(style: style, sent: sent, received: received)
        func entryWidth(_ entry: MenuBarItemText.Entry) -> CGFloat {
            let arrow = entry.arrow == nil ? 0 : arrowWidth + 1
            if style.fixedWidth { return arrow + valueWidth + 2 + unitWidth }
            return arrow + ceil(width(entry.value, font: valueFont)) + 2 + ceil(width(entry.unit, font: unitFont))
        }
        func rowWidth(_ row: [MenuBarItemText.Entry]) -> CGFloat { row.map(entryWidth).reduce(0) { $0 + $1 } + CGFloat(row.count - 1) * spacing }
        let total = rows.map(rowWidth).max() ?? 0
        return Part(width: total) { x in
            let tops: [CGFloat] = rows.count == 1 ? [(height - rowHeight) / 2] : [0, rowHeight]
            for (row, top) in zip(rows, tops) {
                var left = x
                for entry in row {
                    let tint: NSColor? = style.speedColor == .colored ? NSColor(entry.isUpload ? Theme.outgoing : Theme.incoming) : nil
                    var cursor = left
                    if let arrow = entry.arrow {
                        draw(arrow, font: valueFont, color: tint ?? secondaryColor, x: cursor, top: top)
                        cursor += arrowWidth + 1
                    }
                    let valueSlot = style.fixedWidth ? valueWidth : ceil(width(entry.value, font: valueFont))
                    draw(entry.value, font: valueFont, color: tint ?? .labelColor, x: cursor + valueSlot - width(entry.value, font: valueFont), top: top)
                    draw(entry.unit, font: unitFont, color: tint ?? secondaryColor, x: cursor + valueSlot + 2, top: top)
                    left += entryWidth(entry) + spacing
                }
            }
        }
    }

    private static let splitTrack = Track(rowHeight: rowHeight, traceHeight: traceHeight)
    private static let combinedTrack = Track(rowHeight: height, traceHeight: combinedTraceHeight)

    private struct Track {
        let rowHeight: CGFloat
        let traceHeight: CGFloat
    }

    private static func graph(_ style: MenuBarItemStyle, history: [RatePoint], now: RatePoint) -> Part {
        let history = style.graph == .meter ? [now] : history
        return Part(width: graphWidth) { x in
            let mono = style.graphColor == .monochrome
            if style.graphRows == .combined {
                let total = history.map { $0.sent + $0.received }
                draw(style, values: total, color: mono ? .labelColor : NSColor(Theme.accent), x: x, top: 0, track: combinedTrack)
                return
            }
            let rows = [(CGFloat(0), history.map(\.sent), mono ? NSColor.labelColor : NSColor(Theme.outgoing)),
                        (rowHeight, history.map(\.received), mono ? NSColor.labelColor : NSColor(Theme.incoming))]
            for (top, values, color) in rows {
                draw(style, values: values, color: color, x: x, top: top, track: splitTrack)
            }
        }
    }

    private static func draw(_ style: MenuBarItemStyle, values: [Double], color: NSColor, x: CGFloat, top: CGFloat, track: Track) {
        switch style.graph {
        case .none: break
        case .bars, .fiveMinutes: drawBars(values, scale: style.graphScale, color: color, x: x, top: top, track: track)
        case .line: drawLine(values, scale: style.graphScale, color: color, x: x, top: top, track: track)
        case .meter: drawMeter(values.last ?? 0, color: color, x: x, top: top, track: track)
        }
    }

    static func meterLevel(_ rate: Double) -> Int {
        guard rate >= 1 else { return 0 }
        guard rate >= 1_000 else { return 1 }
        return min(barCount, 1 + Int((log10(rate / 1_000) * 2).rounded(.down)))
    }

    private static func drawMeter(_ rate: Double, color: NSColor, x: CGFloat, top: CGFloat, track: Track) {
        let lit = meterLevel(rate)
        for slot in 0..<barCount {
            (slot < lit ? color : trackColor).setFill()
            NSRect(x: x + CGFloat(slot) * (barWidth + 1), y: top + track.rowHeight - track.traceHeight - 2,
                   width: barWidth, height: track.traceHeight + 1).fill(using: .sourceOver)
        }
    }

    static func fiveMinutes(_ samples: [TrafficSample], now: Date) -> [RatePoint] {
        let last = Int(now.timeIntervalSince1970 / halfMinute)
        var points = Array(repeating: RatePoint(received: 0, sent: 0), count: barCount)
        for sample in samples {
            let slot = barCount - 1 - (last - Int(sample.bucketStart.timeIntervalSince1970 / halfMinute))
            guard points.indices.contains(slot) else { continue }
            points[slot].received += Double(sample.bytesIn) / halfMinute
            points[slot].sent += Double(sample.bytesOut) / halfMinute
        }
        return points
    }

    static func heights(_ values: [Double], scale: MenuBarItemStyle.GraphScale) -> [Double] {
        let clean = values.map { max(0, $0) }
        switch scale {
        case .peak:
            let peak = max(1, clean.max() ?? 0)
            return clean.map { $0 / peak }
        case .average:
            let mean = clean.isEmpty ? 0 : clean.reduce(0, +) / Double(clean.count)
            let reference = max(1, mean)
            return clean.map { min(1, averageLevel * $0 / reference) }
        }
    }

    private static var secondaryColor: NSColor { .labelColor.withAlphaComponent(0.7) }

    private static var trackColor: NSColor { .labelColor.withAlphaComponent(0.22) }

    private static func drawBars(_ values: [Double], scale: MenuBarItemStyle.GraphScale, color: NSColor, x: CGFloat, top: CGFloat, track: Track) {
        let shown = heights(Array(values.suffix(barCount)), scale: scale)
        let bottom = top + track.rowHeight - 1
        for slot in 0..<barCount {
            let left = x + CGFloat(slot) * (barWidth + 1)
            trackColor.setFill()
            NSRect(x: left, y: bottom - track.traceHeight - 1, width: barWidth, height: track.traceHeight + 1).fill(using: .sourceOver)
            let index = slot - (barCount - shown.count)
            guard index >= 0 else { continue }
            let barHeight = max(1, track.traceHeight * CGFloat(shown[index]))
            color.setFill()
            NSRect(x: left, y: bottom - barHeight, width: barWidth, height: barHeight).fill()
        }
    }

    private static func drawLine(_ values: [Double], scale: MenuBarItemStyle.GraphScale, color: NSColor, x: CGFloat, top: CGFloat, track: Track) {
        let baseline = top + (track.rowHeight + track.traceHeight) / 2
        let points = values.isEmpty ? [0] : heights(values, scale: scale)
        let path = NSBezierPath()
        for (i, share) in points.enumerated() {
            let slot = CGFloat(historyLength - points.count + i)
            let point = NSPoint(x: x + graphWidth * slot / CGFloat(historyLength - 1),
                                y: baseline - track.traceHeight * CGFloat(share))
            if i == 0 { path.move(to: point) } else { path.line(to: point) }
        }
        if points.count == 1 { path.line(to: NSPoint(x: x + graphWidth, y: baseline)) }
        path.lineWidth = 1.2
        path.lineJoinStyle = .round
        color.setStroke()
        path.stroke()
    }

    private static func symbol(_ name: String, color: NSColor, glyph: NSColor? = nil) -> Part {
        Part(width: symbolWidth) { x in
            let config = NSImage.SymbolConfiguration(pointSize: 13, weight: .medium)
                .applying(NSImage.SymbolConfiguration(paletteColors: glyph.map { [$0, color] } ?? [color]))
            guard let symbol = NSImage(systemSymbolName: name, accessibilityDescription: nil)?.withSymbolConfiguration(config) else { return }
            symbol.draw(in: NSRect(x: x + (symbolWidth - symbol.size.width) / 2, y: (height - symbol.size.height) / 2,
                                   width: symbol.size.width, height: symbol.size.height))
        }
    }

    private static func count(_ blocked: Int) -> Part {
        let text = blocked > 999 ? "999+" : String(blocked)
        return Part(width: countWidth) { x in
            draw(text, font: countFont, color: blocked > 0 ? NSColor(Theme.denied) : secondaryColor,
                 x: x + countWidth - width(text, font: countFont), top: (height - rowHeight) / 2)
        }
    }

    private static func draw(_ text: String, font: NSFont, color: NSColor, x: CGFloat, top: CGFloat) {
        let y = top + (rowHeight - (font.ascender - font.descender)) / 2
        (text as NSString).draw(at: NSPoint(x: x, y: y), withAttributes: [.font: font, .foregroundColor: color])
    }

    private static func width(_ text: String, font: NSFont) -> CGFloat {
        (text as NSString).size(withAttributes: [.font: font]).width
    }

    private static func widest(_ texts: [String], font: NSFont) -> CGFloat {
        ceil(texts.map { width($0, font: font) }.max() ?? 0)
    }
}
