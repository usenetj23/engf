import AppKit
import SwiftUI
import ENGFCore

struct CellContent: Equatable {
    enum Font { case regular, semibold, monospaced }

    struct Action: Equatable {
        let id: String
        let label: String
    }

    struct Bars: Equatable {
        struct Row: Equatable {
            let values: [CGFloat]
            let color: NSColor
        }
        static let width: CGFloat = 2, gap: CGFloat = 1, track: CGFloat = 8, rowGap: CGFloat = 2
        let rows: [Row]
        var size: CGSize {
            let count = CGFloat(rows.map(\.values.count).max() ?? 0)
            return CGSize(width: max(0, count * (Self.width + Self.gap) - Self.gap), height: CGFloat(rows.count) * (Self.track + Self.rowGap) - Self.rowGap)
        }
    }

    struct Line: Equatable {
        let text: String
        var color: NSColor = .secondaryLabelColor
        var isTitle = false
    }

    enum Part: Equatable {
        case text(String, color: NSColor = .labelColor, font: Font = .regular)
        case symbol(String, color: NSColor, size: CGFloat = 13)
        case icon(NSImage, size: CGFloat)
        case flag(NSImage, isRectangular: Bool, width: CGFloat)
        case tile(String, color: NSColor, size: CGFloat)
        case capsule(String)
        case tag(String, color: NSColor)
        case lines([Line])
        case number(String, width: CGFloat)
        case space(CGFloat)
        case dot(NSColor, size: CGFloat = 6)
        case halves(left: NSColor, right: NSColor, size: CGFloat)
        case bars(Bars)
        case button(symbol: String, color: NSColor, size: CGFloat = 13, Action)
        case checkbox(isOn: Bool, Action)
        case link(String, font: Font, Action)
        case choice(String, Action)

        var action: Action? {
            switch self {
            case .button(_, _, _, let action), .link(_, _, let action), .checkbox(_, let action), .choice(_, let action): action
            default: nil
            }
        }
    }

    var parts: [Part] = []
    var isTrailing = false
    var truncatesMiddle = false
    var opacity: CGFloat = 1
    var help: String?
    var label: String?

    static func text(_ text: String, color: NSColor = .labelColor, font: Font = .regular, isTrailing: Bool = false, help: String? = nil) -> CellContent {
        CellContent(parts: text.isEmpty ? [] : [.text(text, color: color, font: font)], isTrailing: isTrailing, help: help)
    }

    static func number(_ text: String, color: NSColor = .labelColor, help: String? = nil) -> CellContent { .text(text, color: color, isTrailing: true, help: help) }

    static func checkbox(_ isOn: Bool, _ action: Action, help: String? = nil) -> CellContent {
        CellContent(parts: [.checkbox(isOn: isOn, action)], help: help, label: isOn ? tr("\(action.label), on") : tr("\(action.label), off"))
    }

    static func icon(_ app: AppIdentity, size: CGFloat) -> Part {
        AppIconCache.icon(bundleID: app.bundleID, path: app.path).map { .icon($0, size: size) } ?? .tile(app.letter, color: NSColor(Theme.tileColor(app.tileHex)), size: size)
    }

    var spoken: String {
        label ?? parts.compactMap { part in
            switch part {
            case .text(let text, _, _), .capsule(let text), .link(let text, _, _), .tag(let text, _), .number(let text, _), .choice(let text, _): text
            case .lines(let lines): lines.map(\.text).joined(separator: ", ")
            default: nil
            }
        }.joined(separator: " ")
    }
}
