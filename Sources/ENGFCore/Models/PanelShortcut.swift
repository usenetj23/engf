import Foundation

public enum PanelShortcut: String, Codable, CaseIterable, Sendable {
    case off
    case controlOptionCommandN
    case controlOptionCommandE
    case controlOptionSpace

    public var keyCode: UInt32? {
        switch self {
        case .off: nil
        case .controlOptionCommandN: 0x2D
        case .controlOptionCommandE: 0x0E
        case .controlOptionSpace: 0x31
        }
    }

    public var modifiers: UInt32 {
        switch self {
        case .off: 0
        case .controlOptionCommandN, .controlOptionCommandE: 0x1000 | 0x0800 | 0x0100
        case .controlOptionSpace: 0x1000 | 0x0800
        }
    }

    public var title: String {
        switch self {
        case .off: tr("Off")
        case .controlOptionCommandN: "⌃⌥⌘N"
        case .controlOptionCommandE: "⌃⌥⌘E"
        case .controlOptionSpace: tr("⌃⌥Space")
        }
    }
}
