import Foundation

public enum MenuBarFigure: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case denied, allowed, traffic, connections, rules, dnsEncryption

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .denied: "Denied, 24 h"
        case .allowed: "Allowed, 24 h"
        case .traffic: "Traffic, 24 h"
        case .connections: "Open connections"
        case .rules: "Rules"
        case .dnsEncryption: "DNS Encryption"
        }
    }

    public static let slotCount = 3
    public static let standard: [MenuBarFigure] = [.denied, .traffic, .dnsEncryption]

    public static func sanitized(_ figures: [MenuBarFigure]?) -> [MenuBarFigure] {
        guard let figures, figures.count == slotCount else { return standard }
        return figures
    }
}
