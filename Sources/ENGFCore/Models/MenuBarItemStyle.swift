import Foundation

public struct MenuBarItemStyle: Sendable, Codable, Hashable {
    public enum Graph: String, Sendable, Codable, CaseIterable {
        case none, bars, line

        public var title: String {
            switch self { case .none: "None"; case .bars: "Bars"; case .line: "Line" }
        }
    }

    public var speed: Bool
    public var graph: Graph
    public var mode: Bool
    public var blocked: Bool

    public init(speed: Bool = false, graph: Graph = .none, mode: Bool = false, blocked: Bool = false) {
        self.speed = speed; self.graph = graph; self.mode = mode; self.blocked = blocked
    }

    public var isPlain: Bool { self == MenuBarItemStyle() }
    public var drawsHistory: Bool { graph != .none }
}

enum EarlierMenuBarKeys: String, CodingKey { case menuBarDisplay, showNetworkSpeed }

extension MenuBarItemStyle {
    init(earlier values: KeyedDecodingContainer<EarlierMenuBarKeys>) throws {
        let display = try values.decodeIfPresent(String.self, forKey: .menuBarDisplay)
        let speed = try values.decodeIfPresent(Bool.self, forKey: .showNetworkSpeed) ?? false
        self.init(speed: speed || display == "rates", blocked: display == "blocked")
    }
}
