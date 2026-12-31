import Foundation

public struct MenuBarItemStyle: Sendable, Codable, Hashable {
    public enum Graph: String, Sendable, Codable, CaseIterable {
        case none, bars, line
        case fiveMinutes
        case meter

        public var title: String {
            switch self {
            case .none: tr("None")
            case .bars: tr("Bars")
            case .line: tr("Line")
            case .fiveMinutes: tr("5 minutes")
            case .meter: tr("Meter")
            }
        }
    }

    public enum Icon: String, Sendable, Codable, CaseIterable {
        case mark, shield, flame, network

        public var title: String {
            switch self { case .mark: tr("eNGF mark"); case .shield: tr("Shield"); case .flame: tr("Flame"); case .network: tr("Network") }
        }
        public var symbolName: String? {
            switch self { case .mark: nil; case .shield: "shield.lefthalf.filled"; case .flame: "flame"; case .network: "network" }
        }
    }

    public enum Direction: String, Sendable, Codable, CaseIterable {
        case both, upload, download

        public var title: String {
            switch self { case .both: tr("Upload and download"); case .upload: tr("Upload only"); case .download: tr("Download only") }
        }
    }

    public enum SpeedLayout: String, Sendable, Codable, CaseIterable {
        case stacked, inline

        public var title: String { self == .stacked ? tr("Stacked") : tr("Inline") }
    }

    public enum GraphColor: String, Sendable, Codable, CaseIterable {
        case colored, monochrome

        public var title: String { self == .colored ? tr("Colored") : tr("Monochrome") }
    }

    public enum Mark: String, Sendable, Codable, CaseIterable {
        case off, monochrome, colored

        public var title: String { switch self { case .off: tr("Off"); case .monochrome: tr("Monochrome"); case .colored: tr("Colored") } }
    }

    public enum GraphScale: String, Sendable, Codable, CaseIterable {
        case peak, average

        public var title: String { self == .peak ? tr("Peak") : tr("Average") }
    }

    public enum GraphRows: String, Sendable, Codable, CaseIterable {
        case split, combined

        public var title: String { self == .split ? tr("Upload and download") : tr("Combined") }
    }

    public enum Sampling: String, Sendable, Codable, CaseIterable {
        case lastSecond, intervalAverage

        public var title: String { self == .lastSecond ? tr("Last second") : tr("Average of interval") }
    }

    public var speed: Bool
    public var graph: Graph
    public var mode: Bool
    public var blocked: Bool
    public var icon: Icon
    public var iconWithValues: Bool
    public var colorByState: Bool
    public var speedDirection: Direction
    public var speedLayout: SpeedLayout
    public var fixedWidth: Bool
    public var updateSeconds: Int
    public var alertBadge: Bool
    public var profileName: Bool
    public var graphColor: GraphColor
    public var graphScale: GraphScale
    public var graphRows: GraphRows
    public var sampling: Sampling
    public var speedColor: GraphColor
    public var blockedFlash: Mark
    public var silentMark: Mark
    public var filterOffMark: Mark

    public static let updateChoices = [1, 2, 5, 10, 30, 60]

    public init(speed: Bool = false, graph: Graph = .none, mode: Bool = false, blocked: Bool = false,
                icon: Icon = .mark, iconWithValues: Bool = false, colorByState: Bool = false,
                speedDirection: Direction = .both, speedLayout: SpeedLayout = .stacked, fixedWidth: Bool = true,
                updateSeconds: Int = 1, alertBadge: Bool = false, profileName: Bool = false,
                graphColor: GraphColor = .colored, graphScale: GraphScale = .peak, graphRows: GraphRows = .split,
                sampling: Sampling = .lastSecond, speedColor: GraphColor = .monochrome, blockedFlash: Mark = .off,
                silentMark: Mark = .off, filterOffMark: Mark = .off) {
        self.speed = speed; self.graph = graph; self.mode = mode; self.blocked = blocked
        self.icon = icon; self.iconWithValues = iconWithValues; self.colorByState = colorByState
        self.speedDirection = speedDirection; self.speedLayout = speedLayout; self.fixedWidth = fixedWidth
        self.updateSeconds = updateSeconds; self.alertBadge = alertBadge; self.profileName = profileName
        self.graphColor = graphColor; self.graphScale = graphScale; self.graphRows = graphRows; self.sampling = sampling
        self.speedColor = speedColor; self.blockedFlash = blockedFlash
        self.silentMark = silentMark; self.filterOffMark = filterOffMark
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let seconds = (try? c.decodeIfPresent(Int.self, forKey: .updateSeconds)) ?? 1
        self.init(speed: try c.decodeIfPresent(Bool.self, forKey: .speed) ?? false,
                  graph: (try? c.decodeIfPresent(Graph.self, forKey: .graph)) ?? .none,
                  mode: try c.decodeIfPresent(Bool.self, forKey: .mode) ?? false,
                  blocked: try c.decodeIfPresent(Bool.self, forKey: .blocked) ?? false,
                  icon: (try? c.decodeIfPresent(Icon.self, forKey: .icon)) ?? .mark,
                  iconWithValues: try c.decodeIfPresent(Bool.self, forKey: .iconWithValues) ?? false,
                  colorByState: try c.decodeIfPresent(Bool.self, forKey: .colorByState) ?? false,
                  speedDirection: (try? c.decodeIfPresent(Direction.self, forKey: .speedDirection)) ?? .both,
                  speedLayout: (try? c.decodeIfPresent(SpeedLayout.self, forKey: .speedLayout)) ?? .stacked,
                  fixedWidth: try c.decodeIfPresent(Bool.self, forKey: .fixedWidth) ?? true,
                  updateSeconds: Self.updateChoices.contains(seconds) ? seconds : 1,
                  alertBadge: try c.decodeIfPresent(Bool.self, forKey: .alertBadge) ?? false,
                  profileName: try c.decodeIfPresent(Bool.self, forKey: .profileName) ?? false,
                  graphColor: (try? c.decodeIfPresent(GraphColor.self, forKey: .graphColor)) ?? .colored,
                  graphScale: (try? c.decodeIfPresent(GraphScale.self, forKey: .graphScale)) ?? .peak,
                  graphRows: (try? c.decodeIfPresent(GraphRows.self, forKey: .graphRows)) ?? .split,
                  sampling: (try? c.decodeIfPresent(Sampling.self, forKey: .sampling)) ?? .lastSecond,
                  speedColor: (try? c.decodeIfPresent(GraphColor.self, forKey: .speedColor)) ?? .monochrome,
                  blockedFlash: (try? c.decodeIfPresent(Mark.self, forKey: .blockedFlash)) ?? .off,
                  silentMark: (try? c.decodeIfPresent(Mark.self, forKey: .silentMark)) ?? .off,
                  filterOffMark: (try? c.decodeIfPresent(Mark.self, forKey: .filterOffMark)) ?? .off)
    }

    public var isPlain: Bool {
        var parts = self
        parts.graphColor = .colored; parts.graphScale = .peak; parts.graphRows = .split; parts.sampling = .lastSecond
        parts.speedColor = .monochrome
        return parts == MenuBarItemStyle()
    }
    public var drawsHistory: Bool { graph == .bars || graph == .line }
}

enum EarlierMenuBarKeys: String, CodingKey { case menuBarDisplay, showNetworkSpeed, menuBarFigures }

extension MenuBarItemStyle {
    init(earlier values: KeyedDecodingContainer<EarlierMenuBarKeys>) throws {
        let display = try values.decodeIfPresent(String.self, forKey: .menuBarDisplay)
        let speed = try values.decodeIfPresent(Bool.self, forKey: .showNetworkSpeed) ?? false
        self.init(speed: speed || display == "rates", blocked: display == "blocked")
    }
}

public enum PanelRates: String, Sendable, Codable, CaseIterable {
    case automatic, always, never

    public var title: String { switch self { case .automatic: tr("Automatic"); case .always: tr("Always"); case .never: tr("Never##choice") } }

    public func isShown(itemShowsSpeed: Bool) -> Bool {
        switch self { case .automatic: !itemShowsSpeed; case .always: true; case .never: false }
    }
}

public enum MonitorActivityStyle: String, Sendable, Codable, CaseIterable {
    case chart, meter

    public var title: String { self == .chart ? tr("Chart") : tr("Meter") }
}
