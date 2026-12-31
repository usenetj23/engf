import ENGFCore
import SwiftUI

struct MapReplay: Equatable {
    struct Part: Equatable {
        var resolution: TrafficResolution
        var interval: DateInterval
    }

    enum Speed: Int, CaseIterable, Identifiable {
        case half = 50, normal = 100, double = 200, quadruple = 400
        var id: Self { self }
        var title: String { self == .half ? "0.5x" : "\(rawValue / 100)x" }
        var delay: Duration { .milliseconds(70_000 / rawValue) }
    }

    let columns: MonitorChartColumns
    private(set) var column: Int
    var isPlaying: Bool

    static func count(_ columns: MonitorChartColumns) -> Int { columns.seconds.count { $0 > 0 } }

    init?(_ columns: MonitorChartColumns, at column: Int = 0, isPlaying: Bool = false) {
        guard Self.count(columns) > 0 else { return nil }
        self.columns = columns
        self.isPlaying = isPlaying
        self.column = 0
        move(to: column)
    }

    var last: Int { Self.count(columns) - 1 }
    var part: Part {
        Part(resolution: columns.resolution, interval: DateInterval(start: columns.edges[column], end: columns.edges[column + 1]))
    }

    mutating func move(to column: Int) { self.column = min(max(column, 0), last) }

    mutating func advance() {
        move(to: column + 1)
        if column == last { isPlaying = false }
    }

    mutating func togglePlaying() {
        if !isPlaying, column == last { column = 0 }
        isPlaying.toggle()
    }

    static func title(_ interval: DateInterval, _ resolution: TrafficResolution, showsDay: Bool) -> String {
        if resolution == .day {
            let last = interval.end.addingTimeInterval(-1)
            return Calendar.current.isDate(interval.start, inSameDayAs: last)
                ? interval.start.formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated))
                : interval.start.formatted(.dateTime.month(.wide).year())
        }
        let time: Date.FormatStyle = resolution == .tenSeconds ? .dateTime.hour().minute().second() : .dateTime.hour().minute()
        let day = showsDay ? interval.start.formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated)) + ", " : ""
        return day + tr("\(interval.start.formatted(time)) to \(interval.end.formatted(time))")
    }
}

struct MapTimeline: View {
    let timeline: MapDataCache.Timeline
    @Binding var replay: MapReplay?
    @AppStorage("map.replaySpeed") private var speed = MapReplay.Speed.normal
    @State private var hovered: Int?

    static let height: CGFloat = 34

    private var columns: MonitorChartColumns { replay?.columns ?? timeline.columns }
    private var offset: Int {
        guard let replay, let first = timeline.columns.edges.first else { return 0 }
        return -(replay.columns.edges.firstIndex { $0 >= first } ?? 0)
    }

    var body: some View {
        HStack(spacing: Theme.Spacing.m) {
            HStack(spacing: Theme.Spacing.xs) {
                Button(replay?.isPlaying == true ? tr("Pause") : tr("Replay"), systemImage: replay?.isPlaying == true ? "pause.fill" : "play.fill", action: toggle)
                    .help(replay?.isPlaying == true ? tr("Pause") : tr("Replay the period on the Map"))
                    .disabled(MapReplay.count(columns) == 0)
                Menu {
                    Picker(tr("Speed"), selection: $speed) { ForEach(MapReplay.Speed.allCases) { Text($0.title).tag($0) } }.pickerStyle(.inline).labelsHidden()
                } label: { Text(speed.title).tabularNumbers() }
                    .menuStyle(.button).fixedSize().help(tr("Speed of the replay")).accessibilityLabel(tr("Speed"))
            }
            .labelStyle(.iconOnly).buttonStyle(.borderless)
            bars
            caption.frame(width: 190, alignment: .trailing)
            Button(tr("Now")) { replay = nil }
                .controlSize(.small).disabled(replay == nil).help(tr("Leave the replay and follow the traffic again"))
        }
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
        .task(id: Playing(isOn: replay?.isPlaying == true, speed: speed)) {
            while replay?.isPlaying == true {
                try? await Task.sleep(for: speed.delay)
                guard !Task.isCancelled else { return }
                replay?.advance()
            }
        }
    }

    private struct Playing: Equatable { var isOn: Bool; var speed: MapReplay.Speed }

    private func toggle() {
        if replay == nil { replay = MapReplay(timeline.columns, isPlaying: true) } else { replay?.togglePlaying() }
    }

    private func amounts(_ column: Int) -> (received: UInt64, sent: UInt64) {
        let at = column + offset
        guard timeline.series.received.indices.contains(at), timeline.series.sent.indices.contains(at) else { return (0, 0) }
        return (timeline.series.received[at], timeline.series.sent[at])
    }

    private var bars: some View {
        let count = columns.seconds.count, shown = hovered ?? replay?.column
        let sums = (0..<count).map { let a = amounts($0); return Double(a.received) + Double(a.sent) }, peak = max(1, sums.max() ?? 1)
        let spans = sums.enumerated().map { at, sum in
            TimeBarPlot.Span(from: (Double(at) + 0.06) / Double(count), to: (Double(at) + 0.94) / Double(count), low: 0, high: max(0.04, (sum / peak).squareRoot()))
        }
        let isLit = { (at: Int) in shown == nil || shown == at }
        return ZStack(alignment: .leading) {
            TimeBars(spans: spans.indices.filter { sums[$0] == 0 }.map { spans[$0] }).fill(Color.primary.opacity(0.15))
            TimeBars(spans: spans.indices.filter { sums[$0] > 0 && !isLit($0) }.map { spans[$0] }).fill(Theme.accent.opacity(0.4))
            TimeBars(spans: spans.indices.filter { sums[$0] > 0 && isLit($0) }.map { spans[$0] }).fill(Theme.accent.opacity(0.9))
            if let replay, count > 0 {
                let x = (Double(replay.column) + 0.5) / Double(count) * width
                Rectangle().fill(.primary).frame(width: 1.5).offset(x: x - 0.75)
                Circle().fill(.primary).frame(width: 7, height: 7).frame(maxHeight: .infinity, alignment: .top).offset(x: x - 3.5, y: -1)
            }
        }
        .frame(height: Self.height)
        .contentShape(Rectangle())
        .background(GeometryReader { geometry in Color.clear.onAppear { width = geometry.size.width }.onChange(of: geometry.size.width) { _, new in width = new } })
        .onContinuousHover { phase in
            if case .active(let point) = phase { hovered = column(at: point.x) } else { hovered = nil }
        }
        .gesture(DragGesture(minimumDistance: 0).onChanged { drag in
            hovered = nil
            if replay == nil { replay = MapReplay(timeline.columns) }
            replay?.isPlaying = false
            if let column = column(at: drag.location.x) { replay?.move(to: column) }
        })
        .accessibilityRepresentation {
            Slider(value: Binding(get: { Double(replay?.column ?? MapReplay.count(columns)) }, set: { value in
                if replay == nil { replay = MapReplay(timeline.columns) }
                replay?.move(to: Int(value))
            }), in: 0...Double(max(1, MapReplay.count(columns))), step: 1) { Text(tr("Time shown on the Map")) }
        }
    }

    @State private var width: CGFloat = 0

    private func column(at x: CGFloat) -> Int? {
        let count = columns.seconds.count
        guard width > 0, count > 0 else { return nil }
        return min(max(0, Int(x / width * CGFloat(count))), count - 1)
    }

    @ViewBuilder private var caption: some View {
        let chosen = hovered ?? replay?.column
        VStack(alignment: .trailing, spacing: 0) {
            if let chosen, columns.edges.indices.contains(chosen + 1) {
                let amount = amounts(chosen)
                Text(MapReplay.title(DateInterval(start: columns.edges[chosen], end: columns.edges[chosen + 1]), columns.resolution, showsDay: columns.seconds.count > 60 && columns.resolution == .hour))
                    .fontWeight(.medium)
                Text(tr("\(Formatting.bytes(amount.received)) in, \(Formatting.bytes(amount.sent)) out")).foregroundStyle(.secondary)
            } else {
                Text(tr("Whole period")).fontWeight(.medium)
                let total = timeline.series.received.reduce(0, &+) &+ timeline.series.sent.reduce(0, &+)
                Text(Formatting.bytes(total)).foregroundStyle(.secondary)
            }
        }
        .font(.caption).tabularNumbers().lineLimit(1).minimumScaleFactor(0.8)
    }
}
