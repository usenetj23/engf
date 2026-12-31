import SwiftUI
import ENGFCore

struct MenuBarFigureContent {
    var symbol: String
    var tint: Color
    var title: String
    var value: String
    var detail: String?
    var help: String
    var series: [Double] = []
    var parts: [Double] = []
    var open: @MainActor () -> Void
}

extension AppModel {
    func figureContent(_ figure: MenuBarFigure) -> MenuBarFigureContent {
        let day = trafficSeries(for: .h24)
        switch figure {
        case .denied:
            let denied = day.reduce(0) { $0 + $1.denied }
            return MenuBarFigureContent(symbol: "nosign", tint: Theme.denied, title: figure.title, value: Formatting.count(denied), detail: nil,
                                        help: tr("Connections denied in the last 24 hours"), series: day.map { Double($0.denied) }) { [self] in showDeniedInMonitor() }
        case .allowed:
            let allowed = day.reduce(0) { $0 + max(0, $1.connections - $1.denied) }
            return MenuBarFigureContent(symbol: "checkmark.shield", tint: Theme.allowed, title: figure.title, value: Formatting.count(allowed), detail: nil,
                                        help: tr("Connections allowed in the last 24 hours"),
                                        series: day.map { Double(max(0, $0.connections - $0.denied)) }) { [self] in navigate(to: .networkMonitor) }
        case .traffic:
            let sent = day.reduce(UInt64(0)) { $0 &+ $1.bytesOut }
            let received = day.reduce(UInt64(0)) { $0 &+ $1.bytesIn }
            return MenuBarFigureContent(symbol: "chart.bar.fill", tint: Theme.accent, title: figure.title, value: tr("\(Formatting.bytes(sent)) up"),
                                        detail: tr("\(Formatting.bytes(received)) down"), help: tr("Traffic in the last 24 hours"),
                                        parts: [Double(sent), Double(received)]) { [self] in navigate(to: .traffic) }
        case .sent:
            return MenuBarFigureContent(symbol: "arrow.up", tint: Theme.outgoing, title: figure.title,
                                        value: Formatting.bytes(day.reduce(UInt64(0)) { $0 &+ $1.bytesOut }), detail: nil,
                                        help: tr("Data sent in the last 24 hours"), series: day.map { Double($0.bytesOut) }) { [self] in navigate(to: .traffic) }
        case .received:
            return MenuBarFigureContent(symbol: "arrow.down", tint: Theme.incoming, title: figure.title,
                                        value: Formatting.bytes(day.reduce(UInt64(0)) { $0 &+ $1.bytesIn }), detail: nil,
                                        help: tr("Data received in the last 24 hours"), series: day.map { Double($0.bytesIn) }) { [self] in navigate(to: .traffic) }
        case .rate, .gauges:
            return MenuBarFigureContent(symbol: "speedometer", tint: Theme.accent, title: figure.title, value: tr("\(Formatting.rate(liveOutRate)) up"),
                                        detail: tr("\(Formatting.rate(liveInRate)) down"), help: tr("The current upload and download speed"),
                                        series: trafficSeries(for: .m5).map { Double($0.bytesIn) + Double($0.bytesOut) }) { [self] in navigate(to: .networkMonitor) }
        case .connections:
            return MenuBarFigureContent(symbol: "point.3.connected.trianglepath.dotted", tint: Theme.accent, title: figure.title,
                                        value: Formatting.count(connections.count(where: \.isLive)), detail: nil,
                                        help: tr("Connections open now")) { [self] in navigate(to: .networkMonitor) }
        case .rules:
            return MenuBarFigureContent(symbol: "list.bullet.rectangle", tint: Theme.accent, title: figure.title,
                                        value: Formatting.count(rules.filter(\.isEnabled).count), detail: nil,
                                        help: tr("Rules that are turned on")) { [self] in navigate(to: .rules) }
        case .dnsEncryption:
            let state = dnsEncryption
            return MenuBarFigureContent(symbol: "lock.shield", tint: state == .off ? Color.secondary : state == .on || state == .localOnly ? Theme.allowed : Theme.attention,
                                        title: figure.title, value: state.title, detail: nil,
                                        help: tr("Whether DNS lookups are encrypted")) { [self] in openSettingsWindow() }
        }
    }
}
