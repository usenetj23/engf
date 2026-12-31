import AppKit
import SwiftUI
import ENGFCore

struct MonitorColumns {
    let model: AppModel
    let firstColumnTitle: String
    let now: Date

    static let openRule = "rule", allow = "allow", deny = "deny"

    private static let allowed = NSColor(Theme.allowed), denied = NSColor(Theme.denied), accent = NSColor(Theme.accent)
    private static let incoming = NSColor(Theme.incoming), outgoing = NSColor(Theme.outgoing)

    var all: [OutlineColumn<MonitorRow>] {
        let features = model.features
        func shown(_ column: MonitorExport.Column) -> Bool { column.isAvailable(features) }
        return [
            column(.server, \.title, ideal: 340, min: 160, isFixed: true, name),
            column(.rule, \.ruleRank, ideal: 52, max: 60, verdict),
            column(.ruleID, \.ruleIDText, ideal: 76, min: 66, ruleID),
            column(.location, \.location, ideal: 140, min: 80, isAvailable: shown(.location), location),
            column(.port, \.port, ideal: 90, min: 56) { row in
                .text(row.portText, color: .secondaryLabelColor, help: row.isGroup ? nil : PortServices.display(UInt16(clamping: row.port)))
            },
            column(.sent, \.sent, ideal: 78, min: 56, isTrailing: true) { Self.amount($0, .sent) },
            column(.received, \.received, ideal: 84, min: 64, isTrailing: true) { Self.amount($0, .received) },
            column(.download, \.totalRate, title: tr("Network Rate"), ideal: 160, min: 90, isTrailing: true) { Self.rate($0.rate) },
            column(.last, \.lastSeen, ideal: 84, min: 56, isTrailing: true, last),
            historyColumn,
            text(.application, \.application, ideal: 140),
            text(.address, \.address, ideal: 130),
            text(.protocol, \.protocolName, ideal: 60),
            text(.applicationProtocol, \.applicationProtocol, ideal: 110, isAvailable: shown(.applicationProtocol)),
            column(.direction, \.directionName, ideal: CellContent.directionWidth, min: CellContent.directionMinimum) { $0.direction.map { .direction($0) } ?? CellContent() },
            value(.localPort, \.localPort, ideal: 70),
            text(.interface, \.interfaceName, ideal: 100),
            column(.state, \.stateName, ideal: 90) { .text($0.stateName, color: $0.stateColor) },
            value(.connections, \.connections, ideal: 80, isTrailing: true) { Formatting.count($0.connections) },
            value(.total, \.total, ideal: 78, isTrailing: true),
            value(.firstSeen, \.firstSeen, ideal: 110) { $0.isListeningOnly ? "" : $0.firstSeen.formatted(.dateTime.day().month().hour().minute()) },
            text(.decidedBy, \.decidedBy, ideal: 180),
            text(.owner, \.owner, ideal: 160, isAvailable: shown(.owner)),
            value(.reputation, \.reputationRank, ideal: 80, isAvailable: shown(.reputation)),
            value(.pid, \.pid, ideal: 60),
            text(.user, \.userName, ideal: 90),
            text(.bundleID, \.bundleID, ideal: 180),
            text(.signature, \.signature, ideal: 200),
            text(.path, \.path, ideal: 260)
        ]
    }


    private func column<Value: Comparable>(_ column: MonitorExport.Column, _ value: KeyPath<MonitorRow, Value> & Sendable, title: String? = nil,
                                           ideal: CGFloat, min: CGFloat = 44, max: CGFloat = 2_000, isTrailing: Bool = false, isFixed: Bool = false,
                                           isAvailable: Bool = true, _ content: @escaping (MonitorRow) -> CellContent) -> OutlineColumn<MonitorRow> {
        OutlineColumn(id: column.rawValue, title: column == .server ? firstColumnTitle : title ?? column.title, ideal: ideal, min: min, max: max, isTrailing: isTrailing,
                      isShownByDefault: column.isShownByDefault, isFixed: isFixed, isAvailable: isAvailable, order: KeyPathComparator(value)) { row in
            var content = content(row)
            content.isTrailing = isTrailing
            return content
        }
    }

    private func text(_ id: MonitorExport.Column, _ value: KeyPath<MonitorRow, String> & Sendable, ideal: CGFloat,
                      isAvailable: Bool = true) -> OutlineColumn<MonitorRow> {
        column(id, value, ideal: ideal, isAvailable: isAvailable) { row in
            let text = row[keyPath: value]
            var content = CellContent.text(text, color: .secondaryLabelColor, help: text.isEmpty ? nil : text)
            content.truncatesMiddle = true
            return content
        }
    }

    private func value<Value: Comparable>(_ id: MonitorExport.Column, _ value: KeyPath<MonitorRow, Value> & Sendable, ideal: CGFloat, isTrailing: Bool = false,
                                          isAvailable: Bool = true, _ text: ((MonitorRow) -> String)? = nil) -> OutlineColumn<MonitorRow> {
        column(id, value, ideal: ideal, isTrailing: isTrailing, isAvailable: isAvailable) { .text(text?($0) ?? id.value($0, raw: false)) }
    }

    private var historyColumn: OutlineColumn<MonitorRow> {
        let isMeter = model.settings.monitorActivityStyle == .meter
        return OutlineColumn(id: MonitorTable.historyColumnID, title: tr("History"), ideal: 44, min: 40, max: 60, isShownByDefault: false,
                             order: KeyPathComparator(\.historyTotal)) { isMeter ? Self.meter($0.rate) : Self.history($0.history) }
    }


    private static func amount(_ row: MonitorRow, _ column: MonitorExport.Column) -> CellContent {
        .text(column.value(row, raw: false), font: row.isGroup ? .semibold : .regular)
    }

    private func name(_ row: MonitorRow) -> CellContent {
        var parts: [CellContent.Part] = []
        if row.isGroup { parts.append(groupIcon(row)) } else if row.subtitle != nil, let app = row.app { parts.append(Self.icon(app, size: 16)) }
        parts.append(.text(row.title, font: row.isGroup ? .semibold : .regular))
        if row.isGroup { parts.append(.capsule("\(row.childCount)")) }
        let mark = row.isGroup && row.grouping == .apps ? row.app.flatMap { model.programMarks[$0.path] } : nil
        if let mark { parts.append(mark.tag) }
        if let subtitle = row.subtitle { parts.append(.text(subtitle, color: .secondaryLabelColor)) }
        if row.isIncoming { parts.append(.direction(.incoming)) }
        if row.isNew { parts.append(.dot(Self.accent)) }

        let servers = tr("\(row.childCount) servers")
        let spoken = [row.title, row.isGroup ? servers : row.subtitle, row.isIncoming ? tr("Incoming") : nil, row.isNew ? tr("New") : nil, mark?.help].compactMap { $0 }.joined(separator: ", ")
        let help = row.isGone ? tr("This connection is no longer listed and disappears shortly")
            : row.isGroup && row.servers.count < row.childCount ? tr("First \(row.servers.count) of \(row.childCount) listed")
            : mark != nil ? mark?.help
            : row.isNew ? tr("New connection") : row.isIncoming ? tr("Incoming connection") : nil
        return CellContent(parts: parts, truncatesMiddle: true, opacity: row.isGone ? 0.45 : 1, help: help, label: spoken)
    }

    private func groupIcon(_ row: MonitorRow) -> CellContent.Part {
        func symbol(_ name: String) -> CellContent.Part { .symbol(name, color: .secondaryLabelColor, size: 14) }
        switch row.grouping {
        case .direction: return symbol("arrow.up.arrow.down")
        case .network: return symbol("point.3.connected.trianglepath.dotted")
        case .helper: return symbol("gearshape.2")
        case .apps: return row.app.map { Self.icon($0, size: 20) } ?? symbol("app")
        case .domains, .flat: return symbol("network")
        case .countries:
            guard let code = row.countryCode, code != "??" else { return symbol("globe") }
            return model.countryFlags.flag(for: code).map { .flag($0.image, isRectangular: $0.isRectangular, width: 20) } ?? .capsule(code)
        }
    }

    private static func icon(_ app: AppIdentity, size: CGFloat) -> CellContent.Part {
        AppIconCache.icon(bundleID: app.bundleID, path: app.path).map { .icon($0, size: size) }
            ?? .tile(app.letter, color: NSColor(Theme.tileColor(app.tileHex)), size: size)
    }

    private func verdict(_ row: MonitorRow) -> CellContent {
        if row.isListeningOnly { return CellContent() }
        if row.isUndecided, row.connection != nil {
            return CellContent(parts: [.button(symbol: "checkmark.circle", color: Self.accent, .init(id: Self.allow, label: tr("Allow \(row.title)"))),
                                       .button(symbol: "xmark.circle", color: Self.accent, .init(id: Self.deny, label: tr("Deny \(row.title)")))],
                               help: tr("Allow or deny (undecided)"), label: tr("Undecided"))
        }
        let badge: CellContent.Part = switch row.verdict {
        case .allowed: .symbol("checkmark.circle.fill", color: Self.allowed)
        case .denied: .symbol("minus.circle.fill", color: Self.denied)
        case .wouldDeny: .symbol("minus.circle", color: Self.denied)
        case .mixed: .halves(left: Self.allowed, right: Self.denied, size: 15)
        }
        let title = RuleBadge(row.verdict).title
        guard row.undecidedCount > 0 else { return CellContent(parts: [badge], label: title) }
        return CellContent(parts: [badge, .symbol("questionmark.circle.fill", color: Self.accent)], help: tr("\(row.undecidedCount) undecided"), label: tr("\(title), \(row.undecidedCount) undecided"))
    }

    private func ruleID(_ row: MonitorRow) -> CellContent {
        guard let id = row.ruleID else { return CellContent() }
        guard let rule = model.rule(id: id) else { return .text(row.ruleIDText, color: .secondaryLabelColor, font: .monospaced, help: tr("This rule no longer exists")) }
        return CellContent(parts: [.link(row.ruleIDText, font: .monospaced, .init(id: Self.openRule, label: tr("Show rule \(row.ruleIDText)")))], help: model.ruleSentence(rule))
    }

    private func location(_ row: MonitorRow) -> CellContent {
        let flags = row.countryCodes.compactMap { model.countryFlags.flag(for: $0) }.map { CellContent.Part.flag($0.image, isRectangular: $0.isRectangular, width: 16) }
        return CellContent(parts: flags + [.text(row.location, color: .secondaryLabelColor)])
    }

    private func last(_ row: MonitorRow) -> CellContent {
        guard !row.isListeningOnly else { return CellContent() }
        let age = Formatting.relativeTime(from: row.lastSeen, to: now)
        let dot: [CellContent.Part] = row.isLive && !row.isGroup ? [.dot(Self.allowed)] : []
        return CellContent(parts: dot + [.text(age, color: row.isGroup ? .labelColor : .secondaryLabelColor)], label: row.isLive ? tr("Live, last activity \(age)") : tr("Last activity \(age)"))
    }

    private static func rate(_ rate: RuleRate) -> CellContent {
        guard rate.down > 0 || rate.up > 0 else { return CellContent() }
        let down = Formatting.rate(rate.down), up = Formatting.rate(rate.up)
        return CellContent(parts: [.symbol("arrow.down", color: incoming, size: 11), .text(down), .symbol("arrow.up", color: outgoing, size: 11), .text(up)], label: tr("Download \(down), upload \(up)"))
    }

    static func history(_ history: [RuleRate]) -> CellContent {
        guard history.contains(where: { $0.up > 0 || $0.down > 0 }) else { return CellContent() }
        func row(_ values: [Double], _ color: NSColor) -> CellContent.Bars.Row {
            let peak = max(1, values.max() ?? 0)
            return .init(values: values.map { CGFloat($0 / peak) }, color: color)
        }
        let moved = FlowHistory.bytes(history)
        let summary = tr("Last minute: received \(Formatting.bytes(UInt64(moved.down))), sent \(Formatting.bytes(UInt64(moved.up)))")
        return CellContent(parts: [.bars(.init(rows: [row(history.map(\.up), outgoing), row(history.map(\.down), incoming)]))], help: summary, label: summary)
    }

    private static func meter(_ rate: RuleRate) -> CellContent {
        guard rate.up > 0 || rate.down > 0 else { return CellContent() }
        func row(_ value: Double, _ color: NSColor) -> CellContent.Bars.Row {
            let lit = MenuBarItemImage.meterLevel(value)
            return .init(values: (0..<MenuBarItemImage.barCount).map { $0 < lit ? 1 : 0 }, color: color)
        }
        let summary = tr("Download \(Formatting.rate(rate.down)), upload \(Formatting.rate(rate.up))")
        return CellContent(parts: [.bars(.init(rows: [row(rate.up, outgoing), row(rate.down, incoming)]))], help: summary, label: summary)
    }
}

private extension MonitorRow.Fields {
    var stateColor: NSColor {
        switch shared?.connection.state {
        case .established: .systemGreen
        case .blocked: .systemRed
        case .datagram: .labelColor
        case .closed: .secondaryLabelColor
        case nil: listening == nil ? .secondaryLabelColor : .systemBlue
        }
    }
}
