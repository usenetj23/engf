import AppKit
import SwiftUI
import ENGFCore

struct RuleColumns {
    enum Action: String { case toggle, monitor, enable }

    let model: AppModel
    let now: Date
    let width: CGFloat

    private static let portWidth: CGFloat = 540, matchesWidth: CGFloat = 620, directionWidth: CGFloat = 700
    private static let groupWidth: CGFloat = 820, trafficWidth: CGFloat = 960
    static let allShownWidth: CGFloat = 1_060

    static func tier(_ width: CGFloat) -> CGFloat {
        [portWidth, matchesWidth, directionWidth, groupWidth, trafficWidth, allShownWidth].last { $0 <= width } ?? 0
    }

    private static let accent = NSColor(Theme.accent)
    private static let inertOpacity: CGFloat = 0.5
    private static let iconSize: CGFloat = 18, positionWidth: CGFloat = 26, chevronSize: CGFloat = 10, gap: CGFloat = 5

    var all: [OutlineColumn<RuleRow>] {
        [
            OutlineColumn(id: "application", title: tr("Application"), ideal: 220, min: 120, max: 420, isFixed: true, order: KeyPathComparator(\.appName), content: application),
            OutlineColumn(id: "enabled", title: tr("On##column"), ideal: 28, min: 28, max: 40, order: KeyPathComparator(\.enabledSort), content: enabled),
            OutlineColumn(id: "action", title: tr("Action"), ideal: 44, min: 44, max: 60, order: KeyPathComparator(\.actionSort), content: rule(action)),
            OutlineColumn(id: "server", title: tr("Server"), ideal: 190, min: 120, order: KeyPathComparator(\.serverText), content: server),
            OutlineColumn(id: "port", title: tr("Port"), ideal: 78, min: 56, max: 160, isShownByDefault: width >= Self.portWidth, order: KeyPathComparator(\.portText),
                          content: rule { .text($0.portText, color: .secondaryLabelColor, help: $0.portText) }),
            OutlineColumn(id: "direction", title: tr("Direction"), ideal: CellContent.directionWidth, min: CellContent.directionMinimum, max: 110, isShownByDefault: width >= Self.directionWidth, order: KeyPathComparator(\.directionSort), content: rule { .direction($0.rule.condition.direction) }),
            OutlineColumn(id: "lifetime", title: tr("Lifetime"), ideal: 110, min: 70, max: 240, isShownByDefault: false, order: KeyPathComparator(\.lifetimeSort),
                          content: rule { .text($0.lifetimeText, color: .secondaryLabelColor, help: $0.lifetimeText) }),
            OutlineColumn(id: "group", title: tr("Group"), ideal: 100, min: 80, max: 140, isShownByDefault: width >= Self.groupWidth, order: KeyPathComparator(\.groupName), content: rule(group)),
            OutlineColumn(id: "matches", title: tr("Matches"), ideal: 62, min: 60, max: 80, isTrailing: true, isShownByDefault: width >= Self.matchesWidth, order: KeyPathComparator(\.matchCount), content: rule(matches)),
            OutlineColumn(id: "traffic", title: tr("Traffic"), ideal: 130, min: 120, max: 150, isTrailing: true, isShownByDefault: width >= Self.trafficWidth, order: KeyPathComparator(\.lastMatchedSort), content: rule(traffic)),
            OutlineColumn(id: "added", title: tr("Added##column"), ideal: 74, min: 70, max: 90, isTrailing: true, isShownByDefault: width >= Self.allShownWidth, order: KeyPathComparator(\.addedSort), content: rule(added))
        ]
    }

    private func rule(_ content: @escaping (RuleRow) -> CellContent) -> (RuleRow) -> CellContent {
        { row in
            guard row.separator == nil, !row.isCollapsed else { return CellContent() }
            var content = content(row)
            if row.isInert { content.opacity = Self.inertOpacity }
            return content
        }
    }


    private func application(_ row: RuleRow) -> CellContent {
        if let header = row.separator { return separator(header) }
        var content = CellContent(truncatesMiddle: true, opacity: row.isInert ? Self.inertOpacity : 1)
        if let block = row.group, !block.isFirst {
            let position = row.position == nil ? 0 : Self.positionWidth + Self.gap
            content.parts = [.space(position + Self.chevronSize + Self.gap + Self.iconSize)]
            if let via = block.via { content.parts.append(.text(tr("via \(via)"), color: .secondaryLabelColor)) }
            content.label = block.via.map { tr("\(row.appName), via \($0)") } ?? row.appName
            return content
        }
        if let position = row.position { content.parts.append(.number("\(position)", width: Self.positionWidth)) }
        if let block = row.group {
            content.parts.append(block.isSingle ? .space(Self.chevronSize) : chevron(isOpen: block.hidden == nil, row.appName))
        }
        content.parts.append(icon(row))
        content.parts.append(.text(row.appName, font: row.group == nil ? .regular : .semibold))
        if let via = row.group?.via { content.parts.append(.text(tr("via \(via)"), color: .secondaryLabelColor)) }
        if let hidden = row.group?.hidden { content.parts.append(.text(tr("\(hidden) rules"), color: .secondaryLabelColor)) }
        if row.group != nil, case .app = row.rule.condition.app {
            content.parts.append(monitor(tr("Monitor \(row.appName)'s traffic")))
        } else if !row.isCollapsed, model.activity(of: row.rule).matches > 0 {
            content.parts.append(monitor(tr("Show what this rule decided")))
        }
        content.help = if case .app(let ref) = row.rule.condition.app { ref.path ?? row.appName } else { row.appName }
        return content
    }

    private func separator(_ header: SeparatorHeader) -> CellContent {
        let separator = header.separator
        var parts = [chevron(isOpen: !separator.isCollapsed, separator.name)]
        if let kind = separator.automatic { parts.append(.symbol(kind == .temporary ? "hourglass" : "questionmark.square.dashed", color: .labelColor)) }
        parts += [.text(separator.name, font: .semibold), .text("\(header.count)", color: .secondaryLabelColor), monitor(tr("Show \(separator.name) in Network Monitor"), color: .labelColor)]
        return CellContent(parts: parts, truncatesMiddle: true, help: separator.name, label: tr("\(separator.name), \(header.count)"))
    }

    private func chevron(isOpen: Bool, _ name: String) -> CellContent.Part {
        .button(symbol: isOpen ? "chevron.down" : "chevron.right", color: .secondaryLabelColor, size: Self.chevronSize, .init(id: Action.toggle.rawValue, label: isOpen ? tr("Collapse \(name)") : tr("Expand \(name)")))
    }

    private func monitor(_ label: String, color: NSColor = RuleColumns.accent) -> CellContent.Part {
        .button(symbol: "binoculars", color: color, size: 12, .init(id: Action.monitor.rawValue, label: label))
    }

    private func icon(_ row: RuleRow) -> CellContent.Part {
        func symbol(_ name: String, _ color: NSColor = .secondaryLabelColor) -> CellContent.Part { .symbol(name, color: color, size: 14) }
        if row.isBlocklist { return symbol("shield.lefthalf.filled") }
        switch row.rule.condition.app {
        case .app(let ref):
            return AppIconCache.icon(bundleID: ref.bundleID, path: ref.path).map { .icon($0, size: Self.iconSize) }
                ?? .tile(ref.letter, color: NSColor(Theme.tileColor(ref.tileHex)), size: Self.iconSize)
        case .any: return symbol("app.dashed")
        case .group, .tag: return symbol("square.stack.3d.up")
        case .developer: return symbol("signature")
        case .appleServices: return symbol("lock.shield.fill", Self.accent)
        }
    }


    private func enabled(_ row: RuleRow) -> CellContent {
        guard !row.isCollapsed else { return CellContent() }
        let isOn = row.separator?.separator.isActive ?? row.rule.isEnabled
        let help = row.separator != nil ? (isOn ? tr("Turn the rules of this separator off") : tr("Turn the rules of this separator on"))
            : row.isBlocklist ? tr("Turn this subscribed blocklist on or off") : isOn ? tr("Turn this rule off") : tr("Turn this rule on")
        return CellContent(parts: [.checkbox(isOn: isOn, .init(id: Action.enable.rawValue, label: isOn ? tr("Turn Off") : tr("Turn On")))], help: help, label: isOn ? tr("On") : tr("Off"))
    }

    private func action(_ row: RuleRow) -> CellContent {
        let action = row.rule.action
        return CellContent(parts: [.symbol(action.symbolName, color: NSColor(action.tint), size: 15)], help: action.title, label: action.title)
    }

    private func server(_ row: RuleRow) -> CellContent {
        if let schedule = row.separator?.separator.scheduleID {
            return CellContent(parts: [.symbol("clock", color: .secondaryLabelColor, size: 11), .text(model.scheduleName(schedule), color: .secondaryLabelColor)])
        }
        return rule(serverOfRule)(row)
    }

    private func serverOfRule(_ row: RuleRow) -> CellContent {
        func tag(_ text: String, _ tone: TagLabel.Tone) -> CellContent.Part { .tag(text, color: NSColor(TagLabel(text, tone: tone).color)) }
        var parts: [CellContent.Part] = [.text(row.serverText)]
        if row.isBlocklist { parts.append(tag(tr("Blocklist"), .info)) }
        if row.rule.extras?.isEmpty == false { parts.append(tag(tr("Also"), .info)) }
        if row.rule.isPriority, !model.isTopToBottom { parts.append(tag(tr("Priority"), .info)) }
        if let left = row.rule.lifetime.timeLeft(at: now) { parts.append(tag(left, .info)) }
        if row.rule.isUnapproved { parts.append(tag(tr("Unapproved##rule"), .warning)) }
        let problem = row.isBlocklist ? nil : model.problem(of: row.rule)
        if problem != nil { parts.append(tag(tr("Cannot be used"), .danger)) }
        if let kind = row.suggestion { parts.append(tag(kind.tag, kind.tone)) }
        return CellContent(parts: parts, truncatesMiddle: true,
                           help: [problem, row.serverAddress, model.ruleTitle(row.rule)].compactMap { $0 }.joined(separator: "\n"))
    }

    private func group(_ row: RuleRow) -> CellContent {
        CellContent(parts: [.dot(NSColor(Theme.color(for: row.groupColor)), size: 8), .text(row.groupName, color: .secondaryLabelColor)], help: row.groupName)
    }

    private func matches(_ row: RuleRow) -> CellContent {
        let activity = model.activity(of: row.rule)
        let count = CellContent.Line(text: Formatting.count(activity.matches))
        return CellContent(parts: [.lines(activity.matches > 0 ? [count, .init(text: Formatting.relativeTime(from: activity.lastMatched), color: .tertiaryLabelColor)] : [count])], isTrailing: true)
    }

    private func traffic(_ row: RuleRow) -> CellContent {
        guard let traffic = model.activity(of: row.rule).traffic, traffic.isActive || traffic.sent + traffic.received > 0 else { return CellContent() }
        let total = CellContent.Line(text: tr("\(Formatting.bytes(traffic.sent + traffic.received)), \(traffic.connections) conns"))
        let isMoving = traffic.rateUp > 0 || traffic.rateDown > 0
        let rate = CellContent.Line(text: tr("↑\(Formatting.rate(traffic.rateUp))  ↓\(Formatting.rate(traffic.rateDown))"), color: Self.accent)
        return CellContent(parts: isMoving ? [.dot(NSColor(Theme.allowed)), .lines([rate, total])] : [.lines([total])], isTrailing: true,
                           help: tr("Traffic of connections this rule matched. Totals come from the monitor's current list; rates are per second."))
    }

    private func added(_ row: RuleRow) -> CellContent {
        guard !row.isBlocklist else { return CellContent() }
        let date = row.rule.createdAt
        return CellContent(parts: [.lines([.init(text: date.formatted(date: .abbreviated, time: .omitted)), .init(text: date.formatted(date: .omitted, time: .shortened))])], isTrailing: true)
    }
}
