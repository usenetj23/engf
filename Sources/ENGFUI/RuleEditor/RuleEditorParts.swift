import ENGFCore
import SwiftUI

enum RulePart: String, CaseIterable, Identifiable {
    case action = "Action", application = "Application", connection = "Connection", location = "Location"
    case routing = "Routing", time = "Time", details = "Details"

    var id: Self { self }

    static func shown(for draft: RuleDraft, features: FeatureAvailability, keepsRouting: Bool = false) -> [RulePart] {
        allCases.filter { $0 != .routing || (draft.canAllow && (features.routing || draft.routeKind != .none || keepsRouting)) }
    }

    var symbol: String {
        switch self {
        case .action: "checkmark.shield.fill"
        case .application: "app.fill"
        case .connection: "network"
        case .location: "globe"
        case .routing: "arrow.triangle.branch"
        case .time: "clock.fill"
        case .details: "tag.fill"
        }
    }

    var title: String {
        switch self {
        case .action: tr("Action")
        case .application: tr("Application")
        case .connection: tr("Connection")
        case .location: tr("Location")
        case .routing: tr("Routing")
        case .time: tr("Time")
        case .details: tr("Details")
        }
    }

    func summary(of draft: RuleDraft, in model: AppModel) -> String {
        switch self {
        case .action:
            return [draft.action.title, draft.isPriority ? tr("priority") : nil, draft.isEnabled ? nil : tr("off")].compactMap(\.self).joined(separator: ", ")
        case .application: return draft.applicationTitle(in: model)
        case .connection: return [draft.serverTitle(in: model), draft.portTitle(in: model).map { tr("port \($0)") }].compactMap(\.self).joined(separator: ", ")
        case .location:
            let names = draft.geoCodes.map { CountryCatalog.name(of: $0) }.joined(separator: ", ")
            return switch draft.geoKind { case .any: tr("Any country"); case .countries: names; case .except: tr("Not \(names)") }
        case .routing:
            return switch draft.routeKind {
            case .none: tr("Default")
            case .interface: draft.routeInterface.isEmpty ? tr("Interface") : draft.routeInterface
            case .network: model.profiles.first { $0.id == draft.routeProfileID }?.title ?? tr("Known network")
            case .vpn: draft.routeVPNService.map { id in model.vpnServices.first { $0.id == id }?.name ?? tr("VPN") } ?? tr("Any VPN")
            case .socks5: tr("SOCKS5 proxy")
            case .httpConnect: tr("HTTP proxy")
            case .server: draft.serverHost.isEmpty ? tr("Another server") : draft.serverHost
            case .unsupported: tr("Newer version")
            }
        case .time:
            let kept = switch draft.lifetime {
            case .forever: tr("Forever"); case .untilQuit: tr("Until it quits"); case .untilLogout: tr("Until logout"); case .untilRestart: tr("Until restart")
            case .until: tr("Until a date"); case .duration(let length): tr("For \(length.title)")
            }
            return draft.scheduleID == nil ? kept : tr("\(kept), on a schedule")
        case .details: return model.group(id: draft.groupID)?.title ?? tr("No group")
        }
    }
}

extension RuleAction {
    var color: Color {
        switch self { case .allow: Theme.allowed; case .deny: Theme.denied; case .ask: Theme.attention; case .pass: .secondary }
    }
}

extension RuleDraft {
    var canAllow: Bool { action == .allow || scheduledAction == .allow }

    func applicationTitle(in model: AppModel) -> String {
        switch appKind {
        case .any: tr("Any app")
        case .app: appRef?.name ?? tr("No app chosen")
        case .group: model.appGroups.first { $0.id == appGroupID }?.name ?? tr("No group chosen")
        case .tag: appTag.isEmpty ? tr("No tag chosen") : tr("Tag \(appTag)")
        case .developer: developer?.name ?? tr("No developer chosen")
        case .appleServices: tr("Apple Services")
        }
    }

    func serverTitle(in model: AppModel) -> String {
        switch serverKind {
        case .any: tr("Any server")
        case .group: model.hostGroups.first { $0.id == hostGroupID }?.name ?? tr("No object chosen")
        case .network: networkScope.title
        case .unsupported: tr("Newer version")
        case .domain, .host, .address, .regex: serverText.isEmpty ? tr("No server given") : serverText
        }
    }

    func portTitle(in model: AppModel) -> String? {
        switch portKind {
        case .any: nil
        case .single: portText.isEmpty ? nil : portText
        case .range: tr("\(portText) to \(portEndText)")
        case .group: model.portGroups.first { $0.id == portGroupID }?.name
        }
    }
}

struct RulePartRow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.backgroundProminence) private var prominence
    let part: RulePart
    let draft: RuleDraft

    var body: some View {
        let color = part == .action ? draft.action.color : Theme.accent
        HStack(spacing: Theme.Spacing.s) {
            SymbolTile(symbol: part.symbol, color: prominence == .increased ? .white : color, size: 26)
            VStack(alignment: .leading, spacing: Theme.Spacing.line) {
                Text(part.title).font(.callout.weight(.medium))
                Text(part.summary(of: draft, in: model)).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
        }
        .padding(.vertical, Theme.Spacing.listRow)
        .accessibilityElement(children: .combine)
    }
}

struct RuleHeadline: View {
    @Environment(AppModel.self) private var model
    let draft: RuleDraft
    let built: Result<Rule, DraftErrors>

    private static let tile: CGFloat = 36

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            HStack(spacing: Theme.Spacing.m) {
                end(draft.applicationTitle(in: model)) {
                    if draft.appKind == .app, let ref = draft.appRef { AppIconTile(ref: ref, size: Self.tile) }
                    else { SymbolTile(symbol: RulePart.application.symbol, size: Self.tile) }
                }
                action
                end(draft.serverTitle(in: model)) {
                    SymbolTile(symbol: draft.serverKind == .network ? "house.fill" : "globe", size: Self.tile)
                }
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                if let rule = try? built.get() {
                    Text(RuleSentence.make(rule, appGroups: model.appGroups, lifetimePhrase: draft.lifetimePhrase, routeText: model.routeText, serverText: model.serverText))
                        .font(.callout.weight(.medium))
                    Text(model.explanation(for: rule)).font(.caption).foregroundStyle(.secondary)
                } else {
                    Text(tr("Not complete yet")).font(.callout).foregroundStyle(.secondary)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .alertCard()
        .accessibilityElement(children: .combine)
        .accessibilityLabel(tr("Rule summary"))
    }

    private func end<Icon: View>(_ title: String, @ViewBuilder icon: () -> Icon) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            icon()
            Text(title).font(.title3.weight(.semibold)).lineLimit(1).truncationMode(.middle).help(title)
        }
        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
    }

    private var action: some View {
        HStack(spacing: 0) {
            line
            Label(draft.action.title, systemImage: draft.action.symbolName)
                .font(.callout.weight(.semibold)).foregroundStyle(draft.action.color)
                .padding(.horizontal, 10).padding(.vertical, 5)
                .background(draft.action.color.opacity(0.14), in: Capsule())
                .fixedSize()
            line
            Image(systemName: draft.direction == .incoming ? "chevron.left" : "chevron.right")
                .font(.caption.weight(.bold)).foregroundStyle(draft.action.color)
        }
        .frame(width: 170)
    }

    private var line: some View { Capsule().fill(draft.action.color.opacity(0.5)).frame(height: 2) }
}
