import ENGFCore
import SwiftUI

struct RuleInspectorApplication: View {
    @Environment(AppModel.self) private var model
    let rule: Rule

    private var app: AppMatcher { rule.condition.app }

    private var programAtPath: String? {
        guard case .app(let ref) = app, ref.identifyBy == .path else { return nil }
        if ref.path.map(VersionedPath.isPattern) == true { return ref.teamID == nil ? tr("Any version at this path") : tr("Any version at this path, signed by the same developer") }
        return ref.pinnedHash != nil ? tr("Only the build seen when the rule was made") : tr("Any program at this path")
    }

    var body: some View {
        Section(tr("Application")) {
            HStack(spacing: Theme.Spacing.m) {
                icon
                VStack(alignment: .leading, spacing: Theme.Spacing.line) {
                    Text(RuleText.appName(app, appGroups: model.appGroups))
                        .fontWeight(.semibold)
                    Text(RuleText.identity(app, appGroups: model.appGroups))
                        .font(.caption).foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            if let programAtPath {
                LabeledContent(tr("Program"), value: programAtPath)
            }
            if rule.coversHelpers == true { LabeledContent(tr("Helpers"), value: tr("Included")) }
            if case .app(let ref) = rule.condition.app {
                TextField(tr("Note"), text: Binding(get: { model.note(for: ref) }, set: { model.setNote($0, for: ref) }), axis: .vertical)
            }
        }
    }

    @ViewBuilder
    private var icon: some View {
        if case .app(let ref) = app {
            AppIconTile(ref: ref, size: 32)
        } else {
            let (symbol, style): (String, AnyShapeStyle) = switch app {
            case .appleServices: ("lock.shield.fill", AnyShapeStyle(Theme.accent))
            case .developer: ("signature", AnyShapeStyle(HierarchicalShapeStyle.secondary))
            case .group, .tag: ("square.stack.3d.up", AnyShapeStyle(HierarchicalShapeStyle.secondary))
            case .any, .app: ("app.dashed", AnyShapeStyle(HierarchicalShapeStyle.secondary))
            }
            Image(systemName: symbol)
                .font(.title2)
                .frame(width: 32, height: 32)
                .foregroundStyle(style)
                .accessibilityHidden(true)
        }
    }
}

struct RuleInspectorConnection: View {
    @Environment(AppModel.self) private var model
    let rule: Rule

    private var condition: RuleCondition { rule.condition }

    private var serverLine: String {
        guard case .group(let id) = condition.server else {
            let name = model.objectsByServer()[condition.server].map { " (\($0.name))" } ?? ""
            return shown(condition.server.kindTitle) + ": " + shown(condition.server.phrase) + name
        }
        guard let found = model.hostGroups.first(where: { $0.id == id }) else { return shown(condition.server.kindTitle) + ": " + tr("Missing host group") }
        return found.kind.title + ": " + found.name
    }

    var body: some View {
        Section(tr("Connection")) {
            LabeledContent(tr("Server")) {
                Text(serverLine)
                    .font(.callout)
                    .textSelection(.enabled)
            }
            .contextMenu { NetworkObjectItems(entries: [AppModel.objectEntry(for: condition.server)].compactMap { $0 }) }
            LabeledContent(tr("Port and protocol"), value: model.portText(rule.condition))
            LabeledContent(tr("Direction"), value: condition.direction.accessibilityTitle)
            LabeledContent(tr("Interface"), value: condition.interface.displayTitle)
            if let exit = rule.exitCountry {
                LabeledContent(tr("Exit country"), value: exit.countries.map { CountryCatalog.name(of: $0) }.joined(separator: ", "))
                LabeledContent(tr("Exit country unknown"), value: exit.whenUnknown.title)
            }
            if let vpn = rule.vpn { LabeledContent(tr("VPN"), value: vpn == .required ? tr("Only through VPN") : tr("Allowed without VPN")) }
            if rule.condition.geo != .any {
                LabeledContent(rule.condition.geo.isExclusion ? tr("Every country except") : tr("Countries")) {
                    VStack(alignment: .trailing, spacing: Theme.Spacing.xxs) {
                        ForEach(rule.condition.geo.codes, id: \.self) { code in
                            HStack(spacing: Theme.Spacing.xs) {
                                CountryFlagImage(code: code, width: 16)
                                Text(CountryCatalog.name(of: code))
                            }
                        }
                    }
                }
            }
        }
    }
}
