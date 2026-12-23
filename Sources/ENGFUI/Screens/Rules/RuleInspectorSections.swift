import ENGFCore
import SwiftUI

struct RuleInspectorApplication: View {
    @Environment(AppModel.self) private var model
    let rule: Rule

    private var app: AppMatcher { rule.condition.app }

    private var programAtPath: String? {
        guard case .app(let ref) = app, ref.identifyBy == .path else { return nil }
        if ref.path.map(VersionedPath.isPattern) == true { return ref.teamID == nil ? "Any version at this path" : "Any version at this path, signed by the same developer" }
        return ref.pinnedHash != nil ? "Only the build seen when the rule was made" : "Any program at this path"
    }

    var body: some View {
        Section("Application") {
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
                LabeledContent("Program", value: programAtPath)
            }
            if rule.coversHelpers == true { LabeledContent("Helpers", value: "Included") }
            if case .app(let ref) = rule.condition.app {
                TextField("Note", text: Binding(get: { model.note(for: ref) }, set: { model.setNote($0, for: ref) }), axis: .vertical)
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
        guard case .group(let id) = condition.server else { return condition.server.kindTitle + ": " + condition.server.phrase }
        guard let found = model.hostGroups.first(where: { $0.id == id }) else { return condition.server.kindTitle + ": Missing host group" }
        return found.kind.title + ": " + found.name
    }

    var body: some View {
        Section("Connection") {
            LabeledContent("Server") {
                Text(serverLine)
                    .font(.callout)
                    .textSelection(.enabled)
            }
            LabeledContent("Port and protocol", value: model.portText(rule.condition))
            LabeledContent("Direction", value: condition.direction.accessibilityTitle)
            LabeledContent("Interface", value: condition.interface.displayTitle)
            if let exit = rule.exitCountry {
                LabeledContent("Exit country", value: exit.countries.map { CountryCatalog.name(of: $0) }.joined(separator: ", "))
                LabeledContent("Exit country unknown", value: exit.whenUnknown.title)
            }
            if let vpn = rule.vpn { LabeledContent("VPN", value: vpn == .required ? "Only through VPN" : "Allowed without VPN") }
            if rule.condition.geo != .any {
                LabeledContent(rule.condition.geo.isExclusion ? "Every country except" : "Countries") {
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
