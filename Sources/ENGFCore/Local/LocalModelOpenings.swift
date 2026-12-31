import Foundation

extension LocalModelLimit {
    public struct Opening: Sendable {
        var isManaged = false, isPriority = false
        var place = UInt32.max
        var specificity: UInt8 = 0
        var namesHelper = false
    }

    public struct Holder: Sendable {
        var isPriority = false
        var place: UInt32?

        public init() {}

        public init(_ rule: Rule, in configuration: RuleEngine.Configuration) {
            isPriority = rule.isPriority
            place = configuration.order.map { order in order.firstIndex(of: rule.id).map(UInt32.init) ?? .max }
        }
    }

    public static func openings(for model: LocalModel, programs: [AppIdentity], past holder: Rule, in configuration: RuleEngine.Configuration,
                                profiles: [Profile], now: Date) -> [(rule: Rule, opening: Opening)] {
        let scope = Scope(model: model, programs: programs, configuration: configuration)
        let profiles = profiles + [configuration.profile].compactMap(\.self)
        let groups = Set(configuration.groups.filter { group in
            group.isEnabled && (group.id == ManagedSettings.groupID || profiles.isEmpty || profiles.contains { $0.enabledGroupIDs.contains(group.id) })
        }.map(\.id))
        let places = Dictionary((configuration.order ?? []).enumerated().map { ($1, UInt32($0)) }, uniquingKeysWith: { first, _ in first })
        let own = holder.condition.specificity
        return configuration.rules.compactMap { rule in
            guard rule.isManaged || rule.isPriority || configuration.order != nil, rule.isEnabled, rule.id != holder.id, groups.contains(rule.groupID),
                  [rule.action, rule.scheduledAction].contains(where: { $0 == .allow || $0 == .ask }), !rule.lifetime.isExpired(at: now),
                  rule.condition.direction != .incoming, scope.leavesTheMac(rule.condition), let concern = scope.concern(of: rule) else { return nil }
            let theirs = rule.condition.specificity
            return (rule, Opening(isManaged: rule.isManaged, isPriority: rule.isPriority, place: places[rule.id] ?? .max,
                                  specificity: theirs < own ? 0 : theirs == own ? 1 : 2, namesHelper: concern == .helper))
        }
    }

    private struct Scope {
        enum Concern { case model, helper }

        let model: LocalModel
        let own: [AppIdentity], others: [AppIdentity]
        let configuration: RuleEngine.Configuration

        init(model: LocalModel, programs: [AppIdentity], configuration: RuleEngine.Configuration) {
            (self.model, self.configuration) = (model, configuration)
            own = [model.app].compactMap(\.self)
            others = programs.filter { $0.path != model.app?.path }
        }

        func concern(of rule: Rule) -> Concern? {
            let condition = rule.condition
            if let via = condition.via {
                if names(via, own) || names(via, others) { return model.reach == .itself ? nil : .helper }
                if model.reach == .started, condition.viaAnyDepth != true { return nil }
            }
            let isOfAnotherScript = condition.script.map { $0.path != model.script } ?? false
            switch condition.app {
            case .any: return isOfAnotherScript ? nil : .model
            case .appleServices: return (own + others).contains(where: AppleServices.contains) ? .model : nil
            case .developer(let developer): return (own + others).contains { $0.signing.teamID == developer.teamID } ? .model : nil
            case .app(let ref): return concern(of: [ref], rule, isOfAnotherScript)
            case .group(let id): return concern(of: configuration.appGroups.first { $0.id == id }?.members ?? [], rule, isOfAnotherScript)
            case .tag(let tag): return concern(of: configuration.appGroups.filter { $0.tags.contains(tag) }.flatMap(\.members), rule, isOfAnotherScript)
            }
        }

        private func concern(of refs: [AppRef], _ rule: Rule, _ isOfAnotherScript: Bool) -> Concern? {
            if !isOfAnotherScript, refs.contains(where: { names($0, own) }) { return .model }
            if model.reach != .itself, refs.contains(where: { names($0, others) || isInside($0) || isTool($0) }) { return .helper }
            return rule.coversHelpers == true && !(model.reach == .itself && isOfAnotherScript) ? .model : nil
        }

        private func names(_ ref: AppRef, _ apps: [AppIdentity]) -> Bool {
            apps.contains { app in
                switch ref.identifyBy {
                case .signature: ref.bundleID != nil && [app.bundleID, app.helperBundleID, app.containerBundleID].contains(ref.bundleID)
                case .path: ref.path != nil && (ref.path == app.path || ref.path == VersionedPath.pattern(for: app.path))
                }
            }
        }

        private func isInside(_ ref: AppRef) -> Bool {
            guard let path = ref.path, model.place.hasSuffix(".app") else { return false }
            return path.hasPrefix(model.place + "/")
        }

        private func isTool(_ ref: AppRef) -> Bool { ref.path.map { !$0.contains(".app/") && !$0.hasSuffix(".app") } ?? (ref.bundleID != nil) }

        func leavesTheMac(_ condition: RuleCondition) -> Bool {
            if condition.interface == .kind(.loopback) || condition.interface == .named("lo0") { return false }
            if case .group(let id) = condition.port, configuration.portGroups.first(where: { $0.id == id })?.entries.contains(where: { !PortGroup.items(for: $0).isEmpty }) != true { return false }
            guard case .group(let id) = condition.server else { return Self.leavesTheMac(condition.server) }
            return configuration.hostGroups.first { $0.id == id }?.entries.contains { HostGroup.matchers(for: $0).contains(where: Self.leavesTheMac) } == true
        }

        private static func leavesTheMac(_ server: ServerMatcher) -> Bool {
            switch server {
            case .unsupported: false
            case .host(let name), .domain(let name): DomainName.normalize(name) != "localhost" && IPAddress(name)?.isLoopback != true
            case .cidr(let range): !(range.network.isLoopback && (range.isSingleAddress || (range.network.bitWidth == 32 && range.prefixLength >= 8)))
            case .any, .group, .network, .regex: true
            }
        }
    }
}
