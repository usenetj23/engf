import Foundation
import ENGFCore

nonisolated struct AlertOption<Value: Hashable>: Hashable {
    let value: Value
    let label: String
}

nonisolated enum AlertChoices {
    static func serverScopes(for alert: PendingAlert, hostGroups: [HostGroup] = []) -> [AlertDecision.ServerScope] {
        let endpoint = alert.endpoint
        if let host = endpoint.host, IPAddress(host) == nil { return nameScopes(of: host) }
        if endpoint.host == nil, endpoint.isAddressUnknown { return [.any] }
        return addressScopes(of: endpoint, hostGroups: hostGroups)
    }

    private static func nameScopes(of host: String) -> [AlertDecision.ServerScope] {
        let base = DomainName.baseDomain(of: host), parents = DomainName.parents(of: host).filter { $0 != base }
        let inside = parents.filter { DomainName.matches(host: $0, domain: base) }, beyond = parents.filter { !inside.contains($0) }
        return [.host] + inside.map { .within($0) } + [.domain] + beyond.map { .within($0) } + [.any]
    }

    private static func addressScopes(of endpoint: Endpoint, hostGroups: [HostGroup]) -> [AlertDecision.ServerScope] {
        guard !endpoint.isAddressUnknown, let address = IPAddress(endpoint.ip) else { return [.host, .any] }
        let subnet: [AlertDecision.ServerScope] = endpoint.subnet == nil ? [] : [.subnet]
        let groups = hostGroups
            .filter { group in group.kind != .host && group.kind != .application && group.containsAddress(address) }
            .map { AlertDecision.ServerScope.group($0.id) }
        let local: [AlertDecision.ServerScope] = address.isLocalNetwork && !address.isLoopback ? [.localNetwork] : []
        return [.host] + subnet + groups + local + [.any]
    }

    static func initialRemember(for alert: PendingAlert, preferred: AlertDecision.Remember) -> AlertDecision.Remember {
        let namesNoServer = alert.endpoint.host == nil && alert.endpoint.isAddressUnknown
        return namesNoServer ? .once : preferred
    }

    static func initialServerScope(among scopes: [AlertDecision.ServerScope], preferred: AlertDecision.ServerScope) -> AlertDecision.ServerScope {
        scopes.contains(preferred) ? preferred : scopes.first ?? .any
    }

    static func initialServerScope(for alert: PendingAlert, among scopes: [AlertDecision.ServerScope],
                                   preferred: AlertDecision.ServerScope) -> AlertDecision.ServerScope {
        let isBonjourReply = alert.direction == .incoming && alert.endpoint.servicePort(.incoming) == bonjourPort
            && alert.endpoint.transport.wireProtocol == .udp
        return isBonjourReply && preferred != .any && scopes.contains(.localNetwork) ? .localNetwork
            : initialServerScope(among: scopes, preferred: preferred)
    }

    private static let bonjourPort: UInt16 = 5353

    static func serverOptions(for alert: PendingAlert, hostGroups: [HostGroup]) -> [AlertOption<AlertDecision.ServerScope>] {
        let endpoint = alert.endpoint
        let shown = endpoint.displayHost
        let base = endpoint.host.map(DomainName.baseDomain(of:))
        let hostIsBase = base != nil && base == endpoint.host
        return serverScopes(for: alert, hostGroups: hostGroups).map { scope in
            let label: String
            switch scope {
            case .host: label = hostIsBase ? tr("Only \(shown)") : shown
            case .domain: label = hostIsBase ? tr("\(shown) and subdomains") : base ?? shown
            case .any: label = tr("Any server")
            case .within(let domain): label = base.map { DomainName.matches(host: domain, domain: $0) } == true ? domain : tr("Shared: \(domain)")
            case .subnet: label = endpoint.subnet?.description ?? tr("This subnet")
            case .localNetwork: label = tr("Local network")
            case .group(let id): label = hostGroups.first(where: { $0.id == id })?.name ?? tr("Host group")
            }
            return AlertOption(value: scope, label: label)
        }
    }

    static func portOptions(for alert: PendingAlert) -> [AlertOption<AlertDecision.PortScope>] {
        let port = alert.endpoint.servicePort(alert.direction)
        let this = port == 0 ? alert.endpoint.transport.title : String(port)
        return [AlertOption(value: .one, label: this), AlertOption(value: .any, label: tr("Any"))]
    }

    static func rememberOptions(isSuggestion: Bool) -> [AlertOption<AlertDecision.Remember>] {
        AlertDecision.Remember.allCases
            .filter { !(isSuggestion && $0 == .once) }
            .map { AlertOption(value: $0, label: $0.title) }
    }

    static func neighbour<Value: Equatable>(of value: Value, in values: [Value], offset: Int) -> Value {
        guard let position = values.firstIndex(of: value) else { return values.first ?? value }
        let last = values.count - 1
        return values[Swift.min(last, Swift.max(0, position + offset))]
    }

    static func applicationsSummary(of alerts: [PendingAlert]) -> String {
        var seen = Set<String>()
        let names = alerts.compactMap { seen.insert($0.app.id).inserted ? $0.app.name : nil }
        let named = names.prefix(2).joined(separator: ", ")
        return names.count > 2 ? tr("\(named) and \(names.count - 2) more") : named
    }

    static func waitingLabel(seconds: Int) -> String? {
        switch seconds {
        case ..<5: nil
        case ..<60: tr("\(seconds) sec ago")
        default: tr("\(seconds / 60) min ago")
        }
    }

    static func applicationTitle(of alert: PendingAlert, responsible: AppIdentity?) -> String {
        guard let responsible else { return alert.app.name }
        return tr("\(responsible.name) via \(alert.app.helperName ?? alert.app.name)")
    }
}

nonisolated struct AlertAnswerDraft: Equatable {
    var serverScope: AlertDecision.ServerScope
    var portScope: AlertDecision.PortScope = .one
    var remember: AlertDecision.Remember
    var notes = ""
    var limitToScript = true
    var limitToStarter = false
    var limitToProfile = false

    func decision(_ action: RuleAction, for alert: PendingAlert, starter: AppIdentity?) -> AlertDecision {
        var result = shared(action)
        result.notes = notes.isEmpty ? nil : notes
        result.script = limitToScript ? alert.app.script : nil
        result.starter = limitToStarter ? starter?.ref() : nil
        return result
    }

    func decision(_ action: RuleAction, forOther other: PendingAlert) -> AlertDecision {
        var result = shared(action)
        result.script = limitToScript ? other.app.script : nil
        return result
    }

    func decisionForAll(_ action: RuleAction) -> AlertDecision { shared(action) }

    private func shared(_ action: RuleAction) -> AlertDecision {
        var result = AlertDecision(action: action, serverScope: serverScope, portScope: portScope, remember: remember)
        if limitToProfile { result.onlyThisProfile = true }
        return result
    }
}

nonisolated enum AlertFooterMode: Equatable {
    case answer
    case confirmAll(RuleAction)
    case confirmQuit(force: Bool, pid: Int32)
    case confirmDenyAndQuit
}

nonisolated struct AlertFooterState: Equatable {
    var confirmingAll: RuleAction?
    var confirmingQuit: Bool?
    var confirmingDenyAndQuit = false

    func mode(pid: Int32?) -> AlertFooterMode {
        if let force = confirmingQuit, let pid { return .confirmQuit(force: force, pid: pid) }
        if confirmingDenyAndQuit, pid != nil { return .confirmDenyAndQuit }
        if let action = confirmingAll { return .confirmAll(action) }
        return .answer
    }
}
