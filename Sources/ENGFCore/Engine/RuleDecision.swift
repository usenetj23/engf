import Foundation

extension RuleEngine {
    static let systemDHCPClientPath = "/usr/libexec/configd"
    private static let dhcpServerPorts: Set<UInt16> = [67, 547]

    static func isSystemDHCP(_ request: ConnectionRequest) -> Bool {
        guard request.transport == .udp, dhcpServerPorts.contains(request.port) else { return false }
        return request.app.signing.kind == .appleSystem && request.app.path == systemDHCPClientPath
    }

    private static let unmatched: [OperatingMode: String] = [
        .alert: "Alert Mode asks you", .silentAllow: "Silent Allow lets it through", .silentDeny: "Silent Deny blocks it",
    ]

    func decideInSwift(_ request: ConnectionRequest, now: Date, excluding: Set<UUID> = [], isOpen: Bool = false) -> Verdict {
        if let verdict = decidedBeforeRules(request, now: now, isOpen: isOpen) { return verdict }
        let failed = failedGuards(request, now: now, excluding: excluding)
        if let first = failed.first {
            let without = decideInSwift(request, now: now, excluding: excluding.union(failed.map(\.rule.id)), isOpen: isOpen)
            return without.action == .deny ? without : Verdict(action: .deny, source: .rule(first.rule.id), reason: first.reason)
        }
        if let stopped = stoppedByKillSwitch(request, now: now, excluding: excluding) { return stopped }
        guard let winner = winner(for: request, now: now, excluding: excluding) else { return verdictWithoutRule(request, now: now) }
        return verdict(of: winner)
    }

    private func decidedBeforeRules(_ request: ConnectionRequest, now: Date, isOpen: Bool) -> Verdict? {
        let settings = configuration
        if !settings.filterEnabled {
            return Verdict(action: .allow, source: .filterDisabled, reason: "Filter is off, connection not evaluated")
        }
        if Self.isSystemDHCP(request) {
            return Verdict(action: .allow, source: .systemEssential, reason: "Network address setup by macOS, always allowed")
        }
        if !settings.lockdown, let pause = settings.pause, pause.isActive(at: now) {
            let end = pause.until.map { "until " + $0.formatted(date: .omitted, time: .shortened) } ?? "until the Mac restarts"
            return Verdict(action: .allow, source: .paused, reason: "Protection is paused \(end), so every connection is allowed")
        }
        return isOpen ? nil : heldForCall(request) ?? heldForDataLimit(request, now: now)
    }

    private func verdict(of winner: Contender) -> Verdict {
        let appGroups = configuration.appGroups
        switch winner.source {
        case .entry(let hit):
            let list = blocklistNames[hit.listID] ?? "blocklist"
            return Verdict(action: .deny, source: .blocklist(id: hit.listID, entry: hit.entry), reason: "Blocked by blocklist “\(list)” (matches \(hit.entry))")
        case .rule(let rule) where configuration.lockdown && rule.action != .allow:
            let title = rule.title(appGroups: appGroups)
            return Verdict(action: .deny, source: .lockdown,
                           reason: "Lockdown is on: only Allow rules pass (“\(title)” would have \(Self.done(rule.action)) it)")
        case .rule(let rule):
            return Verdict(action: rule.action, source: .rule(rule.id), reason: Self.reason(for: rule, appGroups: appGroups))
        }
    }

    private func verdictWithoutRule(_ request: ConnectionRequest, now: Date) -> Verdict {
        let settings = configuration
        let changed = hasChangedProgramRule(request, now: now) ? "The program changed since its rule was made. " : ""
        let local = isLocal(request)
        if request.direction == .incoming {
            if local, settings.profile?.trustsLocalNetwork ?? settings.allowIncomingFromLocalNetwork {
                return Verdict(action: .allow, source: .localNetworkIncoming,
                               reason: "No rule matched: incoming connections from the local network are allowed")
            }
            if settings.lockdown {
                return Verdict(action: .deny, source: .lockdown, reason: "Lockdown is on: incoming connections need an explicit Allow rule")
            }
            let action = settings.profile?.incomingDefault.action ?? .allow
            let word = action == .allow ? "allowed" : "denied"
            return Verdict(action: action, source: .incomingDefault, reason: changed + "No rule matched: incoming connections are \(word) by default")
        }
        if settings.lockdown {
            return local ? Verdict(action: .allow, source: .lockdown, reason: "Lockdown is on: the local network stays reachable")
                : Verdict(action: .deny, source: .lockdown, reason: changed + "Lockdown is on: only connections with an Allow rule go through")
        }
        let mode = settings.mode
        return Verdict(action: mode.defaultAction, source: .modeDefault(mode), reason: changed + "No rule matched: " + (Self.unmatched[mode] ?? ""))
    }

    private func hasChangedProgramRule(_ request: ConnectionRequest, now: Date) -> Bool {
        pinnedPathRules.contains { rule in
            guard case .app(let ref) = rule.condition.app, ref.isChangedProgram(request.app), isInForce(rule, at: now) else { return false }
            var anyBuild = ref
            anyBuild.pinnedHash = nil
            var unpinned = rule.condition
            unpinned.app = .app(anyBuild)
            return matches(unpinned, request, action: current(rule, at: now).action)
        }
    }


    private func winner(for request: ConnectionRequest, now: Date, excluding: Set<UUID>) -> Contender? {
        let rules = applicable(for: request, now: now, excluding: excluding).filter { $0.action != .pass }
        let contenders = rules.map { Contender(rule: $0, specificity: specificity(of: $0, for: request), inherited: isInherited($0, by: request)) }
        guard let positions else {
            let entry = blocklistHit(for: request, now: now).map(Contender.init(entry:))
            return (contenders + [entry].compactMap { $0 }).reduce(nil) { best, next in
                guard let best else { return next }
                return next.beats(best) ? next : best
            }
        }
        let place = { (id: UUID) in positions[id] ?? .max }
        let entry = blocklistHit(for: request, now: now, rank: { place($0.listID) }).map(Contender.init(entry:))
        return (contenders + [entry].compactMap { $0 }).reduce(nil) { (best: Contender?, next: Contender) in
            guard let best else { return next }
            if next.isManaged != best.isManaged { return next.isManaged ? next : best }
            let (mine, theirs) = (place(next.id), place(best.id))
            return mine < theirs || (mine == theirs && next.beats(best)) ? next : best
        }
    }

    struct Contender {
        enum Source { case rule(Rule), entry(BlocklistIndex.Hit) }

        let source: Source
        let specificity: Specificity
        var inherited = false

        init(rule: Rule, specificity: Specificity, inherited: Bool) {
            (source, self.specificity, self.inherited) = (.rule(rule), specificity, inherited)
        }

        init(entry: BlocklistIndex.Hit) { (source, specificity) = (.entry(entry), entry.specificity) }

        private var rule: Rule? { if case .rule(let rule) = source { rule } else { nil } }

        var isManaged: Bool { rule?.isManaged == true }

        var id: UUID {
            switch source { case .rule(let rule): rule.id; case .entry(let hit): hit.listID }
        }

        func beats(_ other: Contender) -> Bool {
            let (mine, theirs) = (rule, other.rule)
            let managed = (mine?.isManaged == true, theirs?.isManaged == true)
            if managed.0 != managed.1 { return managed.0 }
            let priority = (mine?.isPriority == true, theirs?.isPriority == true)
            if priority.0 != priority.1 { return priority.0 }
            if specificity != other.specificity { return specificity > other.specificity }
            if (mine == nil) != (theirs == nil) { return mine != nil }
            if inherited != other.inherited { return other.inherited }
            let strictness = (mine?.action.strictness ?? RuleAction.deny.strictness, theirs?.action.strictness ?? RuleAction.deny.strictness)
            if strictness.0 != strictness.1 { return strictness.0 > strictness.1 }
            let created = (mine?.createdAt ?? .distantPast, theirs?.createdAt ?? .distantPast)
            if created.0 != created.1 { return created.0 > created.1 }
            return (mine?.id.uuidString ?? "") > (theirs?.id.uuidString ?? "")
        }
    }
}
