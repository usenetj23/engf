import Foundation
import ENGFCore

extension AppModel {
    @discardableResult
    func createAgentProfile(name: String, agents: [AppRef], servers: [ServerMatcher], activate: Bool,
                            template: ProfileTemplate = .aiAgent) -> Profile? {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { fail(tr("Can’t create the profile"), tr("Give the profile a name.")); return nil }
        guard !agents.isEmpty else { fail(tr("Can’t create the profile"), tr("Choose at least one program.")); return nil }
        let made = AgentProfile.rules(agents: agents, servers: servers, groupID: UUID(), createdAt: clock(), notes: template.notes)
        if let issue = made.lazy.compactMap({ self.validate($0).first }).first { fail(tr("Can’t create the profile"), issue); return nil }

        let kind = Localization.inEnglish { template.title }
        let group = RuleGroup(name: "\(kind): \(trimmed)", color: template == .aiAgent ? .purple : .orange, sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
        let profile = changeRulesTogether {
            groups.append(group)
            persist(.groups([group]))
            var profile = addProfile(name: uniqueProfileName(trimmed))
            profile.symbolName = template.symbolName
            profile.enabledGroupIDs.insert(group.id)
            updateProfile(profile)
            for rule in AgentProfile.rules(agents: agents, servers: servers, groupID: group.id, createdAt: clock(), notes: template.notes) {
                addRule(rule)
            }
            return profile
        }
        if activate { switchProfile(profile.id) }
        selectedProfileID = profile.id
        return profile
    }

    private func uniqueProfileName(_ base: String) -> String {
        let existing = Set(profiles.map(\.name))
        var name = base
        var n = 2
        while existing.contains(name) { name = "\(base) \(n)"; n += 1 }
        return name
    }

    func observedDomains(of agents: [AppRef], days: Int) async -> [ObservedDomain] { await observedServers(of: agents, days: days).domains }

    func observedServers(of agents: [AppRef], days: Int) async -> (domains: [ObservedDomain], addresses: Int, isCut: Bool) {
        guard !agents.isEmpty else { return ([], 0, false) }
        let range = TimeInterval(max(days, 1)) * 86_400
        var entries: [LogEntry] = []
        var offset = 0
        while offset < 50_000, let page = try? await logEntries(LogQuery(), range: range, limit: 1000, offset: offset), !page.isEmpty {
            entries += page
            offset += page.count
            if page.count < 1000 { break }
        }
        let unnamed = entries.filter { entry in
            entry.direction == .outgoing && entry.action == .allow && (entry.host.isEmpty || IPAddress(entry.host) != nil)
                && IPAddress(entry.ip)?.isLoopback != true && agents.contains { AgentProfile.isEntry(entry, of: $0) }
        }
        return (AgentProfile.observed(entries, agents: agents), Set(unnamed.map(\.ip)).count, offset >= 50_000)
    }
}
