import Foundation
import ENGFCore

extension AppModel {
    @discardableResult
    func createAgentProfile(name: String, agents: [AppRef], servers: [ServerMatcher], activate: Bool) -> Profile? {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { fail("Can’t create the profile", "Give the profile a name."); return nil }
        guard !agents.isEmpty else { fail("Can’t create the profile", "Choose at least one program."); return nil }
        let made = AgentProfile.rules(agents: agents, servers: servers, groupID: UUID(), createdAt: clock())
        if let issue = made.lazy.compactMap({ self.validate($0).first }).first { fail("Can’t create the profile", issue); return nil }

        let group = RuleGroup(name: "AI Agent: \(trimmed)", color: .purple, sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
        groups.append(group)
        persist(.groups([group]))
        var profile = addProfile(name: uniqueProfileName(trimmed))
        profile.symbolName = "terminal"
        profile.enabledGroupIDs.insert(group.id)
        updateProfile(profile)
        for rule in AgentProfile.rules(agents: agents, servers: servers, groupID: group.id, createdAt: clock()) { addRule(rule) }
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

    func observedDomains(of agents: [AppRef], days: Int) async -> [ObservedDomain] {
        guard !agents.isEmpty else { return [] }
        let range = TimeInterval(max(days, 1)) * 86_400
        var entries: [LogEntry] = []
        var offset = 0
        while offset < 50_000, let page = try? await logEntries(LogQuery(), range: range, limit: 1000, offset: offset), !page.isEmpty {
            entries += page
            offset += page.count
            if page.count < 1000 { break }
        }
        return AgentProfile.observed(entries, agents: agents)
    }
}
