import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Blocklist status and DNS answer in the app")
struct BlocklistModeModelTests {
    private final class Sent: @unchecked Sendable { var values: [DNSProxySettings?] = [] }

    private func list(_ name: String, _ domains: [String], order: Int) -> Blocklist {
        var list = Blocklist(name: name, source: .imported(path: "/tmp/\(name)"), entries: domains.compactMap { BlocklistEntry("*." + $0) })
        list.sortOrder = order
        return list
    }

    @Test func eachListGoesToDNSWithItsOwnAnswer() throws {
        let m = AppModel(store: try Store(location: .memory))
        let sent = Sent()
        m.onDNSProxyChanged = { sent.values.append($0) }
        m.dnsResolverPort = 0
        m.blocklists = [list("Plain", ["ads.example"], order: 0), list("Quiet", ["quiet.example"], order: 1),
                        list("Trial", ["trial.example"], order: 2)]
        m.updateSettings(by: .user) { $0.dnsProtectionEnabled = true; $0.dnsSinkholeBlocklists = true }
        #expect(sent.values.last??.blockedSuffixes.sorted() == ["ads.example", "quiet.example", "trial.example"])
        #expect(sent.values.last??.listGroups == nil, "default answers travel as before")

        m.setBlocklistDNSAnswer(m.blocklists[1].id, .noData)
        m.setBlocklistStatus(m.blocklists[2].id, .reportOnly)
        let settings = try #require(sent.values.last ?? nil)
        #expect(settings.blockedSuffixes == ["ads.example"])
        #expect(settings.listGroups == [DNSListGroup(list: "Quiet", answer: .noData, suffixes: ["quiet.example"]),
                                        DNSListGroup(list: "Trial", answer: .reportOnly, suffixes: ["trial.example"])])
        #expect(m.blocklists[2].status == .reportOnly && m.blocklists[2].dnsAnswer == nil)
    }

    @Test func anAllowRuleKeepsAListNameResolvable() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.groups = [RuleGroup(name: "My Rules")]
        m.blocklists = [list("Quiet", ["quiet.example", "other.example"], order: 0)]
        m.blocklists[0].dnsAnswer = .nxdomain
        m.addRule(Rule(action: .allow, condition: RuleCondition(server: .host("img.quiet.example")), groupID: m.groups[0].id))
        #expect(m.sinkholeListGroups() == [DNSListGroup(list: "Quiet", answer: .nxdomain, suffixes: ["other.example"])])
    }

    @Test func lockedSettingsRefuseWhatLowersProtection() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.blocklists = [list("Plain", ["ads.example"], order: 0)]
        let id = m.blocklists[0].id
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        m.setBlocklistStatus(id, .reportOnly)
        #expect(m.blocklists[0].status == .on)
        m.setBlocklistDNSAnswer(id, .reportOnly)
        #expect(m.blocklists[0].dnsAnswer == nil)
        m.setBlocklistDNSAnswer(id, .noData)
        #expect(m.blocklists[0].dnsAnswer == .noData, "another way of refusing the name is not lower protection")
        m.unlockSettings()
        m.setBlocklistStatus(id, .reportOnly)
        #expect(m.blocklists[0].status == .reportOnly)
        m.lockSettings()
        m.setBlocklistStatus(id, .on)
        #expect(m.blocklists[0].status == .on, "turning a list on raises protection and is always allowed")
    }

    @Test func lockedSettingsKeepAListForEveryAppAndOn() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.blocklists = [list("Plain", ["ads.example"], order: 0)]
        let id = m.blocklists[0].id
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        m.setBlocklistScope(id, .browsersOnly)
        #expect(m.blocklists[0].scope == .allApps)
        m.toggleBlocklist(id, by: .user)
        #expect(m.blocklists[0].status == .on)
        m.setBlocklistMachine(id, "another-mac")
        #expect(m.blocklists[0].machineID == nil)
        m.unlockSettings()
        m.setBlocklistScope(id, .browsersOnly)
        m.setBlocklistMachine(id, "another-mac")
        m.toggleBlocklist(id, by: .user)
        #expect(m.blocklists[0].scope == .browsersOnly && m.blocklists[0].machineID == "another-mac" && m.blocklists[0].status == .off)
        m.lockSettings()
        m.setBlocklistScope(id, .allApps)
        m.setBlocklistMachine(id, nil)
        m.toggleBlocklist(id, by: .user)
        #expect(m.blocklists[0].scope == .allApps && m.blocklists[0].machineID == nil && m.blocklists[0].status == .on,
                "what raises protection is always allowed")
    }

    @Test func lockedSettingsKeepAListInItsProfileAndInPlace() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.profiles = [Profile(name: "Home")]
        let profile = m.profiles[0].id
        m.blocklists = [list("Plain", ["ads.example"], order: 0)]
        let id = m.blocklists[0].id
        m.setBlocklist(id, enabled: true, in: profile)
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        m.setBlocklist(id, enabled: false, in: profile)
        #expect(m.profiles[0].enabledBlocklistIDs.contains(id))
        m.removeBlocklist(id)
        #expect(m.blocklists.count == 1)
        m.unlockSettings()
        m.setBlocklist(id, enabled: false, in: profile)
        #expect(!m.profiles[0].enabledBlocklistIDs.contains(id))
        m.lockSettings()
        m.setBlocklist(id, enabled: true, in: profile)
        #expect(m.profiles[0].enabledBlocklistIDs.contains(id), "adding a list to a profile is always allowed")
        m.toggleBlocklist(id)
        m.removeBlocklist(id)
        #expect(m.blocklists.isEmpty, "a list that is off can go while locked")
    }

    @Test func theSwitchTurnsAReportOnlyListOnAndOff() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.blocklists = [list("Plain", ["ads.example"], order: 0)]
        let id = m.blocklists[0].id
        m.setBlocklistStatus(id, .reportOnly)
        m.toggleBlocklist(id)
        #expect(m.blocklists[0].status == .on)
        m.toggleBlocklist(id)
        #expect(m.blocklists[0].status == .off)
    }

    @Test func aListForAnotherMacReportsNothing() throws {
        let m = AppModel(store: try Store(location: .memory))
        var other = list("Trial", ["trial.example"], order: 0)
        other.status = .reportOnly
        other.machineID = "another-mac"
        m.blocklists = [other]
        #expect(m.enforcedBlocklists.first?.status == .off)
    }
}
