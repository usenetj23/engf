import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Saved and recent monitor searches") struct SavedSearchTests {
    @Test func savingNeedsASearchAndANameAndReplacesTheSameName() {
        let m = T.model()
        #expect(!m.saveMonitorSearch(name: "VPN", withPeriod: false))
        m.searchText = "ip:10.0.0.0/8"
        #expect(!m.saveMonitorSearch(name: "  ", withPeriod: false))
        m.monitorRange = .h24
        #expect(m.saveMonitorSearch(name: "VPN", withPeriod: true))
        m.searchText = "ip:10.87.0.0/16"
        #expect(m.saveMonitorSearch(name: "vpn", withPeriod: false))
        #expect(m.savedSearches.map(\.query) == ["ip:10.87.0.0/16"])
        #expect(m.savedSearches.first?.range == nil)
    }

    @Test func applyingASearchSetsItsPeriod() throws {
        let m = T.model()
        m.monitorRange = .h1
        m.searchText = "verdict:deny"
        m.monitorRange = .d7
        m.saveMonitorSearch(name: "Denied this week", withPeriod: true)
        m.monitorRange = .h1
        m.searchText = ""
        let saved = try #require(m.savedSearches.first)
        m.applySavedSearch(saved)
        #expect(m.searchText == "verdict:deny" && m.monitorRange == .d7)
    }

    @Test func onlyChoosingASavedSearchFromTheSuggestionsAppliesWhatItSaved() throws {
        let m = T.model()
        m.searchText = "app:chrome"
        m.monitorFilter.direction = .incoming
        m.saveMonitorSearch(name: "Chrome in", withPeriod: false)
        m.monitorFilter.direction = .outgoing
        m.saveMonitorSearch(name: "Chrome out", withPeriod: false)
        m.monitorFilter = MonitorFilter()
        m.searchText = "app:chrom"; m.searchText = "app:chrome"
        #expect(!m.applySavedSearchChoice())
        #expect(m.monitorFilter == MonitorFilter())
        let chosen = try #require(m.savedSearches.first { $0.name == "Chrome out" })
        m.searchText = AppModel.savedSearchCompletion(chosen)
        #expect(m.applySavedSearchChoice())
        #expect(m.monitorFilter.direction == .outgoing && m.searchText == "app:chrome")
        #expect(!m.applySavedSearchChoice())
    }

    @Test func aSavedSearchWithoutTextIsChosenFromTheSuggestions() throws {
        let m = T.model()
        m.monitorFilter.decision = .denied
        m.saveMonitorSearch(name: "Denied", withPeriod: false)
        m.monitorFilter = MonitorFilter()
        let saved = try #require(m.savedSearches.first)
        m.searchText = AppModel.savedSearchCompletion(saved)
        #expect(!AppModel.savedSearchCompletion(saved).isEmpty)
        #expect(m.applySavedSearchChoice())
        #expect(m.monitorFilter.decision == .denied && m.searchText.isEmpty)
    }

    @Test func filtersAndScopeAreSavedAndAppliedWithoutASearch() throws {
        let m = T.model()
        var filter = MonitorFilter()
        filter.decision = .denied
        filter.conditions = [MonitorCondition(field: .application, op: .equals, text: "Zen"), MonitorCondition()]
        m.monitorFilter = filter
        m.viewScope.country = .init(code: "CA", name: "Canada")
        m.monitorRange = .h24
        #expect(m.canSaveMonitorSearch)
        #expect(m.saveMonitorSearch(name: "Zen denied", withPeriod: true))
        let saved = try #require(m.savedSearches.first)
        #expect(saved.filter?.conditions.count == 1)
        #expect(saved.details.contains("Canada") && saved.details.contains(TrafficRange.h24.title))

        m.monitorFilter = MonitorFilter(); m.viewScope = ViewScope(); m.monitorRange = .h1
        m.applySavedSearch(saved)
        #expect(m.monitorFilter.decision == .denied && m.monitorFilter.conditions.map(\.text) == ["Zen"])
        #expect(m.viewScope.country?.code == "CA" && m.monitorRange == .h24 && m.searchText.isEmpty)
    }

    @Test func savedFiltersSurviveARelaunchAndOldSavesStillRead() throws {
        let defaults = try #require(UserDefaults(suiteName: "engf-saved-\(UUID().uuidString)"))
        let m = T.model()
        m.loadMonitorSearches(from: defaults)
        m.monitorFilter.direction = .incoming
        m.saveMonitorSearch(name: "In", withPeriod: false)
        let again = T.model()
        again.loadMonitorSearches(from: defaults)
        #expect(again.savedSearches.first?.filter?.direction == .incoming)

        defaults.set(Data(#"[{"id":"7D4E3E0A-3A43-4F43-9E25-1A2B3C4D5E6F","name":"Old","query":"app:curl","range":"h24"}]"#.utf8),
                     forKey: AppModel.savedSearchesKey)
        let old = T.model()
        old.loadMonitorSearches(from: defaults)
        let saved = try #require(old.savedSearches.first)
        old.monitorFilter.direction = .outgoing
        old.applySavedSearch(saved)
        #expect(saved.filter == nil && old.monitorFilter.direction == .outgoing && old.searchText == "app:curl")
    }

    @Test func recentSearchesAreUniqueNewestFirstAndCapped() {
        let m = T.model()
        for i in 0..<12 { m.recordRecentSearch("app:a\(i)") }
        m.recordRecentSearch("app:a5 ")
        m.recordRecentSearch("")
        #expect(m.recentSearches.count == AppModel.recentSearchLimit)
        #expect(m.recentSearches.first == "app:a5")
        #expect(m.recentSearches.filter { $0 == "app:a5" }.count == 1)
        m.clearRecentSearches()
        #expect(m.recentSearches.isEmpty)
    }

    @Test func searchesAreKeptInThePreferencesGiven() throws {
        let suite = "engf.tests.savedSearches.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let m = T.model()
        m.loadMonitorSearches(from: defaults)
        m.searchText = "host:github.com"
        m.saveMonitorSearch(name: "GitHub", withPeriod: false)
        m.recordRecentSearch("port:22")
        let again = T.model()
        again.loadMonitorSearches(from: defaults)
        #expect(again.savedSearches.map(\.name) == ["GitHub"])
        #expect(again.recentSearches == ["port:22"])
    }

    @Test func aSearchThatStaysJoinsTheRecentOnes() async throws {
        let m = T.model()
        m.monitorRange = .h24
        let vm = MonitorViewModel()
        vm.clockInterval = .seconds(3600)
        vm.searchDelay = .zero
        vm.recentDelay = .milliseconds(30)
        vm.start(model: m)
        defer { vm.stop() }
        vm.searchChanged("app:sl")
        vm.searchChanged("app:slack")
        for _ in 0..<100 where m.recentSearches.isEmpty { try await Task.sleep(for: .milliseconds(10)) }
        #expect(m.recentSearches == ["app:slack"])
    }
}
