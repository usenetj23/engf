import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Filter everything (ViewScope)") struct ViewScopeTests {
    private static func scope(app: AppIdentity? = nil, country: (String, String)? = nil, period: TrafficRange? = nil) -> ViewScope {
        ViewScope(app: app.map { ViewScope.App(id: $0.id, name: $0.name) },
                  country: country.map { ViewScope.Country(code: $0.0, name: $0.1) }, period: period)
    }


    @Test func nothingChosenMatchesEverything() {
        let scope = ViewScope()
        #expect(!scope.isActive && scope.summary.isEmpty)
        #expect(scope.matches(T.flow(T.slack, host: "a.example", ip: "203.0.113.1", ago: 90_000)))
        #expect(scope.filter([T.flow(T.slack, host: "a.example", ip: "203.0.113.1")]).count == 1)
    }

    @Test func anApplicationMatchesItsOwnConnectionsOnly() {
        let scope = Self.scope(app: T.slack)
        #expect(scope.matches(T.flow(T.slack, host: "a.example", ip: "203.0.113.1")))
        #expect(!scope.matches(T.flow(T.browser, host: "a.example", ip: "203.0.113.1")))
    }

    @Test func aCountryMatchesByCodeWhateverTheCase() {
        let scope = Self.scope(country: ("de", "Germany"))
        #expect(scope.matches(T.flow(T.slack, host: "a.example", ip: "203.0.113.1", cc: "DE", country: "Germany")))
        #expect(!scope.matches(T.flow(T.slack, host: "b.example", ip: "203.0.113.2", cc: "IE", country: "Ireland")))
    }

    @Test func aConnectionWithoutALocationDoesNotMatchACountry() {
        var c = T.flow(T.slack, host: "a.example", ip: "203.0.113.1")
        c.endpoint.geo = nil
        #expect(!Self.scope(country: ("US", "United States")).matches(c))
        #expect(Self.scope(app: T.slack).matches(c))
    }

    @Test func aPeriodKeepsWhatWasActiveWithinIt() {
        let now = Date()
        let scope = Self.scope(period: .h1)
        #expect(scope.matches(T.flow(T.slack, host: "a.example", ip: "203.0.113.1", ago: 600), now: now))
        #expect(!scope.matches(T.flow(T.slack, host: "a.example", ip: "203.0.113.1", ago: 7_200), now: now))
    }

    @Test func allThreeApplyTogether() {
        let scope = Self.scope(app: T.slack, country: ("US", "United States"), period: .h1)
        let list = [
            T.flow(T.slack, host: "keep.example", ip: "203.0.113.1", ago: 60),
            T.flow(T.slack, host: "old.example", ip: "203.0.113.2", ago: 10_000),
            T.flow(T.slack, host: "de.example", ip: "203.0.113.3", cc: "DE", country: "Germany", ago: 60),
            T.flow(T.browser, host: "other.example", ip: "203.0.113.4", ago: 60),
        ]
        #expect(scope.filter(list).map(\.endpoint.host) == ["keep.example"])
    }


    @Test func trafficRowsFollowTheApplicationAndTheCountry() {
        let scope = Self.scope(app: T.slack, country: ("DE", "Germany"))
        #expect(scope.matches(AppTraffic(app: T.slack, bytesIn: 1, bytesOut: 1)))
        #expect(!scope.matches(AppTraffic(app: T.browser, bytesIn: 1, bytesOut: 1)))
        #expect(scope.matches(DestinationStat(host: "a.example", countryCode: "DE", connections: 1, denied: false)))
        #expect(!scope.matches(DestinationStat(host: "b.example", countryCode: "??", connections: 1, denied: false)))
        #expect(scope.matches(CountryStat(countryCode: "DE", country: "Germany", connections: 1, denied: 0, bytes: 1)))
        #expect(!scope.matches(CountryStat(countryCode: "IE", country: "Ireland", connections: 1, denied: 0, bytes: 1)))
    }

    @Test func aReportLosesTheRowsTheScopeLeavesOut() {
        let report = TrafficReport(
            range: .h24, appID: nil, samples: [], totals: TrafficTotals(bytesIn: 5, bytesOut: 5, connections: 2, denied: 0),
            topApps: [AppTraffic(app: T.slack, bytesIn: 1, bytesOut: 1), AppTraffic(app: T.browser, bytesIn: 2, bytesOut: 2)],
            topDestinations: [DestinationStat(host: "a.example", countryCode: "DE", connections: 1, denied: false),
                              DestinationStat(host: "b.example", countryCode: "IE", connections: 1, denied: false)],
            countries: [CountryStat(countryCode: "DE", country: "Germany", connections: 1, denied: 0, bytes: 1),
                        CountryStat(countryCode: "IE", country: "Ireland", connections: 1, denied: 0, bytes: 1)])
        let narrowed = Self.scope(app: T.slack, country: ("DE", "Germany")).apply(to: report)
        #expect(narrowed.topApps.map(\.app.id) == [T.slack.id])
        #expect(narrowed.topDestinations.map(\.host) == ["a.example"])
        #expect(narrowed.countries.map(\.countryCode) == ["DE"])
        #expect(ViewScope().apply(to: report) == report)
    }

    @Test func aCountryReportIsWorkedOutFromTheConnections() {
        let germany = Self.scope(country: ("DE", "Germany"))
        let list = germany.filter([
            T.flow(T.browser, host: "www.site.example", ip: "203.0.113.3", cc: "DE", country: "Germany", count: 2, sent: 10, recv: 30),
            T.flow(T.slack, host: "chat.example", ip: "203.0.113.1", cc: "US", sent: 99, recv: 99),
            T.flow(T.browser, host: "ads.tracker.example", ip: "203.0.113.4", cc: "DE", country: "Germany", action: .deny, sent: 1, recv: 2),
        ])
        let report = AppModel.trafficReport(from: ConnectionSums(list), range: .h24, appID: nil, showLocations: true)
        #expect(report.totals == TrafficTotals(bytesIn: 32, bytesOut: 11, connections: 3, denied: 1))
        #expect(report.topApps.map(\.app.id) == [T.browser.id])
        #expect(report.countries.map(\.countryCode) == ["DE"] && report.samples.isEmpty)
        #expect(report.topDestinations.first?.host == "www.site.example")
    }


    @Test func theShorterPeriodDecides() {
        #expect(Self.scope(period: .h1).effective(range: .d7) == .h1)
        #expect(Self.scope(period: .d7).effective(range: .h1) == .h1)
        #expect(ViewScope().effective(range: .d30) == .d30)
    }

    @Test func aShorterPeriodLocksTheScreensRangeAndSaysWhy() {
        #expect(Self.scope(period: .h1).limit(of: .d7) == .h1)
        #expect(Self.scope(period: .h1).limit(of: nil) == .h1)
        #expect(Self.scope(period: .d7).limit(of: .h1) == nil)
        #expect(Self.scope(period: .h1).limit(of: .h1) == nil)
        #expect(ViewScope().limit(of: .d30) == nil)
        #expect(Self.scope(period: .h1).limitHelp == "Filter Everything shows only the last hour. Clear the filter to choose a range here.")
    }

    @Test func rangeLabelsDoNotMixMinutesAndMonths() {
        #expect(TrafficRange.m12.label == "1y")
        #expect(Set(TrafficRange.allCases.map(\.label)).count == TrafficRange.allCases.count)
    }

    @Test func aScreensApplicationAndTheScopesApplicationMustAgree() {
        let scope = Self.scope(app: T.slack)
        #expect(scope.effective(appID: nil) == .only(T.slack.id))
        #expect(scope.effective(appID: T.slack.id) == .only(T.slack.id))
        #expect(scope.effective(appID: T.browser.id) == .none)
        #expect(ViewScope().effective(appID: nil) == .any)
        #expect(ViewScope().effective(appID: T.browser.id) == .only(T.browser.id))
    }

    @Test func theSubtitleSaysWhatIsFiltered() {
        #expect(ViewScope().subtitle("3 apps") == "3 apps")
        #expect(Self.scope(app: T.slack, country: ("DE", "Germany"), period: .h24).subtitle("3 apps")
                == "3 apps, filtered: Slack, Germany, last 24 hours")
        #expect(Self.scope(country: ("DE", "Germany")).subtitle("") == "Filtered: Germany")
    }


    @Test func theLogQueryGetsTheApplicationAndCountry() {
        let query = LogQuery(action: .deny, text: "x").applying(Self.scope(app: T.slack, country: ("DE", "Germany")))
        #expect(query.values(of: .application) == ["Slack"] && query.values(of: .country) == ["DE"])
        #expect(query.action == .deny && query.text == "x")
        #expect(LogQuery().applying(ViewScope()) == LogQuery())
    }

    @Test func theLogQueryKeepsItsOwnValueOnlyWhenTheScopeAllowsIt() {
        let scope = Self.scope(app: T.slack)
        let own = LogQuery().including(.application, "Slack").including(.application, "Browser")
        #expect(own.applying(scope).values(of: .application) == ["Slack"])
        let other = LogQuery().filtering(.application, to: "Browser").applying(scope)
        #expect(other.values(of: .application) == [LogQuery.matchesNothing])
    }

    @Test func theScopesPeriodIsTheEarliestTimeTheLogReads() {
        let now = Date()
        #expect(ViewScope().notBefore(now: now) == nil)
        #expect(Self.scope(period: .h1).notBefore(now: now) == now.addingTimeInterval(-3600))
    }


    @Test func theMonitorListsWhatTheScopeLeaves() {
        let m = T.model()
        m.monitorRange = .h24
        #expect(m.monitorConnections().count == 4)
        m.filterEverything(byApp: T.slack)
        #expect(m.monitorConnections().count == 2 && m.monitorConnections().allSatisfy { $0.app.id == T.slack.id })
        m.filterEverything(byCountry: "DE")
        #expect(m.monitorConnections().isEmpty)
        #expect(m.viewScope.country?.name == "Germany")
        m.clearViewScope()
        #expect(m.monitorConnections().count == 4 && !m.viewScope.isActive)
    }

    @Test func theMonitorSaysWhenTheScopeLeavesNothing() {
        let m = T.model()
        m.monitorRange = .h24
        m.filterEverything(byApp: T.slack)
        m.filterEverything(byCountry: "DE")
        let vm = MonitorViewModel()
        vm.start(model: m)
        defer { vm.stop() }
        #expect(vm.emptyReason == .viewScope("Slack, Germany"))
        #expect(vm.connectionRows.isEmpty)
        m.clearViewScope()
        vm.refresh()
        #expect(vm.emptyReason == nil && vm.connectionRows.count == 4)
    }

    @Test func theCountriesToChooseFromAreThoseSeenByName() {
        let m = T.model()
        #expect(m.scopeCountries().map(\.code) == ["DE", "IE", "US"].sorted { a, b in
            let names = ["DE": "Germany", "IE": "Ireland", "US": "United States"]
            return names[a]! < names[b]!
        })
        #expect(m.scopeApplications().map(\.id).sorted() == [T.browser.id, T.slack.id].sorted())
    }

    @Test func aPlaceholderCountryIsNeverSet() {
        let m = T.model()
        m.filterEverything(byCountry: "??")
        m.filterEverything(byCountry: "")
        #expect(m.viewScope.country == nil)
    }
}
