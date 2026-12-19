import Testing
@testable import ENGFUI

@MainActor
@Suite("Traffic empty state") struct TrafficEmptyStateTests {
    private func message(narrowed: Bool = false, scope: String? = nil, app: String? = nil, status: String? = nil) -> String {
        TrafficEmptyState.message(isNarrowed: narrowed, scope: scope, period: "last 24 hours", appName: app, status: status)
    }

    @Test func filtersComeFirst() {
        #expect(message(narrowed: true, scope: "Germany", app: "Mail", status: "Monitoring") == "Nothing matches the current filters.")
    }

    @Test func scopeIgnoresStatus() {
        #expect(message(scope: "Germany", status: "Monitoring") == "No traffic matches Germany in the last 24 hours.")
    }

    @Test func applicationAndStatus() {
        #expect(message(app: "Mail") == "No traffic from Mail in the last 24 hours.")
        #expect(message(app: "Mail", status: "Monitoring") == "No traffic from Mail in the last 24 hours. Monitoring.")
    }

    @Test func noHistory() {
        #expect(message() == "There is no traffic history for the last 24 hours. Traffic is recorded as apps use the network.")
    }
}
