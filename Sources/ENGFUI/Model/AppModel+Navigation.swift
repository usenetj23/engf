import Foundation
import ENGFCore

extension AppModel {
    public func select(_ route: Route) {
        show(route, search: route == self.route ? searchText : "")
    }

    public func navigate(to route: Route, search: String = "") {
        let keepsSearch = route == self.route && search.isEmpty
        if route == .networkMonitor, !search.isEmpty { monitorFilter = MonitorFilter() }
        monitorFocusApp = nil
        monitorFocusSeparator = nil
        monitorFocusRule = nil
        applicationsGroupID = nil
        show(route, search: keepsSearch ? searchText : search)
        windowOpener?()
    }

    private func show(_ route: Route, search: String) {
        if searchText != search { searchText = search }
        self.route = route
        rememberRoute()
    }

    func rememberRoute() { UserDefaults.standard.set(route.rawValue, forKey: Self.lastRouteKey) }

    public func showInMonitor(_ c: Connection) {
        selectedConnectionID = c.id
        navigate(to: .networkMonitor, search: c.endpoint.displayHost)
    }

    public func showDeniedInMonitor() {
        var filter = MonitorFilter()
        filter.decision = .denied
        monitorFilter = filter
        let shown = connectionsInRange(monitorRange).contains(where: \.isDenied)
        if !shown, let last = connections.first(where: \.isDenied) {
            let age = Date().timeIntervalSince(last.lastSeen)
            if let range = TrafficRange.monitorRanges.first(where: { $0.duration >= age }) { monitorRange = range }
        }
        navigate(to: .networkMonitor)
        searchText = ""
    }
}
