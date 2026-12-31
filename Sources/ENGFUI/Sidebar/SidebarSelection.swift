import Foundation
import ENGFCore

enum SidebarSelection: Hashable {
    case route(Route)
    case allRules
    case smart(RuleSmartList)
    case ruleGroup(UUID)
    case allApplications
    case appGroup(UUID)
    case logCategory(LogCategory)
    case monitorGrouping(ConnectionGrouping)
    case networkTool(NetworkTool)
}

enum SidebarPane: String, CaseIterable {
    case basic = "Basic", configuration = "Configuration"

    var title: String {
        switch self { case .basic: tr("Basic"); case .configuration: tr("Configuration") }
    }

    var firstRoute: Route { self == .basic ? .networkMonitor : .configOverview }

    static func holding(_ route: Route) -> SidebarPane {
        [.configOverview, .profiles, .detections, .applications, .hostGroups, .portGroups, .schedules, .hosts, .networkTools].contains(route) ? .configuration : .basic
    }
}
