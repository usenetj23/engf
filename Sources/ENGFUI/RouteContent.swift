import SwiftUI
import ENGFCore

struct RouteContent: View {
    @Environment(AppModel.self) private var model
    let route: Route

    var body: some View {
        switch route {
        case .networkMonitor: NetworkMonitorScreen()
        case .logs: LogsScreen()
        case .traffic: TrafficScreen()
        case .map: MapScreen()
        case .alerts: AlertsScreen()
        case .rules: RulesScreen()
        case .applications: ApplicationsScreen()
        case .hostGroups: HostGroupsScreen()
        case .portGroups: PortGroupsScreen()
        case .schedules: SchedulesScreen()
        case .hosts: HostsScreen()
        case .profiles: ProfilesScreen()
        case .blocklists: BlocklistsScreen()
        case .services: ServicesScreen()
        case .trackers: TrackersScreen()
        case .detections: DetectionsScreen()
        case .incidents: IncidentsScreen()
        case .quarantine: QuarantineScreen()
        case .localServices: LocalServicesScreen()
        case .networkTools: NetworkToolsView(tool: model.networkTool)
        case .configOverview: ConfigurationOverviewScreen()
        }
    }
}
