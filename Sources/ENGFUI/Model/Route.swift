import SwiftUI

public enum Route: String, CaseIterable, Hashable, Identifiable, Sendable {
    case networkMonitor, logs, traffic, map, alerts, rules, applications, hostGroups, portGroups, schedules, hosts, profiles, blocklists, services, trackers, detections, incidents, quarantine, localServices, networkTools, configOverview

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .networkMonitor: tr("Network Monitor")
        case .logs: tr("Logs")
        case .networkTools: tr("Network Tools")
        case .traffic: tr("Traffic")
        case .map: tr("Map")
        case .alerts: tr("Alerts")
        case .rules: tr("Rules")
        case .applications: tr("Applications")
        case .hostGroups: tr("Network Objects")
        case .portGroups: tr("Port Groups")
        case .schedules: tr("Schedules")
        case .hosts: tr("Hosts File")
        case .profiles: tr("Profiles")
        case .blocklists: tr("Blocklists")
        case .services: tr("Services")
        case .detections: tr("Detections")
        case .incidents: tr("Incidents")
        case .quarantine: tr("Quarantine")
        case .localServices: tr("Local Services")
        case .trackers: tr("Trackers")
        case .configOverview: tr("Overview")
        }
    }

    public var symbolName: String {
        switch self {
        case .networkMonitor: "waveform.path.ecg"
        case .logs: "doc.text.magnifyingglass"
        case .networkTools: "wrench.and.screwdriver"
        case .traffic: "chart.bar.xaxis"
        case .map: "globe.americas"
        case .alerts: "bell.badge"
        case .rules: "list.bullet.rectangle"
        case .applications: "square.grid.2x2"
        case .hostGroups: "rectangle.3.group"
        case .portGroups: "rectangle.connected.to.line.below"
        case .schedules: "clock"
        case .hosts: "doc.text"
        case .profiles: "person.crop.circle"
        case .blocklists: "shield.lefthalf.filled"
        case .services: "nosign"
        case .detections: "scope"
        case .incidents: "exclamationmark.shield"
        case .quarantine: "app.badge"
        case .localServices: "server.rack"
        case .trackers: "eye.trianglebadge.exclamationmark"
        case .configOverview: "checklist"
        }
    }

    public var section: String {
        switch self {
        case .networkMonitor, .logs, .traffic, .map, .alerts, .trackers, .incidents, .quarantine, .localServices: tr("Monitor")
        case .profiles, .detections: tr("Protection")
        case .networkTools: tr("Tools")
        case .configOverview: tr("Configuration")
        case .applications, .hostGroups, .portGroups, .schedules, .hosts: tr("Objects")
        case .rules, .blocklists, .services: tr("Firewall")
        }
    }

    var searchesConnections: Bool { self == .networkMonitor || self == .map || self == .traffic }

    public var searchPrompt: String? {
        switch self {
        case .networkMonitor, .map, .traffic: tr("Apps, hosts, countries, ports…")
        case .logs: tr("Search the log")
        case .rules: tr("Search rules")
        case .applications: tr("Search applications")
        case .blocklists: tr("Search lists")
        case .services: tr("Search services")
        case .detections: tr("Search detections")
        case .alerts: tr("Hosts, apps, findings")
        case .incidents: tr("Search incidents")
        case .quarantine: tr("Search new applications")
        case .localServices: tr("Ports, programs and servers")
        case .trackers: tr("Apps, companies, hosts")
        case .configOverview: tr("Search settings")
        default: nil
        }
    }

    public var shortcutKey: KeyEquivalent? {
        switch self {
        case .networkMonitor: "1"; case .traffic: "2"; case .map: "3"; case .rules: "4"
        case .applications: "5"; case .profiles: "6"; case .blocklists: "7"; case .alerts: "9"; case .trackers: "8"; case .services: "0"; case .logs, .networkTools, .detections, .incidents, .quarantine, .localServices, .hostGroups, .portGroups, .schedules, .hosts, .configOverview: nil
        }
    }

    public static let monitorRoutes: [Route] = [.networkMonitor, .logs, .traffic, .map, .alerts, .incidents, .quarantine, .trackers, .localServices]
    public static let objectRoutes: [Route] = [.applications, .hostGroups, .portGroups, .schedules, .hosts]
    public static let protectionRoutes: [Route] = [.detections]
    public static let toolRoutes: [Route] = [.networkTools]
    public static let firewallRoutes: [Route] = [.rules, .profiles, .blocklists, .services]
}
