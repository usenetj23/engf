import SwiftUI

public enum Route: String, CaseIterable, Hashable, Identifiable, Sendable {
    case networkMonitor, logs, traffic, map, alerts, rules, applications, hostGroups, portGroups, schedules, hosts, profiles, blocklists, services, trackers, detections, incidents, quarantine, localServices, networkTools, configOverview

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .networkMonitor: "Network Monitor"
        case .logs: "Logs"
        case .networkTools: "Network Tools"
        case .traffic: "Traffic"
        case .map: "Map"
        case .alerts: "Alerts"
        case .rules: "Rules"
        case .applications: "Applications"
        case .hostGroups: "Network Objects"
        case .portGroups: "Port Groups"
        case .schedules: "Schedules"
        case .hosts: "Hosts File"
        case .profiles: "Profiles"
        case .blocklists: "Blocklists"
        case .services: "Services"
        case .detections: "Detections"
        case .incidents: "Incidents"
        case .quarantine: "Quarantine"
        case .localServices: "Local Services"
        case .trackers: "Trackers"
        case .configOverview: "Overview"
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
        case .networkMonitor, .logs, .traffic, .map, .alerts, .trackers, .incidents, .quarantine, .localServices: "Monitor"
        case .profiles, .detections: "Protection"
        case .networkTools: "Tools"
        case .configOverview: "Configuration"
        case .applications, .hostGroups, .portGroups, .schedules, .hosts: "Objects"
        case .rules, .blocklists, .services: "Firewall"
        }
    }

    var searchesConnections: Bool { self == .networkMonitor || self == .map || self == .traffic }

    public var searchPrompt: String? {
        switch self {
        case .networkMonitor, .map, .traffic: "Apps, hosts, countries, ports…"
        case .logs: "Search the log"
        case .rules: "Search rules"
        case .applications: "Search applications"
        case .blocklists: "Search lists"
        case .services: "Search services"
        case .detections: "Search detections"
        case .alerts: "Hosts, apps, findings"
        case .incidents: "Search incidents"
        case .quarantine: "Search new applications"
        case .localServices: "Ports, programs and servers"
        case .trackers: "Apps, companies, hosts"
        case .configOverview: "Search settings"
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
