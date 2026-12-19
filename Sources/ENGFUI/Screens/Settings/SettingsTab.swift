import SwiftUI

enum SettingsTab: String, CaseIterable, Hashable {
    case general, protection, alerts, intelligence, locations, data, permissions, diagnostics

    private var label: (title: String, symbol: String) {
        switch self {
        case .general: ("General", "gearshape")
        case .protection: ("Protection", "shield.lefthalf.filled")
        case .alerts: ("Alerts", "bell.badge")
        case .intelligence: ("Intelligence", "brain")
        case .locations: ("Locations", "globe.americas")
        case .data: ("Privacy & Data", "hand.raised")
        case .permissions: ("Permissions", "lock.shield")
        case .diagnostics: ("Diagnostics", "stethoscope")
        }
    }

    var title: String { label.title }
    var symbolName: String { label.symbol }

    @ViewBuilder var page: some View {
        switch self {
        case .general: GeneralSettings()
        case .protection: ProtectionSettings()
        case .alerts: AlertsSettings()
        case .intelligence: IntelligenceSettings()
        case .locations: LocationsSettings()
        case .data: DataSettings()
        case .permissions: PermissionsSettings()
        case .diagnostics: DiagnosticsSettings()
        }
    }
}
