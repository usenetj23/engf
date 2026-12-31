import SwiftUI

enum SettingsTab: String, CaseIterable, Hashable {
    case general, protection, alerts, intelligence, locations, data, permissions, diagnostics

    private var label: (title: String, symbol: String) {
        switch self {
        case .general: (tr("General"), "gearshape")
        case .protection: (tr("Protection"), "shield.lefthalf.filled")
        case .alerts: (tr("Alerts"), "bell.badge")
        case .intelligence: (tr("Intelligence"), "brain")
        case .locations: (tr("Locations"), "globe.americas")
        case .data: (tr("Privacy & Data"), "hand.raised")
        case .permissions: (tr("Permissions"), "lock.shield")
        case .diagnostics: (tr("Diagnostics"), "stethoscope")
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
