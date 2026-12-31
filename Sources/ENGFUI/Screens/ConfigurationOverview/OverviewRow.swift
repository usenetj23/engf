import Foundation
import ENGFCore

enum OverviewDestination: Hashable {
    case settings(SettingsTab)
    case route(Route)

    var buttonTitle: String {
        switch self {
        case .settings(let tab): tr("Settings: \(tab.title)")
        case .route(let route): route.title
        }
    }
}

struct OverviewRow: Identifiable {
    struct Use: Identifiable {
        var id: String
        var title: String
        var detail: String
        var open: @MainActor () -> Void
    }

    var id: String
    var title: String
    var state: String
    var isOn: Bool
    var short: String
    var more: String
    var destination: OverviewDestination
    var uses: [Use] = []
    var usesTitle = tr("Used by")
}

struct OverviewArea: Identifiable {
    var id: String { title }
    var title: String
    var rows: [OverviewRow]
}

extension AppModel {
    func openSettings(tab: SettingsTab) {
        UserDefaults.standard.set(tab.rawValue, forKey: "settings.tab")
        openSettingsWindow()
    }

    func open(_ destination: OverviewDestination) {
        switch destination {
        case .settings(let tab): openSettings(tab: tab)
        case .route(let route): navigate(to: route)
        }
    }
}
