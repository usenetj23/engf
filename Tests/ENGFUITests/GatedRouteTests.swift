import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Gated routes") struct GatedRouteTests {
    private static func model(locations: Bool) -> AppModel {
        let m = AppModel(store: try! Store(location: .memory))
        m.settings.showLocations = locations
        return m
    }

    private static func defaults() -> UserDefaults {
        let name = "GatedRouteTests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: name)!
        defaults.removePersistentDomain(forName: name)
        return defaults
    }

    @Test func goMenuLeavesOutTheMapOnlyWhileLocationsAreOff() {
        let off = Self.model(locations: false).goMenuRoutes
        let on = Self.model(locations: true).goMenuRoutes

        #expect(!off.contains(.map))
        #expect(on.contains(.map))
        #expect(on.filter { $0 != .map } == off)
        #expect(on == Route.allCases.filter { $0.shortcutKey != nil })
    }

    @Test func otherScreensKeepTheirShortcutKeys() {
        let off = Self.model(locations: false).goMenuRoutes
        #expect(off.compactMap(\.shortcutKey).count == off.count)
        #expect(Route.networkMonitor.shortcutKey == "1" && Route.traffic.shortcutKey == "2" && Route.rules.shortcutKey == "4")
    }

    @Test func sidebarListsAGatedScreenOnlyWhileItIsOpen() {
        let off = FeatureAvailability(locations: false)
        #expect(!Route.map.isListed(by: off, current: .networkMonitor))
        #expect(Route.map.isListed(by: off, current: .map))
        #expect(Route.map.isListed(by: FeatureAvailability(locations: true), current: .networkMonitor))
        #expect(Route.allCases.filter { $0 != .map }.allSatisfy { $0.isListed(by: off, current: .networkMonitor) })
    }

    @Test func turningLocationsOffOnTheMapKeepsTheMapOpenAndListed() {
        let m = Self.model(locations: true)
        m.navigate(to: .map)

        m.updateSettings(by: .user) { $0.showLocations = false }

        #expect(m.route == .map)
        #expect(Route.map.isListed(by: m.features, current: m.route))
    }

    @Test func aShortcutOpensTheMapWithLocationsOff() throws {
        let m = Self.model(locations: false)
        #expect(m.shortcutScreens.contains { $0.id == Route.map.rawValue })

        try m.shortcutOpen(screen: "map")

        #expect(m.route == .map)
    }

    @Test func launchRestoresTheLastScreenEvenWhenItsFeatureIsOff() {
        let defaults = Self.defaults()
        defaults.set(Route.map.rawValue, forKey: AppModel.lastRouteKey)
        #expect(AppModel.restoredRoute(from: defaults) == .map)

        defaults.set(Route.detections.rawValue, forKey: AppModel.lastRouteKey)
        #expect(AppModel.restoredRoute(from: defaults) == .detections)
    }

    @Test func launchIgnoresAMissingOrUnknownScreen() {
        let defaults = Self.defaults()
        #expect(AppModel.restoredRoute(from: defaults) == nil)

        defaults.set("removedScreen", forKey: AppModel.lastRouteKey)
        #expect(AppModel.restoredRoute(from: defaults) == nil)
    }
}
