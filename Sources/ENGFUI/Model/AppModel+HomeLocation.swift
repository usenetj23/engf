import Foundation
import ENGFCore

extension HomeLocationSource {
    public var title: String {
        switch self {
        case .region: tr("Country from Region")
        case .locationServices: tr("Location Services")
        case .pinned: tr("Pinned on the Map")
        }
    }
}

extension AppModel {
    public var regionHomeLocationName: String? { regionHomeLocation?.countryTitle }

    func refreshHomeLocation() {
        let now = HomeLocation.resolve(source: settings.homeLocationSource, region: regionHomeLocation,
                                       pinned: settings.pinnedHomeLocation, fix: homeLocationFix)
        guard now != homeLocation else { return }
        homeLocation = now
    }

    func syncHomeLocator() {
        defer { refreshHomeLocation() }
        let wanted = started && watchesNetwork && settings.homeLocationSource == .locationServices
        guard wanted else {
            homeLocator = nil
            homeLocationFix = nil
            homeLocationState = nil
            return
        }
        let locator = homeLocator ?? makeHomeLocator()
        homeLocator = locator
        locator.refresh()
    }

    private func makeHomeLocator() -> HomeLocator {
        HomeLocator(onFix: { [weak self] point in
            guard let self, homeLocator != nil else { return }
            homeLocationFix = point
            refreshHomeLocation()
        }, onState: { [weak self] state in
            guard let self, homeLocator != nil else { return }
            homeLocationState = state
            guard state == .denied, homeLocationFix != nil else { return }
            homeLocationFix = nil
            refreshHomeLocation()
        })
    }

    public func pinHomeLocation(latitude: Double, longitude: Double) {
        let point = GeoPoint(longitude: longitude, latitude: latitude)
        guard HomeLocation.isValid(point) else { return }
        updateSettings {
            $0.pinnedHomeLocation = point
            $0.homeLocationSource = .pinned
        }
    }

    public func removePinnedHomeLocation() {
        updateSettings {
            $0.pinnedHomeLocation = nil
            if $0.homeLocationSource == .pinned { $0.homeLocationSource = .region }
        }
    }

    public func setHomeLocationSource(_ source: HomeLocationSource) {
        updateSettings { $0.homeLocationSource = source }
    }

    public func refreshLocationServicesFix() { homeLocator?.refresh() }
}
