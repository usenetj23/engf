import Foundation
import ENGFCore

extension HomeLocationSource {
    public var title: String {
        switch self {
        case .region: "Country from Region"
        case .locationServices: "Location Services"
        case .pinned: "Pinned on the Map"
        }
    }
}

extension AppModel {
    public var regionHomeLocationName: String? { regionHomeLocation?.country }

    func refreshHomeLocation() {
        let resolved = HomeLocation.resolve(source: settings.homeLocationSource, region: regionHomeLocation,
                                            pinned: settings.pinnedHomeLocation, fix: homeLocationFix)
        if resolved != homeLocation { homeLocation = resolved }
    }

    func syncHomeLocator() {
        defer { refreshHomeLocation() }
        guard settings.homeLocationSource == .locationServices, started, watchesNetwork else {
            homeLocator = nil
            homeLocationFix = nil
            homeLocationState = nil
            return
        }
        if homeLocator == nil {
            homeLocator = HomeLocator(
                onFix: { [weak self] point in
                    guard let self, self.homeLocator != nil else { return }
                    self.homeLocationFix = point
                    self.refreshHomeLocation()
                },
                onState: { [weak self] state in
                    guard let self, self.homeLocator != nil else { return }
                    self.homeLocationState = state
                    if state == .denied, self.homeLocationFix != nil {
                        self.homeLocationFix = nil
                        self.refreshHomeLocation()
                    }
                })
        }
        homeLocator?.refresh()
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
