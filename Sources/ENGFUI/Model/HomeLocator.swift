import Foundation
import CoreLocation
import ENGFCore

public enum HomeLocatorState: Sendable, Hashable {
    case notDetermined
    case denied
    case locating
    case located
    case failed(String)
}

final class HomeLocator: NSObject, CLLocationManagerDelegate {
    private let manager = CLLocationManager()
    private let onFix: @MainActor (GeoPoint) -> Void
    private let onState: @MainActor (HomeLocatorState) -> Void
    private var located = false

    init(onFix: @escaping @MainActor (GeoPoint) -> Void, onState: @escaping @MainActor (HomeLocatorState) -> Void) {
        self.onFix = onFix
        self.onState = onState
        super.init()
        manager.delegate = self
        manager.desiredAccuracy = kCLLocationAccuracyKilometer
    }

    func refresh() {
        switch manager.authorizationStatus {
        case .notDetermined:
            onState(.notDetermined)
            manager.requestWhenInUseAuthorization()
        case .authorizedAlways:
            onState(located ? .located : .locating)
            manager.requestLocation()
        default:
            onState(.denied)
        }
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in
            guard self.manager.authorizationStatus != .notDetermined else { return }
            self.refresh()
        }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let last = locations.last, last.horizontalAccuracy >= 0 else { return }
        let point = HomeLocation.coarse(latitude: last.coordinate.latitude, longitude: last.coordinate.longitude)
        Task { @MainActor in
            self.located = true
            self.onFix(point)
            self.onState(.located)
        }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        let code = (error as? CLError)?.code
        let message = error.localizedDescription
        Task { @MainActor in
            switch code {
            case .denied?: self.onState(.denied)
            case .locationUnknown?: self.onState(self.located ? .located : .failed("No position found yet"))
            default: self.onState(self.located ? .located : .failed(message))
            }
        }
    }
}
