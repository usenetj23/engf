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
        let status = manager.authorizationStatus
        if status == .notDetermined {
            onState(.notDetermined)
            manager.requestWhenInUseAuthorization()
        } else if status == .authorizedAlways {
            onState(located ? .located : .locating)
            manager.requestLocation()
        } else {
            onState(.denied)
        }
    }

    private func failed(_ reason: String) { onState(located ? .located : .failed(reason)) }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in
            if self.manager.authorizationStatus != .notDetermined { self.refresh() }
        }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let fix = locations.last, fix.horizontalAccuracy >= 0 else { return }
        let point = HomeLocation.coarse(latitude: fix.coordinate.latitude, longitude: fix.coordinate.longitude)
        Task { @MainActor in
            self.located = true
            self.onFix(point)
            self.onState(.located)
        }
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        let code = (error as? CLError)?.code
        let reason = code == .locationUnknown ? tr("No position found yet") : error.localizedDescription
        Task { @MainActor in
            if code == .denied { self.onState(.denied) } else { self.failed(reason) }
        }
    }
}
