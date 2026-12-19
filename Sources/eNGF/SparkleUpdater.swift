#if canImport(Sparkle)
import Foundation
import Observation
import Sparkle
import ENGFUI

@Observable
final class SparkleUpdater: SoftwareUpdater {
    private(set) var canCheckForUpdates = false
    private(set) var lastUpdateCheckDate: Date?
    var automaticallyChecksForUpdates = false {
        didSet {
            let updater = controller.updater
            if updater.automaticallyChecksForUpdates != automaticallyChecksForUpdates {
                updater.automaticallyChecksForUpdates = automaticallyChecksForUpdates
            }
        }
    }

    @ObservationIgnored private let controller: SPUStandardUpdaterController
    @ObservationIgnored private var watches: [NSKeyValueObservation] = []

    init?(bundle: Bundle = .main) {
        guard Self.hasSignedFeed(bundle) else { return nil }
        controller = SPUStandardUpdaterController(startingUpdater: true, updaterDelegate: nil, userDriverDelegate: nil)
        let changed: @Sendable () -> Void = { [weak self] in DispatchQueue.main.async { self?.copyState() } }
        let updater = controller.updater
        watches = [
            updater.observe(\.canCheckForUpdates, options: .initial) { @Sendable _, _ in changed() },
            updater.observe(\.automaticallyChecksForUpdates, options: .initial) { @Sendable _, _ in changed() },
            updater.observe(\.lastUpdateCheckDate, options: .initial) { @Sendable _, _ in changed() },
        ]
    }

    private static func hasSignedFeed(_ bundle: Bundle) -> Bool {
        guard let feed = bundle.object(forInfoDictionaryKey: "SUFeedURL") as? String, URL(string: feed)?.scheme == "https",
              let key = bundle.object(forInfoDictionaryKey: "SUPublicEDKey") as? String else { return false }
        return !key.trimmingCharacters(in: .whitespaces).isEmpty
    }

    private func copyState() {
        let updater = controller.updater
        canCheckForUpdates = updater.canCheckForUpdates
        lastUpdateCheckDate = updater.lastUpdateCheckDate
        if automaticallyChecksForUpdates != updater.automaticallyChecksForUpdates {
            automaticallyChecksForUpdates = updater.automaticallyChecksForUpdates
        }
    }

    func checkForUpdates() {
        controller.checkForUpdates(nil)
    }
}
#endif
