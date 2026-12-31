#if canImport(Sparkle)
import Foundation
import Observation
import Sparkle
import ENGFUI

@Observable
final class SparkleUpdater: SoftwareUpdater {
    private(set) var canCheckForUpdates = false
    private(set) var lastUpdateCheckDate: Date?
    private(set) var readyVersion: String?
    let hasBetaVersions: Bool
    var receivesBetaVersions: Bool {
        didSet {
            guard receivesBetaVersions != oldValue else { return }
            updates.receivesBeta = receivesBetaVersions
            controller.updater.updateCheckInterval = receivesBetaVersions ? Self.betaInterval : Self.interval
        }
    }
    var automaticallyDownloadsUpdates = false {
        didSet {
            let updater = controller.updater
            if updater.automaticallyDownloadsUpdates != automaticallyDownloadsUpdates {
                updater.automaticallyDownloadsUpdates = automaticallyDownloadsUpdates
            }
        }
    }
    var automaticallyChecksForUpdates = false {
        didSet {
            let updater = controller.updater
            if updater.automaticallyChecksForUpdates != automaticallyChecksForUpdates {
                updater.automaticallyChecksForUpdates = automaticallyChecksForUpdates
            }
        }
    }

    private static let interval: TimeInterval = 86_400
    private static let betaInterval: TimeInterval = 3_600

    @ObservationIgnored private let updates: UpdateDelegate
    @ObservationIgnored private let controller: SPUStandardUpdaterController
    @ObservationIgnored private var watches: [NSKeyValueObservation] = []

    init?(bundle: Bundle = .main) {
        guard Self.hasSignedFeed(bundle) else { return nil }
        let delegate = UpdateDelegate(betaFeed: Self.httpsAddress(bundle, "ENGFBetaFeedURL"))
        self.updates = delegate
        hasBetaVersions = delegate.betaFeed != nil
        receivesBetaVersions = delegate.betaFeed != nil && delegate.receivesBeta
        controller = SPUStandardUpdaterController(startingUpdater: true, updaterDelegate: delegate, userDriverDelegate: nil)
        let changed: @Sendable () -> Void = { [weak self] in DispatchQueue.main.async { self?.copyState() } }
        let updater = controller.updater
        watches = [
            updater.observe(\.canCheckForUpdates, options: .initial) { @Sendable _, _ in changed() },
            updater.observe(\.automaticallyChecksForUpdates, options: .initial) { @Sendable _, _ in changed() },
            updater.observe(\.automaticallyDownloadsUpdates, options: .initial) { @Sendable _, _ in changed() },
            updater.observe(\.lastUpdateCheckDate, options: .initial) { @Sendable _, _ in changed() },
        ]
        delegate.onReady = { [weak self] version in self?.readyVersion = version }
    }

    private static func hasSignedFeed(_ bundle: Bundle) -> Bool {
        guard httpsAddress(bundle, "SUFeedURL") != nil,
              let key = bundle.object(forInfoDictionaryKey: "SUPublicEDKey") as? String else { return false }
        return !key.trimmingCharacters(in: .whitespaces).isEmpty
    }

    private static func httpsAddress(_ bundle: Bundle, _ key: String) -> String? {
        guard let text = bundle.object(forInfoDictionaryKey: key) as? String, let url = URL(string: text),
              url.scheme == "https", url.host() != nil else { return nil }
        return text
    }

    private func copyState() {
        let updater = controller.updater
        canCheckForUpdates = updater.canCheckForUpdates
        lastUpdateCheckDate = updater.lastUpdateCheckDate
        if automaticallyChecksForUpdates != updater.automaticallyChecksForUpdates {
            automaticallyChecksForUpdates = updater.automaticallyChecksForUpdates
        }
        if automaticallyDownloadsUpdates != updater.automaticallyDownloadsUpdates {
            automaticallyDownloadsUpdates = updater.automaticallyDownloadsUpdates
        }
    }

    func checkForUpdates() {
        controller.checkForUpdates(nil)
    }

    func installReadyUpdate() {
        updates.install?()
    }
}

private final class UpdateDelegate: NSObject, SPUUpdaterDelegate {
    private static let betaKey = "ENGFReceivesBetaVersions"

    let betaFeed: String?
    var onReady: ((String) -> Void)?
    private(set) var install: (() -> Void)?
    var receivesBeta: Bool {
        get { UserDefaults.standard.bool(forKey: Self.betaKey) }
        set { UserDefaults.standard.set(newValue, forKey: Self.betaKey) }
    }

    init(betaFeed: String?) { self.betaFeed = betaFeed }

    func feedURLString(for updater: SPUUpdater) -> String? { receivesBeta ? betaFeed : nil }

    func updater(_ updater: SPUUpdater, willInstallUpdateOnQuit item: SUAppcastItem,
                 immediateInstallationBlock immediateInstallHandler: @escaping () -> Void) -> Bool {
        install = immediateInstallHandler
        onReady?(item.displayVersionString)
        return true
    }
}
#endif
