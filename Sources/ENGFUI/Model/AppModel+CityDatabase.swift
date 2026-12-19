import Foundation
import ENGFCore

public enum CityDatabaseActivity: Equatable, Sendable {
    case idle
    case downloading(Double)
    case failed(String)
}

extension AppModel {
    nonisolated private enum CityDownload: Sendable {
        case asked
        case monthly(String)

        var month: String? { if case .monthly(let month) = self { month } else { nil } }
        var isQuiet: Bool { month != nil }
    }

    static let installedCityMonthKey = "cityDatabaseInstalledMonth"

    public func attachGeoLibrary(_ library: GeoIPLibrary) {
        geoLibrary = library
        geoDatabase = library.info
        countryDatabaseSwapped()
    }

    public var geoDatabaseDescription: String? {
        geoDatabase.map { "\($0.databaseType), \($0.buildDate.formatted(.dateTime.month(.wide).year()))" }
    }

    public var isCountryLevelGeoIP: Bool { geoDatabase?.isCityLevel != true }
    public var canDownloadCityDatabase: Bool { geoLibrary != nil }
    public var hasDownloadedCityDatabase: Bool { geoDatabase?.isDownloaded == true }
    public var isDownloadingCityDatabase: Bool {
        guard case .downloading = cityDatabaseActivity else { return false }
        return true
    }

    public func downloadCityDatabase() { beginCityDownload(.asked) }

    public func cancelCityDatabaseDownload() {
        cityDownload?.cancel()
        cityDownload = nil
        cityDatabaseActivity = .idle
    }

    public func removeCityDatabase() {
        guard let library = geoLibrary else { return }
        cancelCityDatabaseDownload()
        do {
            let bundled = try library.removeDownloaded()
            UserDefaults.standard.removeObject(forKey: Self.installedCityMonthKey)
            useDatabase(bundled)
        } catch {
            fail("Couldn’t remove the city database", error.localizedDescription)
        }
    }

    func checkCityDatabaseUpdate(now: Date = Date()) {
        guard settings.updateCityDatabaseMonthly, cityDownload == nil,
              let database = geoDatabase, database.isDownloaded,
              CityDatabase.isUpdateDue(installedBuild: database.buildDate, now: now) else { return }
        let month = CityDatabase.month(of: now)
        guard UserDefaults.standard.string(forKey: Self.installedCityMonthKey) != month else { return }
        if let tried = lastCityUpdateCheck, now.timeIntervalSince(tried) < 86_400 { return }
        lastCityUpdateCheck = now
        beginCityDownload(.monthly(month))
    }

    private func beginCityDownload(_ kind: CityDownload) {
        guard let library = geoLibrary, cityDownload == nil else { return }
        let folder = library.userFolder
        if !kind.isQuiet { cityDatabaseActivity = .downloading(0) }
        let progress: @Sendable (Double) -> Void = { [weak self] fraction in
            guard !kind.isQuiet else { return }
            Task { @MainActor in self?.showCityProgress(fraction) }
        }
        cityDownload = Task { [weak self] in
            let outcome: Result<String, any Error>
            do {
                let installed = try await CityDatabase.download(into: folder, onlyMonth: kind.month, progress: progress)
                try Task.checkCancellation()
                outcome = .success(installed.month)
            } catch {
                outcome = .failure(error)
            }
            self?.finishCityDownload(kind, outcome, library: library)
        }
    }

    private func showCityProgress(_ fraction: Double) {
        guard case .downloading = cityDatabaseActivity else { return }
        cityDatabaseActivity = .downloading(fraction)
    }

    private func finishCityDownload(_ kind: CityDownload, _ outcome: Result<String, any Error>, library: GeoIPLibrary) {
        switch outcome {
        case .success(let month):
            UserDefaults.standard.set(month, forKey: Self.installedCityMonthKey)
            cityDatabaseUpdateError = nil
            useDatabase(library.reload())
        case .failure(let error) where Self.wasCancelled(error):
            return
        case .failure(CityDatabase.Failure.notPublished) where kind.isQuiet:
            cityDatabaseActivity = .idle
        case .failure(let error):
            log.error("City database download failed: \(error.localizedDescription, privacy: .public)")
            if kind.isQuiet {
                cityDatabaseUpdateError = error.localizedDescription
                cityDatabaseActivity = .idle
            } else {
                cityDatabaseActivity = .failed(error.localizedDescription)
            }
        }
        cityDownload = nil
    }

    nonisolated private static func wasCancelled(_ error: any Error) -> Bool {
        error is CancellationError || (error as? URLError)?.code == .cancelled
    }

    private func useDatabase(_ info: GeoIPLibrary.Info?) {
        geoDatabase = info
        countryDatabaseSwapped()
        cityDatabaseActivity = .idle
        selectedCityID = nil
        refreshLocations()
    }
}
