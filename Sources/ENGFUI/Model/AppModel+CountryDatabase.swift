import Foundation
import ENGFCore

extension AppModel {
    public var isUpdatingCountryDatabase: Bool { countryDownload != nil }

    public func updateCountryDatabase() async {
        await startCountryDownload(month: nil)?.value
    }

    @discardableResult
    func checkCountryDatabaseUpdate(now: Date = Date()) -> Task<Void, Never>? {
        guard settings.updateCountryDatabaseMonthly, let built = countryDatabaseDate,
              CityDatabase.isUpdateDue(installedBuild: built, now: now) else { return nil }
        if let last = lastCountryUpdateCheck, now.timeIntervalSince(last) < 86_400 { return nil }
        lastCountryUpdateCheck = now
        return startCountryDownload(month: CityDatabase.month(of: now))
    }

    private func startCountryDownload(month: String?) -> Task<Void, Never>? {
        guard let library = geoLibrary, countryDownload == nil else { return nil }
        let fetch = fetchCountryDatabase
        let folder = library.userFolder
        let task = Task { [weak self] in
            do {
                try await fetch(folder, month)
                guard let self else { return }
                self.countryDatabaseError = nil
                self.geoDatabase = library.reload()
                self.countryDatabaseSwapped()
                self.refreshLocations()
            } catch CityDatabase.Failure.notPublished where month != nil {
            } catch {
                self?.countryDatabaseError = error.localizedDescription
            }
            self?.countryDownload = nil
        }
        countryDownload = task
        return task
    }

    func countryDatabaseSwapped() {
        let url = geoLibrary?.countryDatabaseURL
        countryDatabaseDate = url.flatMap { try? MMDBReader(url: $0).metadata.buildEpoch }
        ownerDatabase.load(contentsOf: geoLibrary?.ownerDatabaseURL)
        ownerDatabaseLoaded = ownerDatabase.isLoaded
        onCountryDatabaseChanged?(url)
    }
}
