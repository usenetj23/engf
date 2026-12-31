import SwiftUI
import ENGFCore

struct LocationsSettings: View {
    var body: some View {
        Form {
            LocationDisplaySection()
            LocationDatabaseSection()
        }
        .formStyle(.grouped)
    }
}

private struct LocationDisplaySection: View {
    @Environment(AppModel.self) private var model

    private var locations: Bool { model.features.locations }

    var body: some View {
        Section {
            Toggle(tr("Show approximate locations"), isOn: model.setting(\.showLocations))
                .infoHelp(tr("Show the country or city of remote addresses in the Network Monitor, alerts and Traffic. Lookups use a database on this Mac."), more: tr("Shows the country, or the city where a city database is present, of remote addresses in the Network Monitor, alerts and Traffic. Lookups use a database on this Mac, so no address is sent anywhere."))
            if locations {
                LabeledContent {
                    Picker(tr("Your location on the map"), selection: model.setting(\.homeLocationSource)) {
                        ForEach(HomeLocationSource.allCases, id: \.self) { source in Text(source.title).tag(source) }
                    }
                    .infoHelp(tr("Where You is drawn on the map: the country set in Language & Region, a spot you pin, or Location Services. Location Services needs location permission, and the position is rounded to about a kilometer and never stored."), more: tr("Chooses where You is drawn on the map: the country set in Language & Region, a spot you pin on the map, or Location Services. Location Services needs location permission, and the position is rounded to about a kilometer and never stored."))
                    .labelsHidden()
                    .fixedSize()
                } label: {
                    Text(tr("Your location on the map"))
                    if let status = LocationTexts.home(source: model.settings.homeLocationSource, model: model) { Text(status) }
                }
                .help(tr("Where You is drawn on the map: the country set in Language & Region, a spot you pin on the map, or Location Services. Location Services needs location permission, and the position is rounded to about a kilometer and never stored."))
                if model.settings.homeLocationSource == .locationServices { LocationServicesProblem() }
            }
        }
    }
}

private struct LocationServicesProblem: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        switch model.homeLocationState {
        case .denied?:
            LabeledContent(tr("Location access is off")) {
                Button(tr("Open Settings…"), action: model.openLocationPrivacySettings)
                    .help(tr("Open the location privacy pane in System Settings"))
            }
            .help(tr("Location Services is off for eNGF or for the whole Mac, so the map cannot place you with it. Turn it on in System Settings, Privacy & Security, Location Services."))
        case .failed?:
            LabeledContent(tr("Location unavailable")) {
                Button(tr("Try Again"), action: model.refreshLocationServicesFix)
                    .help(tr("Ask for the location again"))
            }
            .help(tr("Location Services could not find a position. Try Again asks for it once more."))
        default:
            EmptyView()
        }
    }
}

private struct LocationDatabaseSection: View {
    @Environment(AppModel.self) private var model

    private var locations: Bool { model.features.locations }

    var body: some View {
        Section {
            if locations {
                LabeledContent(tr("Location database"), value: model.geoDatabaseDescription ?? tr("None loaded"))
                .help(tr("The database eNGF reads on this Mac to turn remote addresses into countries or cities. No address is sent anywhere for this."))
                if model.canDownloadCityDatabase { CityDatabaseRows() }
            }
            if model.canDownloadCityDatabase {
                LabeledContent {
                    Button(model.isUpdatingCountryDatabase ? tr("Updating…") : tr("Update Now")) {
                        Task { await model.updateCountryDatabase() }
                    }
                    .disabled(model.isUpdatingCountryDatabase)
                    .help(tr("Download the DB-IP country and network databases now from download.db-ip.com. Location rules and the network shown on alerts use them."))
                } label: {
                    Text(tr("Country and network databases"))
                    Text(countryDatabaseStatus)
                }
                .help(tr("The DB-IP country and network databases used by location rules and by the network shown on alerts. Update Now connects to download.db-ip.com. Without them location rules match nothing."))
                Toggle(tr("Update these databases monthly"), isOn: model.setting(\.updateCountryDatabaseMonthly))
                    .infoHelp(tr("Fetch the new DB-IP Country Lite and ASN Lite releases each month from download.db-ip.com. Location rules and the network shown on alerts use them. Off by default."), more: tr("Downloads the new DB-IP Country Lite and ASN Lite releases each month from download.db-ip.com. Location rules and the network shown on alerts use them. Off by default."))
            }
            if locations {
                LabeledContent {
                    Button(tr("Reveal in Finder"), action: model.revealGeoIPFolder)
                        .help(tr("Show the folder where eNGF looks for your own city-level .mmdb database"))
                } label: {
                    Text(tr("Your own database"))
                }
                .infoHelp(tr("Put a city-level .mmdb file in this folder"), more: tr("A city-level .mmdb database of your own, read from this folder on this Mac, can be used instead of the downloaded one. Reveal in Finder opens the folder."))
            }
        } header: {
            Text(tr("Database"))
        } footer: {
            Text(tr("IP geolocation and networks by DB-IP (CC BY 4.0), map by Natural Earth, flags by flag-icons (MIT).")).font(.caption)
        }
        .settingsAnchor("Database")
    }

    private var countryDatabaseStatus: String {
        if let reason = model.countryDatabaseError { return tr("Update failed: \(reason)") }
        guard let built = model.countryDatabaseDate else { return tr("None loaded, location rules match nothing") }
        return tr("\(built.formatted(.dateTime.month(.wide).year())) release")
    }
}

private struct CityDatabaseRows: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let downloaded = model.hasDownloadedCityDatabase
        LabeledContent {
            HStack(spacing: Theme.Spacing.s) {
                CityDatabaseControls()
                    .help(tr("Download or update the DB-IP City Lite database from download.db-ip.com. Locations then show cities."))
                if downloaded && !model.isDownloadingCityDatabase {
                    Button(tr("Remove"), action: model.removeCityDatabase)
                        .help(tr("Delete the downloaded city database"))
                }
            }
        } label: {
            Text(tr("City database"))
            Text(LocationTexts.cityDatabase(model))
        }
        .help(tr("The DB-IP City Lite database that makes locations show cities. Download and update connect to download.db-ip.com, and eNGF sends no addresses there. Without it locations are by country."))
        Toggle(tr("Update the city database monthly"), isOn: model.setting(\.updateCityDatabaseMonthly))
            .disabled(!downloaded)
            .infoHelp(tr("Fetch the new DB-IP City Lite release each month from download.db-ip.com. Needs the city database to be downloaded first. Off by default."), more: tr("Downloads each new monthly DB-IP City Lite release from download.db-ip.com. Needs the city database to be downloaded first. No addresses are sent. Off by default."))
    }
}

enum LocationTexts {
    static func home(source: HomeLocationSource, model: AppModel) -> String? {
        switch source {
        case .region: model.regionHomeLocationName ?? tr("No country set in Language & Region")
        case .pinned: model.settings.pinnedHomeLocation.map(coordinates) ?? tr("Right-click the map to set your location")
        case .locationServices: locationServices(model.homeLocationState)
        }
    }

    static func locationServices(_ state: HomeLocatorState?) -> String? {
        switch state {
        case .located?: tr("Located")
        case .locating?, nil: tr("Locating…")
        case .notDetermined?: tr("Waiting for permission")
        case .denied?, .failed?: nil
        }
    }

    static func coordinates(_ point: GeoPoint) -> String {
        let latitude = String(format: "%.2f", abs(point.latitude)), longitude = String(format: "%.2f", abs(point.longitude))
        return (point.latitude >= 0 ? tr("\(latitude)° N") : tr("\(latitude)° S")) + ", "
            + (point.longitude >= 0 ? tr("\(longitude)° E") : tr("\(longitude)° W"))
    }

    static func cityDatabase(_ model: AppModel) -> String {
        if case .failed(let reason) = model.cityDatabaseActivity { return reason }
        if model.settings.updateCityDatabaseMonthly, let reason = model.cityDatabaseUpdateError { return tr("Monthly update failed: \(reason)") }
        if let database = model.geoDatabase, database.isDownloaded {
            return tr("Downloaded, \(database.buildDate.formatted(.dateTime.month(.wide).year())) release")
        }
        return model.geoDatabase?.isCityLevel == true ? tr("Using your own city database") : tr("Not downloaded, locations are by country")
    }
}
