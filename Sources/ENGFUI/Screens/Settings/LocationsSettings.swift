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
            Toggle("Show approximate locations", isOn: model.setting(\.showLocations))
                .infoHelp("Show the country or city of remote addresses in the Network Monitor, alerts and Traffic. Lookups use a database on this Mac.", more: "Shows the country, or the city where a city database is present, of remote addresses in the Network Monitor, alerts and Traffic. Lookups use a database on this Mac, so no address is sent anywhere.")
            if locations {
                LabeledContent {
                    Picker("Your location on the map", selection: model.setting(\.homeLocationSource)) {
                        ForEach(HomeLocationSource.allCases, id: \.self) { source in Text(source.title).tag(source) }
                    }
                    .infoHelp("Where You is drawn on the map: the country set in Language & Region, a spot you pin, or Location Services. Location Services needs location permission, and the position is rounded to about a kilometer and never stored.", more: "Chooses where You is drawn on the map: the country set in Language & Region, a spot you pin on the map, or Location Services. Location Services needs location permission, and the position is rounded to about a kilometer and never stored.")
                    .labelsHidden()
                    .fixedSize()
                } label: {
                    Text("Your location on the map")
                    if let status = LocationTexts.home(source: model.settings.homeLocationSource, model: model) { Text(status) }
                }
                .help("Where You is drawn on the map: the country set in Language & Region, a spot you pin on the map, or Location Services. Location Services needs location permission, and the position is rounded to about a kilometer and never stored.")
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
            LabeledContent("Location access is off") {
                Button("Open Settings…", action: model.openLocationPrivacySettings)
                    .help("Open the location privacy pane in System Settings")
            }
            .help("Location Services is off for eNGF or for the whole Mac, so the map cannot place you with it. Turn it on in System Settings, Privacy and Security, Location Services.")
        case .failed?:
            LabeledContent("Location unavailable") {
                Button("Try Again", action: model.refreshLocationServicesFix)
                    .help("Ask for the location again")
            }
            .help("Location Services could not find a position. Try Again asks for it once more.")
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
                LabeledContent("Location database", value: model.geoDatabaseDescription ?? "None loaded")
                .help("The database eNGF reads on this Mac to turn remote addresses into countries or cities. No address is sent anywhere for this.")
                if model.canDownloadCityDatabase { CityDatabaseRows() }
            }
            if model.canDownloadCityDatabase {
                LabeledContent {
                    Button(model.isUpdatingCountryDatabase ? "Updating…" : "Update Now") {
                        Task { await model.updateCountryDatabase() }
                    }
                    .disabled(model.isUpdatingCountryDatabase)
                    .help("Download the DB-IP country and network databases now from download.db-ip.com. Location rules and the network shown on alerts use them.")
                } label: {
                    Text("Country and network databases")
                    Text(countryDatabaseStatus)
                }
                .help("The DB-IP country and network databases used by location rules and by the network shown on alerts. Update Now connects to download.db-ip.com. Without them location rules match nothing.")
                Toggle("Update these databases monthly", isOn: model.setting(\.updateCountryDatabaseMonthly))
                    .infoHelp("Fetch the new DB-IP Country Lite and ASN Lite releases each month from download.db-ip.com. Location rules and the network shown on alerts use them. Off by default.", more: "Downloads the new DB-IP Country Lite and ASN Lite releases each month from download.db-ip.com. Location rules and the network shown on alerts use them. Off by default.")
            }
            if locations {
                LabeledContent {
                    Button("Reveal in Finder", action: model.revealGeoIPFolder)
                        .help("Show the folder where eNGF looks for your own city-level .mmdb database")
                } label: {
                    Text("Your own database")
                }
                .infoHelp("Put a city-level .mmdb file in this folder", more: "A city-level .mmdb database of your own, read from this folder on this Mac, can be used instead of the downloaded one. Reveal in Finder opens the folder.")
            }
        } header: {
            Text("Database")
        } footer: {
            Text("IP geolocation and networks by DB-IP (CC BY 4.0), map by Natural Earth, flags by flag-icons (MIT).").font(.caption)
        }
        .settingsAnchor("Database")
    }

    private var countryDatabaseStatus: String {
        if let reason = model.countryDatabaseError { return "Update failed: \(reason)" }
        guard let built = model.countryDatabaseDate else { return "None loaded, location rules match nothing" }
        return "\(built.formatted(.dateTime.month(.wide).year())) release"
    }
}

private struct CityDatabaseRows: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let downloaded = model.hasDownloadedCityDatabase
        LabeledContent {
            HStack(spacing: Theme.Spacing.s) {
                CityDatabaseControls()
                    .help("Download or update the DB-IP City Lite database from download.db-ip.com. Locations then show cities.")
                if downloaded && !model.isDownloadingCityDatabase {
                    Button("Remove", action: model.removeCityDatabase)
                        .help("Delete the downloaded city database")
                }
            }
        } label: {
            Text("City database")
            Text(LocationTexts.cityDatabase(model))
        }
        .help("The DB-IP City Lite database that makes locations show cities. Download and update connect to download.db-ip.com, and eNGF sends no addresses there. Without it locations are by country.")
        Toggle("Update the city database monthly", isOn: model.setting(\.updateCityDatabaseMonthly))
            .disabled(!downloaded)
            .infoHelp("Fetch the new DB-IP City Lite release each month from download.db-ip.com. Needs the city database to be downloaded first. Off by default.", more: "Downloads each new monthly DB-IP City Lite release from download.db-ip.com. Needs the city database to be downloaded first. No addresses are sent. Off by default.")
    }
}

enum LocationTexts {
    static func home(source: HomeLocationSource, model: AppModel) -> String? {
        switch source {
        case .region: model.regionHomeLocationName ?? "No country set in Language & Region"
        case .pinned: model.settings.pinnedHomeLocation.map(coordinates) ?? "Right-click the map to set your location"
        case .locationServices: locationServices(model.homeLocationState)
        }
    }

    static func locationServices(_ state: HomeLocatorState?) -> String? {
        switch state {
        case .located?: "Located"
        case .locating?, nil: "Locating…"
        case .notDetermined?: "Waiting for permission"
        case .denied?, .failed?: nil
        }
    }

    static func coordinates(_ point: GeoPoint) -> String {
        func part(_ value: Double, _ positive: String, _ negative: String) -> String {
            String(format: "%.2f° %@", abs(value), value >= 0 ? positive : negative)
        }
        return part(point.latitude, "N", "S") + ", " + part(point.longitude, "E", "W")
    }

    static func cityDatabase(_ model: AppModel) -> String {
        if case .failed(let reason) = model.cityDatabaseActivity { return reason }
        if model.settings.updateCityDatabaseMonthly, let reason = model.cityDatabaseUpdateError { return "Monthly update failed: \(reason)" }
        if let database = model.geoDatabase, database.isDownloaded {
            return "Downloaded, \(database.buildDate.formatted(.dateTime.month(.wide).year())) release"
        }
        return model.geoDatabase?.isCityLevel == true ? "Using your own city database" : "Not downloaded, locations are by country"
    }
}
