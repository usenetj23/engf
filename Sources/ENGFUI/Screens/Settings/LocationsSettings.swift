import SwiftUI
import ENGFCore

struct LocationsSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section {
                Toggle("Show approximate locations", isOn: model.setting(\.showLocations))
                    .infoHelp("Show the country or city of remote addresses in the Network Monitor, alerts and Traffic. Lookups use a database on this Mac.", more: "Shows the country, or the city where a city database is present, of remote addresses in the Network Monitor, alerts and Traffic. Lookups use a database on this Mac, so no address is sent anywhere.")
                LabeledContent {
                    Picker("Your location on the map", selection: model.setting(\.homeLocationSource)) {
                        ForEach(HomeLocationSource.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                        .infoHelp("Where You is drawn on the map: the country set in Language & Region, a spot you pin, or Location Services. Location Services needs location permission, and the position is rounded to about a kilometer and never stored.", more: "Chooses where You is drawn on the map: the country set in Language & Region, a spot you pin on the map, or Location Services. Location Services needs location permission, and the position is rounded to about a kilometer and never stored.")
                    .labelsHidden()
                    .fixedSize()
                } label: {
                    Text("Your location on the map")
                    if let status = homeLocationStatus { Text(status) }
                }
                .help("Where You is drawn on the map: the country set in Language & Region, a spot you pin on the map, or Location Services. Location Services needs location permission, and the position is rounded to about a kilometer and never stored.")
                if model.settings.homeLocationSource == .locationServices {
                    switch model.homeLocationState {
                    case .denied?:
                        LabeledContent("Location access is off") {
                            Button("Open Settings…") { model.openLocationPrivacySettings() }
                                .help("Open the location privacy pane in System Settings")
                        }
                        .help("Location Services is off for eNGF or for the whole Mac, so the map cannot place you with it. Turn it on in System Settings, Privacy and Security, Location Services.")
                    case .failed?:
                        LabeledContent("Location unavailable") {
                            Button("Try Again") { model.refreshLocationServicesFix() }
                                .help("Ask for the location again")
                        }
                        .help("Location Services could not find a position. Try Again asks for it once more.")
                    default: EmptyView()
                    }
                }
            }
            Section {
                LabeledContent("Location database") {
                    Text(model.geoDatabaseDescription ?? "None loaded").foregroundStyle(.secondary)
                }
                .help("The database eNGF reads on this Mac to turn remote addresses into countries or cities. No address is sent anywhere for this.")
                if model.canDownloadCityDatabase {
                    LabeledContent {
                        HStack(spacing: Theme.Spacing.s) {
                            CityDatabaseActions()
                                .help("Download or update the DB-IP City Lite database from download.db-ip.com. Locations then show cities.")
                            if model.hasDownloadedCityDatabase && !model.isDownloadingCityDatabase {
                                Button("Remove") { model.removeCityDatabase() }
                                    .help("Delete the downloaded city database")
                            }
                        }
                    } label: {
                        Text("City database")
                        Text(cityDatabaseStatus)
                    }
                    .help("The DB-IP City Lite database that makes locations show cities. Download and update connect to download.db-ip.com, and eNGF sends no addresses there. Without it locations are by country.")
                    Toggle("Update the city database monthly", isOn: model.setting(\.updateCityDatabaseMonthly))
                        .disabled(!model.hasDownloadedCityDatabase)
                        .infoHelp("Fetch the new DB-IP City Lite release each month from download.db-ip.com. Needs the city database to be downloaded first. Off by default.", more: "Downloads each new monthly DB-IP City Lite release from download.db-ip.com. Needs the city database to be downloaded first. No addresses are sent. Off by default.")
                }
                if model.canDownloadCityDatabase {
                    LabeledContent {
                        Button(model.isUpdatingCountryDatabase ? "Updating…" : "Update Now") {
                            Task { await model.updateCountryDatabase() }
                        }
                        .disabled(model.isUpdatingCountryDatabase)
                        .help("Download the DB-IP country and network owner databases now from download.db-ip.com. Location rules and the owner shown on alerts use them.")
                    } label: {
                        Text("Country and network owner databases")
                        Text(countryDatabaseStatus)
                    }
                    .help("The DB-IP country and network owner databases used by location rules and by the owner shown on alerts. Update Now connects to download.db-ip.com. Without them location rules match nothing.")
                    Toggle("Update these databases monthly", isOn: model.setting(\.updateCountryDatabaseMonthly))
                        .infoHelp("Fetch the new DB-IP Country Lite release each month from download.db-ip.com. Location rules are evaluated with it. Off by default.", more: "Downloads each new monthly DB-IP Country Lite release from download.db-ip.com. Location rules are evaluated with it. Off by default.")
                }
                LabeledContent {
                    Button("Reveal in Finder") { model.revealGeoIPFolder() }
                        .help("Show the folder where eNGF looks for your own city-level .mmdb database")
                } label: {
                    Text("Your own database")
                    Text("Put a city-level .mmdb file in this folder")
                }
                .help("A city-level .mmdb database of your own, read from this folder on this Mac, can be used instead of the downloaded one. Reveal in Finder opens the folder.")
            } header: {
                Text("Database")
            } footer: {
                Text("IP geolocation by DB-IP (CC BY 4.0), map by Natural Earth, flags by flag-icons (MIT).").font(.caption)
            }
            .settingsAnchor("Database")
        }
        .formStyle(.grouped)
    }

    private var homeLocationStatus: String? {
        switch model.settings.homeLocationSource {
        case .region:
            return model.regionHomeLocationName ?? "No country set in Language & Region"
        case .pinned:
            return model.settings.pinnedHomeLocation.map(Self.coordinates) ?? "Right-click the map to set your location"
        case .locationServices:
            switch model.homeLocationState {
            case .located?: return "Located"
            case .locating?, nil: return "Locating…"
            case .notDetermined?: return "Waiting for permission"
            case .denied?, .failed?: return nil
            }
        }
    }

    private static func coordinates(_ p: GeoPoint) -> String {
        let lat = String(format: "%.2f° %@", abs(p.latitude), p.latitude >= 0 ? "N" : "S")
        let lon = String(format: "%.2f° %@", abs(p.longitude), p.longitude >= 0 ? "E" : "W")
        return "\(lat), \(lon)"
    }

    private var countryDatabaseStatus: String {
        if let reason = model.countryDatabaseError { return "Update failed: \(reason)" }
        guard let built = model.countryDatabaseDate else { return "None loaded, location rules match nothing" }
        return "\(built.formatted(.dateTime.month(.wide).year())) release"
    }

    private var cityDatabaseStatus: String {
        if case .failed(let reason) = model.cityDatabaseActivity { return reason }
        if let reason = model.cityDatabaseUpdateError, model.settings.updateCityDatabaseMonthly { return "Monthly update failed: \(reason)" }
        guard let db = model.geoDatabase, db.isDownloaded else {
            return model.geoDatabase?.isCityLevel == true ? "Using your own city database" : "Not downloaded, locations are by country"
        }
        return "Downloaded, \(db.buildDate.formatted(.dateTime.month(.wide).year())) release"
    }
}
