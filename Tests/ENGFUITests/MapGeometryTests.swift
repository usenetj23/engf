import Foundation
import CoreGraphics
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Map") struct MapGeometryTests {
    static let worldMap: WorldMap = {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return (try? WorldMap(url: root.appendingPathComponent("Resources/Map/ne_110m_admin_0_countries.geojson"))) ?? .empty
    }()
    static let size = CGSize(width: 720, height: 284)

    @Test func invalidCoordinatesAreNoPlace() {
        #expect(!HomeLocation.isValid(GeoPoint(longitude: 10, latitude: .nan)))
        #expect(!HomeLocation.isValid(GeoPoint(longitude: .infinity, latitude: 10)))
        #expect(!HomeLocation.isValid(GeoPoint(longitude: 0, latitude: 120)))
        let nowhere = [GeoPoint(longitude: 10, latitude: .nan), GeoPoint(longitude: 0, latitude: 0)]
        #expect(GlobeMesh.fitting(nowhere, width: Self.size.width, height: Self.size.height, closest: 12) == nil)
    }

    @Test func theFlatMapCoversTheView() throws {
        let size = Self.size
        #expect(GlobeMesh.flatScale(width: size.width, height: size.height) == 2)
        let whole = GlobeCamera(longitude: 90, latitude: -40, zoom: 1, flatness: 1).clamped(in: size)
        #expect(whole.longitude == 0 && whole.latitude == 13 && whole.zoom == 1)
        let corner = GlobeCamera(longitude: 179, latitude: 89, zoom: 4, flatness: 1).clamped(in: size)
        #expect(corner.longitude == 135 && corner.latitude == 66.25)
        let flat = GlobeCamera(longitude: 0, latitude: 0, zoom: 1, flatness: 1)
        let cities = [GeoPoint(longitude: 2.35, latitude: 48.86), GeoPoint(longitude: 13.4, latitude: 52.5)]
        let fitted = try #require(flat.fitting(cities, in: size, closest: 12))
        #expect(fitted.zoom > 1 && fitted.zoom <= 12)
        for city in cities {
            let point = try #require(fitted.point(of: city, in: size))
            #expect(CGRect(origin: .zero, size: size).contains(point))
        }
        #expect(flat.fitting([GeoPoint(longitude: 13.4, latitude: 52.5)], in: size, closest: 6)?.zoom == 6)
    }


    @Test func aClickFindsTheCountry() throws {
        try #require(!Self.worldMap.isEmpty)
        let mesh = GlobeMesh(Self.worldMap)
        func code(lat: Double, lon: Double) -> String? { mesh.countryCode(at: GeoPoint(longitude: lon, latitude: lat)) }
        #expect(code(lat: 39, lon: -98) == "US")
        #expect(code(lat: 51, lon: 10) == "DE")
        #expect(code(lat: -25, lon: 133) == "AU")
        #expect(code(lat: 0, lon: -30) == nil)
        #expect(code(lat: -29.6, lon: 28.2) == "LS")
        #expect(code(lat: -30.5, lon: 24) == "ZA")
    }

    @Test(arguments: [0.0, 1.0]) func thePlaceUnderAPointIsTheOneDrawnThere(flatness: Double) throws {
        let size = Self.size, camera = GlobeCamera(longitude: 12, latitude: 30, zoom: 3, flatness: flatness).clamped(in: size)
        let berlin = GeoPoint(longitude: 13.4, latitude: 42)
        let point = try #require(camera.point(of: berlin, in: size))
        let found = try #require(camera.place(at: point, in: size))
        #expect(abs(found.longitude - berlin.longitude) < 1e-6 && abs(found.latitude - berlin.latitude) < 1e-6)
        let nearer = camera.zoomed(by: 1.1, about: point, in: size)
        let after = try #require(nearer.point(of: berlin, in: size))
        #expect(hypot(after.x - point.x, after.y - point.y) < 3)
    }

    @Test func theFarSideOfTheGlobeIsNotThere() {
        let globe = GlobeCamera(longitude: 0, latitude: 0), size = Self.size
        #expect(globe.point(of: GeoPoint(longitude: 180, latitude: 0), in: size) == nil)
        #expect(globe.place(at: .zero, in: size) == nil)
        #expect(GlobeCamera.turn(from: 170, to: -170) == 20)
    }

    @Test func flagsOnlyForTwoLetterCodes() {
        #expect(CountryFlagLibrary.key(for: "US") == "us")
        #expect(CountryFlagLibrary.key(for: "de") == "de")
        #expect(CountryFlagLibrary.key(for: "LAN") == nil)
        #expect(CountryFlagLibrary.key(for: "U1") == nil)
        #expect(CountryFlagLibrary.key(for: "") == nil)
    }

    @MainActor @Test func bundledFlagsLoad() throws {
        let url = try #require(Self.bundledFlags())
        let flags = CountryFlagLibrary(url: url)
        let us = try #require(flags.image(for: "US"))
        #expect(us.representations.first?.pixelsWide == 120 && us.representations.first?.pixelsHigh == 90)
        #expect(flags.image(for: "vn") != nil)
        #expect(flags.flag(for: "vn")?.isRectangular == true)
        #expect(flags.flag(for: "np")?.isRectangular == false)
        #expect(flags.image(for: "??") == nil)
        #expect(CountryFlagLibrary.empty.image(for: "US") == nil)
    }

    static func bundledFlags() -> URL? {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<4 {
            dir.deleteLastPathComponent()
            let url = dir.appendingPathComponent("Resources/Flags/flags.json")
            if FileManager.default.fileExists(atPath: url.path) { return url }
        }
        return nil
    }

    static let app = AppIdentity(name: "Chat", bundleID: "com.example.chat", path: "/Applications/Chat.app/Contents/MacOS/Chat", signing: .apple)
    static let other = AppIdentity(name: "Browser", bundleID: "com.example.browser", path: "/Applications/Browser.app/Contents/MacOS/Browser", signing: .apple)

    static func flow(_ app: AppIdentity, host: String, geo: GeoLocation?, deny: Bool = false, count: Int = 1, bytes: UInt64 = 0) -> Connection {
        let ep = Endpoint(host: host, ip: "203.0.113.1", port: 443, transport: .tcp, geo: geo)
        let verdict = Verdict(action: deny ? .deny : .allow, source: .modeDefault(.alert), reason: "test")
        var flow = Connection(app: app, endpoint: ep, state: deny ? .blocked : .established, bytesSent: bytes, bytesReceived: 0, connectionCount: count, verdict: verdict)
        flow.startCountingRefusals()
        return flow
    }

    static let ashburn = GeoLocation(city: "Ashburn", country: "United States", countryCode: "US", latitude: 39, longitude: -77.5)
    static let seattle = GeoLocation(city: "Seattle", country: "United States", countryCode: "US", latitude: 47.6, longitude: -122.3)
    static let germany = GeoLocation(country: "Germany", countryCode: "DE", latitude: 51, longitude: 10)

    @Test func aggregateSplitsByVerdictAndSkipsLocal() throws {
        let flows = [
            Self.flow(Self.app, host: "a.example", geo: Self.ashburn, count: 5, bytes: 100),
            Self.flow(Self.app, host: "b.example", geo: Self.seattle, deny: true, count: 2, bytes: 10),
            Self.flow(Self.other, host: "c.example", geo: Self.germany, count: 3, bytes: 7),
            Self.flow(Self.other, host: "lan.example", geo: .local),
            Self.flow(Self.other, host: "nowhere.example", geo: nil),
        ]
        let all = MapAggregate.make(from: ConnectionSums(flows))
        #expect(all.countries.map(\.countryCode) == ["US", "DE"])
        #expect(all.stat(for: "US")?.connections == 7 && all.stat(for: "US")?.denied == 2 && all.stat(for: "US")?.bytes == 110)
        #expect(all.pins.count == 3)
        #expect(all.pins.first { $0.city == "Seattle" }?.allDenied == true)

        let denied = MapAggregate.make(from: ConnectionSums(flows.filter(\.isDenied)))
        #expect(denied.countries.map(\.countryCode) == ["US"])
        #expect(denied.stat(for: "US")?.connections == 2 && denied.stat(for: "US")?.bytes == 10)

        let allowed = MapAggregate.make(from: ConnectionSums(flows.filter { !$0.isDenied }))
        #expect(allowed.stat(for: "US")?.connections == 5 && allowed.stat(for: "US")?.denied == 0)

        let oneApp = MapAggregate.make(from: ConnectionSums(flows.filter { $0.app.id == Self.other.id }))
        #expect(oneApp.countries.map(\.countryCode) == ["DE"])
    }

    @Test func allMatchesTheModelQueries() {
        let m = AppModel.preview
        for f in [Self.flow(Self.app, host: "a.example", geo: Self.ashburn, count: 3, bytes: 5),
                  Self.flow(Self.other, host: "b.example", geo: Self.germany, deny: true, count: 2, bytes: 9)] {
            m.handle(.opened(f))
        }
        m.refreshConnections()
        let agg = MapAggregate.make(from: ConnectionSums(m.connectionsInRange(.h24)))
        #expect(agg.countries == m.countryStats())
        #expect(agg.pins.map(\.countryCode) == ["US", "DE"])
    }


    static let springfieldIL = GeoLocation(city: "Springfield", country: "United States", countryCode: "US", latitude: 39.8, longitude: -89.6, region: "Illinois")
    static let springfieldMA = GeoLocation(city: "Springfield", country: "United States", countryCode: "US", latitude: 42.1, longitude: -72.6, region: "Massachusetts")
    static let paris = GeoLocation(city: "Paris", country: "France", countryCode: "FR", latitude: 48.86, longitude: 2.35, region: "Île-de-France")
    static let lyon = GeoLocation(city: "Lyon", country: "France", countryCode: "FR", latitude: 45.76, longitude: 4.84, region: "Auvergne-Rhône-Alpes")

    @Test func sameNamedCitiesInDifferentRegionsStayApart() {
        let flows = [Self.flow(Self.app, host: "a.example", geo: Self.springfieldIL, count: 2),
                     Self.flow(Self.other, host: "b.example", geo: Self.springfieldMA, count: 1),
                     Self.flow(Self.other, host: "c.example", geo: Self.springfieldMA, count: 4)]
        let agg = MapAggregate.make(from: ConnectionSums(flows))
        #expect(agg.pins.count == 2)
        #expect(agg.pins.map(\.placeName) == ["Springfield, Massachusetts", "Springfield, Illinois"])
        #expect(agg.pinApps[Self.springfieldMA.id] == 1 && agg.countryApps["US"] == 2)
        #expect(agg.cities(in: "US").count == 2 && agg.cities(in: "FR").isEmpty)
    }

    @Test func selectionNarrowsToACity() {
        let inParis = Self.flow(Self.app, host: "a.example", geo: Self.paris)
        let inLyon = Self.flow(Self.app, host: "b.example", geo: Self.lyon)
        let inBerlin = Self.flow(Self.app, host: "c.example", geo: Self.germany)
        let country = MapSelection(countryCode: "FR")
        #expect(country.includes(inParis) && country.includes(inLyon) && !country.includes(inBerlin))
        let city = MapSelection(countryCode: "FR", cityID: Self.paris.id)
        #expect(city.includes(inParis) && !city.includes(inLyon))
        #expect(!MapSelection().includes(inParis))
    }

    @Test func modelClearsTheCityWhenTheCountryChanges() {
        let m = AppModel.preview
        m.selectedCountryCode = "FR"
        m.selectedCityID = Self.paris.id
        m.selectedCountryCode = "FR"
        #expect(m.selectedCityID == Self.paris.id)
        m.selectedCountryCode = "DE"
        #expect(m.selectedCityID == nil)
    }

    @Test func groupLocationNamesTheSharedCity() {
        let two = [Self.flow(Self.app, host: "a", geo: Self.paris), Self.flow(Self.other, host: "b", geo: Self.paris)]
        #expect(GroupLocation.text(for: two, groupedByCountry: false) == "Paris, FR")
        let france = [Self.flow(Self.app, host: "a", geo: Self.paris), Self.flow(Self.app, host: "b", geo: Self.lyon)]
        #expect(GroupLocation.text(for: france, groupedByCountry: false) == "France")
        #expect(GroupLocation.text(for: france, groupedByCountry: true) == "2 servers, 2 cities")
        let mixed = france + [Self.flow(Self.app, host: "c", geo: Self.germany)]
        #expect(GroupLocation.text(for: mixed, groupedByCountry: false) == "2 countries")
        #expect(GroupLocation.text(for: [Self.flow(Self.app, host: "d", geo: nil)], groupedByCountry: false) == "Unknown")
        #expect(Self.springfieldIL.placeName == "Springfield, Illinois, United States")
    }

    @Test func newDatabaseMovesHistoryToCities() {
        let m = AppModel.preview
        let saved = Self.flow(Self.app, host: "a.example", geo: Self.germany)
        m.handle(.opened(saved))
        m.refreshConnections()
        let id = m.connections[0].id
        let berlin = GeoLocation(city: "Berlin", country: "Germany", countryCode: "DE", latitude: 52.52, longitude: 13.4, region: "Land Berlin")
        m.applyLocations([id: berlin, "gone": berlin])
        #expect(m.connections[0].endpoint.geo == berlin)
        #expect(MapAggregate.make(from: ConnectionSums(Array(m.connections))).pins.map(\.city) == ["Berlin"])
    }
}
