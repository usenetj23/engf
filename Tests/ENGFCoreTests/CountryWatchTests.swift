import Foundation
import Testing
@testable import ENGFCore

@Suite("Countries new for a program") struct CountryWatchTests {
    private static let start = Date(timeIntervalSinceReferenceDate: 800_000_000)
    private static func day(_ days: Double) -> Date { start.addingTimeInterval(days * 86_400) }

    private func contact(_ code: String, day: Double, app: String = "Notes", host: String? = nil, ip: String = "203.0.113.7",
                         denied: Bool = false, direction: TrafficDirection = .outgoing) -> Connection {
        let geo = GeoLocation(city: "", country: code, countryCode: code, latitude: 0, longitude: 0)
        return Connection(app: AppIdentity(name: app, bundleID: "com.example.\(app)", path: "/Applications/\(app).app/Contents/MacOS/\(app)",
                                           signing: CodeSigning(kind: .developerID)),
                          endpoint: Endpoint(host: host ?? "\(code.lowercased()).example.org", ip: ip, port: 443, transport: .tcp, geo: geo),
                          direction: direction, firstSeen: Self.day(day),
                          verdict: Verdict(action: denied ? .deny : .allow, source: .modeDefault(.alert), reason: "test"))
    }

    private func learned(app: String = "Notes") -> CountryWatch {
        var watch = CountryWatch()
        _ = watch.observe((0 ..< 5).map { contact("DE", day: Double($0), app: app, host: "h\($0).example.org") }, now: Self.day(5))
        return watch
    }

    private func found(_ connection: Connection, day: Double = 10, app: String = "Notes") -> [SecurityAlert] {
        var watch = learned(app: app)
        _ = watch.observe([connection], now: Self.day(day))
        return watch.findings(connections: [connection], now: Self.day(day))
    }

    @Test func aNewCountryIsAFindingForADay() throws {
        var watch = learned()
        let new = contact("VN", day: 10)
        let isChanged = watch.observe([new], now: Self.day(10))
        #expect(isChanged)
        let alert = try #require(watch.findings(connections: [new], now: Self.day(10)).first)
        #expect(alert.message == "Notes connected for the first time to Vietnam (vn.example.org)")
        #expect(alert.kind == .newCountry && alert.severity == .info && alert.entity == "app:Notes" && alert.occurredAt == Self.day(10))
        let isChangedAgain = watch.observe([new], now: Self.day(10.1))
        #expect(!isChangedAgain)
        #expect(watch.findings(connections: [new], now: Self.day(11.1)).isEmpty)
    }

    @Test func whatIsKeptSurvivesALaunch() throws {
        var watch = learned()
        let new = contact("VN", day: 10)
        _ = watch.observe([new], now: Self.day(10))
        let read = try JSONDecoder().decode(CountryWatch.self, from: JSONEncoder().encode(watch))
        #expect(read == watch && read.findings(connections: [new], now: Self.day(10)).count == 1)
    }

    @Test func aWatchlistCountryIsAWarning() {
        #expect(found(contact("KP", day: 10)).first?.severity == .warning)
    }

    @Test func aKnownCountryAndAProgramStillBeingLearnedAreQuiet() {
        #expect(found(contact("DE", day: 10)).isEmpty)
        #expect(found(contact("VN", day: 6), day: 6).isEmpty)
        #expect(found(contact("VN", day: 10, app: "Fresh")).isEmpty)
    }

    @Test func connectionsThatSayNothingAreLeftOut() {
        #expect(found(contact("VN", day: 10, denied: true)).isEmpty)
        #expect(found(contact("VN", day: 10, direction: .incoming)).isEmpty)
        #expect(found(contact("VN", day: 10, ip: "104.16.1.1")).isEmpty)
        #expect(found(contact("VN", day: 10, host: "d1.cloudfront.net")).isEmpty)
        #expect(found(contact("LAN", day: 10)).isEmpty)
        #expect(found(contact("VN", day: 10, app: "Safari"), app: "Safari").isEmpty)
    }
}
