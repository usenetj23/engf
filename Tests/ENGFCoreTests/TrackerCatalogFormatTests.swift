import Foundation
import Testing
@testable import ENGFCore

@Suite struct TrackerCatalogFormatTests {
    static let file = """
    {"version": 7, "companies": [
      {"name": "Ads Co", "trackers": [
        {"name": "Pixel", "category": "advertising", "domains": ["Pixel.Example", "ads.example"], "offListDomains": ["adsco.example"]},
        {"name": "Push", "category": "messaging", "domains": ["push.example"], "needed": true}]},
      {"name": "Metrics", "trackers": [
        {"name": "Count", "category": "analytics", "domains": ["ads.example", "count.example"]},
        {"name": "Crash", "category": "crashReporting"}]}]}
    """

    @Test func readsTheBundledFormat() throws {
        let catalog = try TrackerCatalog(data: Data(Self.file.utf8))
        #expect(catalog.version == 7 && !catalog.isEmpty)
        #expect(catalog.trackers.map(\.id) == ["Ads Co|Pixel", "Ads Co|Push", "Metrics|Count", "Metrics|Crash"])
        #expect(catalog.trackers[0].domains == ["pixel.example", "ads.example"])
        #expect(catalog.trackers[0].offListDomains == ["adsco.example"])
        #expect(catalog.trackers[1].isNeeded && !catalog.trackers[0].isNeeded)
        #expect(catalog.trackers[3].domains.isEmpty && catalog.trackers[3].category == .crashReporting)
        #expect(throws: (any Error).self) { try TrackerCatalog(data: Data(#"{"version":1}"#.utf8)) }
    }

    @Test func matchesTheLongestDomainAndTheFirstOwner() throws {
        let catalog = try TrackerCatalog(data: Data(Self.file.utf8))
        #expect(catalog.match(host: "a.b.ADS.example")?.tracker.id == "Ads Co|Pixel")
        #expect(catalog.match(host: "a.b.ADS.example")?.domain == "ads.example")
        #expect(catalog.match(host: "www.adsco.example")?.domain == "adsco.example")
        #expect(catalog.match(host: "count.example")?.tracker.name == "Count")
        #expect(catalog.match(host: "example") == nil && catalog.match(host: nil) == nil && catalog.match(host: "") == nil)
        #expect(catalog.match(host: "10.0.0.1") == nil && catalog.match(host: "other.example") == nil)
    }

    @Test func listsWhatAppsDoNotNeed() throws {
        let catalog = try TrackerCatalog(data: Data(Self.file.utf8))
        #expect(catalog.blocklistEntries.map(\.value) == ["*.pixel.example", "*.ads.example", "*.count.example"])
        #expect(catalog.trackers[0].isListed("ads.example") && !catalog.trackers[1].isListed("push.example"))
        let list = catalog.makeList(enabled: true, updatedAt: Date(timeIntervalSince1970: 5), sortOrder: 2)
        #expect(list.id == TrackerCatalog.listID && list.name == "Known Trackers" && list.source == .builtIn(version: 7))
        #expect(list.isEnabled && list.sortOrder == 2 && list.entries.count == 3)
        #expect(TrackerCategory.allTitles == ["Analytics", "Advertising", "Crash reporting", "Location", "Messaging"])
    }
}

extension TrackerCategory {
    static var allTitles: [String] {
        [TrackerCategory.analytics, .advertising, .crashReporting, .location, .messaging].map(\.title)
    }
}
