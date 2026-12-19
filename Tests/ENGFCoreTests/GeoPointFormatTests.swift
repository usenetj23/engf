import Foundation
import Testing
@testable import ENGFCore

@Suite("GeoPoint format") struct GeoPointFormatTests {
    static let saved = #"{"latitude":52.23,"longitude":21.01}"#

    @Test func encodesAsBefore() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let json = try encoder.encode(GeoPoint(longitude: 21.01, latitude: 52.23))
        #expect(String(decoding: json, as: UTF8.self) == Self.saved)
    }

    @Test func decodesWhatWasSaved() throws {
        let point = try JSONDecoder().decode(GeoPoint.self, from: Data(Self.saved.utf8))
        #expect(point == GeoPoint(longitude: 21.01, latitude: 52.23))
    }
}
