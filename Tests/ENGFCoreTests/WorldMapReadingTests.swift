import CryptoKit
import Foundation
import Testing
@testable import ENGFCore

@Suite("World map reading") struct WorldMapReadingTests {
    static let file = GeoIPTests.root.appendingPathComponent("Resources/Map/ne_110m_admin_0_countries.geojson")

    static func digest(_ map: WorldMap) -> String {
        let text = map.countries.map { c in
            let rings = c.rings.map { $0.map { "\($0.longitude),\($0.latitude)" }.joined(separator: " ") }.joined(separator: "|")
            return "\(c.code);\(c.name);\(c.continent);\(c.labelPoint.longitude),\(c.labelPoint.latitude);\(rings)"
        }.joined(separator: "\n")
        return SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    @Test func bundledMapReadsAsBefore() throws {
        let map = try WorldMap(url: Self.file)
        #expect(map.countries.count == 177)
        #expect(Self.digest(map) == "e42e30279ce0b8999cc09772d5a2dea3a9fc5962fba93c1247d5f06255fb151b")
    }

    @Test func oddFeatures() throws {
        let json = """
        {"type":"FeatureCollection","features":[
          {"properties":{"ISO_A2_EH":"-99","ISO_A2":"pl","NAME":"Poland","CONTINENT":"Europe","LABEL_X":19.5,"LABEL_Y":52},
           "geometry":{"type":"Polygon","coordinates":[[[14,49],[24,49],[24,55],[14,55]]]}},
          {"properties":{"ADM0_A3":"KOS","NAME":7},
           "geometry":{"type":"MultiPolygon","coordinates":[[[[0,0],[2,0],[2,2],[0,2]]],[[[5,5],[6,5],[6]]]]}},
          {"properties":{"ISO_A2":"PL","NAME":"Second"},"geometry":{"type":"Polygon","coordinates":[[[1,1],[2,1],[2,2]]]}},
          {"properties":{"NAME":"No code"},"geometry":{"type":"Polygon","coordinates":[[[1,1],[2,1],[2,2]]]}},
          {"properties":{"ISO_A2":"XX"},"geometry":{"type":"Point","coordinates":[1,1]}},
          {"geometry":{"type":"Polygon","coordinates":[[[1,1],[2,1],[2,2]]]}},
          {"properties":{"ISO_A2":"YY"},"geometry":{"type":"Polygon","coordinates":[[[1,1],[2,1]]]}},
          {"properties":{"ISO_A2":"ZZ"},"geometry":{"type":"Polygon","coordinates":[[[3,3],[3,3],[3,3]]]}}
        ]}
        """
        let map = try WorldMap(geoJSON: Data(json.utf8))
        #expect(map.countries.map(\.code) == ["PL", "KOS", "PL", "ZZ"])
        let poland = try #require(map.country(code: "pl"))
        #expect(poland.name == "Poland" && poland.continent == "Europe")
        #expect(poland.labelPoint == GeoPoint(longitude: 19.5, latitude: 52))
        let kosovo = try #require(map.country(code: "KOS"))
        #expect(kosovo.name == "KOS" && kosovo.continent == "")
        #expect(kosovo.rings.count == 2 && kosovo.rings[1].count == 2)
        #expect(kosovo.labelPoint == GeoPoint(longitude: 1, latitude: 1))
        #expect(map.country(code: "ZZ")?.labelPoint == GeoPoint(longitude: 3, latitude: 3))
        #expect(map.country(code: "YY") == nil)
    }

    @Test func refusesOtherFiles() {
        #expect(throws: WorldMap.LoadError.notAFeatureCollection) { try WorldMap(geoJSON: Data("{\"a\":1}".utf8)) }
        #expect(throws: (any Error).self) { try WorldMap(geoJSON: Data("not json".utf8)) }
        #expect(WorldMap.empty.isEmpty)
    }
}
