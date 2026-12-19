import Foundation

public struct GeoPoint: Sendable, Hashable, Codable {
    public var longitude: Double
    public var latitude: Double

    public init(longitude: Double, latitude: Double) {
        (self.longitude, self.latitude) = (longitude, latitude)
    }
}

public struct CountryShape: Sendable, Identifiable, Hashable {
    public var code: String
    public var name: String
    public var continent: String
    public var rings: [[GeoPoint]]
    public var labelPoint: GeoPoint

    public var id: String { code }
}

public struct WorldMap: Sendable {
    public enum LoadError: Error, Equatable { case notAFeatureCollection }

    public static let empty = WorldMap(countries: [])

    public let countries: [CountryShape]
    private let firstByCode: [String: CountryShape]

    public init(countries: [CountryShape]) {
        self.countries = countries
        firstByCode = Dictionary(countries.map { ($0.code, $0) }) { first, _ in first }
    }

    public init(url: URL) throws {
        try self.init(geoJSON: Data(contentsOf: url))
    }

    public init(geoJSON data: Data) throws {
        let collection: NaturalEarthFile
        do {
            collection = try JSONDecoder().decode(NaturalEarthFile.self, from: data)
        } catch {
            _ = try JSONSerialization.jsonObject(with: data)
            throw LoadError.notAFeatureCollection
        }
        self.init(countries: collection.features.compactMap(\.shape))
    }

    public var isEmpty: Bool { countries.isEmpty }

    public func country(code: String) -> CountryShape? { firstByCode[code.uppercased()] }
}


private struct NaturalEarthFile: Decodable {
    let features: [NaturalEarthFeature]
}

private struct NaturalEarthFeature: Decodable {
    private enum Field: Decodable {
        case text(String), number(Double), unused

        init(from decoder: Decoder) throws {
            let single = try decoder.singleValueContainer()
            self = (try? single.decode(String.self)).map(Field.text)
                ?? (try? single.decode(Double.self)).map(Field.number)
                ?? .unused
        }
    }

    private enum Part: String, CodingKey { case properties, geometry }
    private enum ShapePart: String, CodingKey { case type, coordinates }

    private let fields: [String: Field]?
    private let outlines: [[GeoPoint]]

    init(from decoder: Decoder) throws {
        let feature = try decoder.container(keyedBy: Part.self)
        fields = try? feature.decodeIfPresent([String: Field].self, forKey: .properties)
        let shape = try? feature.nestedContainer(keyedBy: ShapePart.self, forKey: .geometry)
        let polygons: [[[[Double]]]] = switch try? shape?.decode(String.self, forKey: .type) {
        case "Polygon": [(try? shape?.decode([[[Double]]].self, forKey: .coordinates)) ?? []]
        case "MultiPolygon": (try? shape?.decode([[[[Double]]]].self, forKey: .coordinates)) ?? []
        default: []
        }
        outlines = polygons.compactMap { polygon in
            guard let outer = polygon.first, outer.count >= 3 else { return nil }
            return outer.compactMap { $0.count >= 2 ? GeoPoint(longitude: $0[0], latitude: $0[1]) : nil }
        }
    }

    private func text(_ key: String) -> String? {
        guard case .text(let value)? = fields?[key], !value.isEmpty, value != "-99" else { return nil }
        return value
    }

    private func number(_ key: String) -> Double? {
        if case .number(let value)? = fields?[key] { value } else { nil }
    }

    var shape: CountryShape? {
        guard fields != nil, let largest = outlines.max(by: { $0.count < $1.count }),
              let code = text("ISO_A2_EH") ?? text("ISO_A2") ?? text("ADM0_A3") else { return nil }
        let given = number("LABEL_X").flatMap { x in number("LABEL_Y").map { GeoPoint(longitude: x, latitude: $0) } }
        return CountryShape(code: code.uppercased(), name: text("NAME") ?? code, continent: text("CONTINENT") ?? "",
                            rings: outlines, labelPoint: given ?? areaCentre(largest))
    }
}

private func areaCentre(_ ring: [GeoPoint]) -> GeoPoint {
    var doubleArea = 0.0, weightedX = 0.0, weightedY = 0.0
    for (index, a) in ring.enumerated() {
        let b = ring[(index + 1) % ring.count]
        let cross = a.longitude * b.latitude - b.longitude * a.latitude
        doubleArea += cross
        weightedX += (a.longitude + b.longitude) * cross
        weightedY += (a.latitude + b.latitude) * cross
    }
    if abs(doubleArea) > 1e-9 {
        return GeoPoint(longitude: weightedX / (3 * doubleArea), latitude: weightedY / (3 * doubleArea))
    }
    let count = Double(max(ring.count, 1))
    return GeoPoint(longitude: ring.map(\.longitude).reduce(0, +) / count, latitude: ring.map(\.latitude).reduce(0, +) / count)
}
