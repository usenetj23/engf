import Foundation

public struct LanDescription: Sendable, Codable, Hashable {
    public var name: String?
    public var vendor: String?
    public var kind: String?
    public var model: String?
    public var os: String?

    public init(name: String? = nil, vendor: String? = nil, kind: String? = nil, model: String? = nil, os: String? = nil) {
        self.name = Self.clean(name)
        self.vendor = Self.clean(vendor)
        self.kind = Self.clean(kind)
        self.model = Self.clean(model)
        self.os = Self.clean(os)
    }

    public var isEmpty: Bool { name == nil && vendor == nil && kind == nil && model == nil && os == nil }

    public static func clean(_ text: String?) -> String? {
        text.flatMap { LanAnswer.text.read(Array($0.utf8)) { $0.text() } }
    }

    public static func bonjour(serviceType: String, record: [UInt8]) -> LanDescription {
        LanAnswer.bonjourRecord.finding(record, about: serviceType)?.about ?? LanDescription()
    }
}
