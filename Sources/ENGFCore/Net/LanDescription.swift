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

    static let maximumLength = 80

    public static func clean(_ text: String?) -> String? {
        guard let text else { return nil }
        let scalars = text.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0) }
        let cleaned = String(String.UnicodeScalarView(scalars.prefix(maximumLength))).trimmingCharacters(in: .whitespaces)
        return cleaned.isEmpty ? nil : cleaned
    }

    public static func txtRecord(_ bytes: [UInt8]) -> [String: String] {
        var found: [String: String] = [:]
        var offset = 0
        while offset < bytes.count {
            let end = offset + 1 + Int(bytes[offset])
            guard end <= bytes.count else { break }
            let parts = String(decoding: bytes[(offset + 1)..<end], as: UTF8.self)
                .split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            if parts.count == 2 { found[parts[0].lowercased()] = String(parts[1]) }
            offset = end
        }
        return found
    }

    public static func bonjour(serviceType: String, txt: [String: String]) -> LanDescription {
        let type = BonjourBrowsePlan.normalized(serviceType: serviceType) ?? serviceType
        let hint = BonjourServiceKind.classify(serviceType: type)
        let model = txt["model"] ?? txt["am"] ?? txt["ty"] ?? txt["md"]
        let apple = model.flatMap(appleKind)
        return LanDescription(vendor: apple != nil ? "Apple" : txt["usb_mfg"],
                              kind: apple?.kind ?? (hint == .other || hint == .ssh ? nil : hint.kindHint),
                              model: model,
                              os: txt["osvers"].map { version in apple.map { "\($0.system) \(version)" } ?? version })
    }

    private static func appleKind(_ model: String) -> (kind: String, system: String)? {
        let kinds = [("MacBook", "Mac", "macOS"), ("Macmini", "Mac", "macOS"), ("MacPro", "Mac", "macOS"), ("iMac", "Mac", "macOS"),
                     ("Mac", "Mac", "macOS"), ("AppleTV", "Apple TV", "tvOS"), ("AudioAccessory", "HomePod", "HomePod"),
                     ("iPhone", "iPhone", "iOS"), ("iPad", "iPad", "iPadOS")]
        return kinds.first { model.hasPrefix($0.0) }.map { ($0.1, $0.2) }
    }
}
