import Foundation

public struct MCPHint: Sendable, Codable, Hashable, Identifiable {
    public enum Kind: UInt8, Sendable, Codable, CaseIterable {
        case package, image, plainHTTP, plainHTTPLocal, keyInEnvironment, keyInHeader, keyInArgument, keyInArgumentAt, keyInAddress
        case wholeDisk, wholeHome, keyInField
    }

    public var kind: Kind
    public var detail: String

    public init(kind: Kind, detail: String) { self.kind = kind; self.detail = detail }

    public var id: String { "\(kind.rawValue)|\(detail)" }

    public var text: String {
        switch kind {
        case .package: stored("Package without a fixed version: \(detail)")
        case .image: stored("Container image without a fixed digest: \(detail)")
        case .plainHTTP: stored("Address without encryption (HTTP): \(detail)")
        case .plainHTTPLocal: stored("Address without encryption (HTTP) in the local network: \(detail)")
        case .keyInEnvironment: stored("Key written in the settings file, environment variable \(detail)")
        case .keyInHeader: stored("Key written in the settings file, header \(detail)")
        case .keyInArgument: stored("Key written in the settings file, option \(detail)")
        case .keyInArgumentAt where detail == "0": stored("Key written in the settings file, in the command")
        case .keyInArgumentAt: stored("Key written in the settings file, argument \(detail)")
        case .keyInAddress: stored("Key written in the settings file, in the address")
        case .wholeDisk: stored("Folder given: \(detail) (whole disk)")
        case .wholeHome: stored("Folder given: \(detail) (whole home folder)")
        case .keyInField: stored("Key written in the settings file, field \(detail)")
        }
    }
}

extension MCPHint {
    init?(_ reader: inout WireReader) {
        guard let kind = reader.number(UInt8.self).flatMap(Kind.init), let detail = reader.text() else { return nil }
        self.init(kind: kind, detail: detail)
    }
}
