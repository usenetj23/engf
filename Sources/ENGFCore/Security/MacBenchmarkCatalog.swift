import Foundation

public struct MacBenchmarkCatalog: Sendable, Hashable, Decodable {
    public static let supportedFormat = 1

    public struct Source: Sendable, Hashable, Decodable {
        public let name: String
        public let url: String
        public let commit: String
        public let license: String
    }

    public struct Benchmark: Sendable, Hashable, Decodable {
        public let os: Int
        public let name: String
        public let version: String
    }

    public let format: Int
    public let source: Source
    public let benchmarks: [Benchmark]
    public let sections: [String: String]
    public let checks: [MacBenchmarkCheck]

    public enum LoadError: Error, Equatable {
        case unsupportedFormat(Int)
    }

    public init(data: Data) throws {
        let catalog = try JSONDecoder().decode(MacBenchmarkCatalog.self, from: data)
        guard catalog.format == Self.supportedFormat else { throw LoadError.unsupportedFormat(catalog.format) }
        self = catalog
    }

    public func benchmark(forMacOS major: Int) -> Benchmark? {
        benchmarks.filter { $0.os <= major }.max { $0.os < $1.os }
    }

    public func checks(for benchmark: Benchmark) -> [MacBenchmarkCheck] {
        checks.filter { $0.reference(for: benchmark) != nil }
    }

    public func sectionName(of check: MacBenchmarkCheck, in benchmark: Benchmark) -> String {
        guard let number = check.reference(for: benchmark)?.section else { return "" }
        return sections[String(number)] ?? ""
    }
}

public struct MacBenchmarkCheck: Sendable, Hashable, Decodable, Identifiable {
    public struct Reference: Sendable, Hashable, Decodable {
        public let cis: String
        public let level: Int

        public var section: Int? { cis.split(separator: ".").first.flatMap { Int($0) } }
    }

    public enum Hardware: String, Sendable, Hashable, Decodable {
        case appleSilicon, intel
    }

    public let id: String
    public let title: String
    public let description: String
    public let recommended: String
    public let why: String
    public let change: String
    public let pane: String?
    public let hardware: Hardware?
    public let rules: [String]
    public let references: [String: Reference]
    public let probes: [MacBenchmarkProbe]

    public var isManual: Bool { probes.isEmpty }

    public func reference(for benchmark: MacBenchmarkCatalog.Benchmark) -> Reference? {
        references[String(benchmark.os)]
    }
}

public enum MacBenchmarkValue: Sendable, Hashable, Decodable, CustomStringConvertible {
    case bool(Bool), int(Int), string(String)

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let value = try? container.decode(Bool.self) { self = .bool(value) }
        else if let value = try? container.decode(Int.self) { self = .int(value) }
        else { self = .string(try container.decode(String.self)) }
    }

    public var description: String {
        switch self {
        case .bool(let value): value ? "on" : "off"
        case .int(let value): String(value)
        case .string(let value): value
        }
    }
}

public enum MacBenchmarkTest: Sendable, Hashable, Decodable {
    case equals(MacBenchmarkValue)
    case atMost(Int)
    case atLeast(Int)
    case nonEmpty
    case absent

    private enum Key: String, CodingKey { case equals, atMost, atLeast, nonEmpty, absent }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: Key.self)
        guard container.allKeys.count == 1, let key = container.allKeys.first else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "one test expected"))
        }
        switch key {
        case .equals: self = .equals(try container.decode(MacBenchmarkValue.self, forKey: key))
        case .atMost: self = .atMost(try container.decode(Int.self, forKey: key))
        case .atLeast: self = .atLeast(try container.decode(Int.self, forKey: key))
        case .nonEmpty: self = .nonEmpty
        case .absent: self = .absent
        }
    }
}

public enum MacBenchmarkMissing: String, Sendable, Hashable, Decodable {
    case pass, fail, unreadable
}

public indirect enum MacBenchmarkProbe: Sendable, Hashable, Decodable {
    public enum Scope: String, Sendable, Hashable, Decodable {
        case managed
        case user, userHost
        case allUsers
    }

    case preference(scope: Scope, domain: String, key: String, test: MacBenchmarkTest, missing: MacBenchmarkMissing)
    case plist(path: String, key: String, test: MacBenchmarkTest, missing: MacBenchmarkMissing)
    case command(MacBenchmarkCommand, contains: [String], lacks: [String], exits: [Int32])
    case launchd(label: String, file: String)
    case files(paths: [String], present: Bool)
    case reader(String, argument: String?)
    case admin
    case anyOf([MacBenchmarkProbe])
    case allOf([MacBenchmarkProbe])

    private enum Key: String, CodingKey {
        case kind, scope, domain, key, test, missing, path, command, contains, lacks, exits, label, file, paths, expect
        case reader, argument, probes
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: Key.self)
        switch try c.decode(String.self, forKey: .kind) {
        case "preference":
            self = .preference(scope: try c.decode(Scope.self, forKey: .scope), domain: try c.decode(String.self, forKey: .domain),
                               key: try c.decode(String.self, forKey: .key), test: try c.decode(MacBenchmarkTest.self, forKey: .test),
                               missing: try c.decode(MacBenchmarkMissing.self, forKey: .missing))
        case "plist":
            self = .plist(path: try c.decode(String.self, forKey: .path), key: try c.decode(String.self, forKey: .key),
                          test: try c.decode(MacBenchmarkTest.self, forKey: .test), missing: try c.decode(MacBenchmarkMissing.self, forKey: .missing))
        case "command":
            self = .command(try c.decode(MacBenchmarkCommand.self, forKey: .command), contains: try c.decode([String].self, forKey: .contains),
                            lacks: try c.decode([String].self, forKey: .lacks), exits: try c.decode([Int32].self, forKey: .exits))
        case "launchd":
            self = .launchd(label: try c.decode(String.self, forKey: .label), file: try c.decode(String.self, forKey: .file))
        case "files":
            self = .files(paths: try c.decode([String].self, forKey: .paths), present: try c.decode(String.self, forKey: .expect) == "present")
        case "reader":
            self = .reader(try c.decode(String.self, forKey: .reader), argument: try c.decodeIfPresent(String.self, forKey: .argument))
        case "admin":
            self = .admin
        case "anyOf":
            self = .anyOf(try c.decode([MacBenchmarkProbe].self, forKey: .probes))
        case "allOf":
            self = .allOf(try c.decode([MacBenchmarkProbe].self, forKey: .probes))
        case let kind:
            throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "unknown probe \(kind)")
        }
    }
}

public enum MacBenchmarkCommand: String, Sendable, Hashable, Decodable, CaseIterable {
    case assetCacheStatus, spctlStatus, fdesetupStatus, smbGuestStatus, nfsdStatus, csrutilStatus, xprotectStatus

    public var executable: String {
        switch self {
        case .assetCacheStatus: "/usr/bin/AssetCacheManagerUtil"
        case .spctlStatus: SecurityCheckCommands.spctl
        case .fdesetupStatus: SecurityCheckCommands.fdesetup
        case .smbGuestStatus: MacSettingsReader.sysadminctl
        case .nfsdStatus: "/sbin/nfsd"
        case .csrutilStatus: SecurityCheckCommands.csrutil
        case .xprotectStatus: "/usr/bin/xprotect"
        }
    }

    public var arguments: [String] {
        switch self {
        case .assetCacheStatus, .fdesetupStatus, .nfsdStatus, .csrutilStatus, .xprotectStatus: ["status"]
        case .spctlStatus: ["--status"]
        case .smbGuestStatus: ["-smbGuestAccess", "status"]
        }
    }

    public var mergesStandardError: Bool { self == .smbGuestStatus || self == .assetCacheStatus || self == .nfsdStatus }
}
