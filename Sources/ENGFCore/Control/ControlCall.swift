import ENGFRust
import Foundation

enum ControlLibrary: UInt8 {
    case catalog, request, check, explain, seconds, weekdays, windows, list, gate, settings, value, loosens, find, audit, notice, policies, reason, advice, alias

    #if DEBUG
    @TaskLocal static var stands: @Sendable (ControlLibrary) -> [UInt8]? = { _ in nil }
    #endif

    func ask(_ write: (inout RuleWire) -> Void = { _ in }) -> WireReader? {
        #if DEBUG
        if let answer = Self.stands(self) { return answer.isEmpty ? nil : WireReader(answer) }
        #endif
        let answer = RuleWire.written(write).read { block, count in WireReader.filled { engf_control(rawValue, block, count, $0, $1) } }
        return answer.isEmpty ? nil : WireReader(answer)
    }

    func judge(_ write: (inout RuleWire) -> Void) -> Result<WireReader, ControlCall.Problem> {
        guard var answer = ask(write), let refused = answer.flag() else { return .failure(.unknown) }
        return refused ? .failure(.init(message: answer.text() ?? "")) : .success(answer)
    }
}

public struct ControlCall: Codable, Equatable, Sendable {
    public var path: [String]
    public var arguments: [String]
    public var options: [String: [String]]
    public var json: Bool

    public init(path: [String], arguments: [String] = [], options: [String: [String]] = [:], json: Bool = false) {
        self.path = path; self.arguments = arguments; self.options = options; self.json = json
    }

    public func option(_ name: String) -> String? { options[name]?.last }

    public struct Problem: Error, Equatable, Sendable {
        public var message: String
        static let unknown = Problem(message: "Unknown command.")
    }

    public func checked() -> Result<ControlCommandSpec, Problem> {
        ControlLibrary.check.judge(write).flatMap { answer in
            var answer = answer
            guard let place = answer.number(UInt32.self), let spec = ControlCatalog.specs.dropFirst(Int(place)).first,
                  spec.path == path else { return .failure(.unknown) }
            return .success(spec)
        }
    }

    func write(_ wire: inout RuleWire) {
        wire.list(path) { $0.exactText($1) }
        wire.list(arguments) { $0.exactText($1) }
        wire.list(options.sorted { $0.key < $1.key }) { wire, option in
            wire.exactText(option.key)
            wire.list(option.value) { $0.exactText($1) }
        }
        wire.flag(json)
    }

    init?(_ wire: inout WireReader) {
        guard let path = wire.list({ $0.text() }), let arguments = wire.list({ $0.text() }), let options = wire.list({ wire -> (String, [String])? in
            guard let name = wire.text(), let values = wire.list({ $0.text() }) else { return nil }
            return (name, values)
        }), let json = wire.flag() else { return nil }
        self.init(path: path, arguments: arguments, options: Dictionary(options) { $0 + $1 }, json: json)
    }
}

public enum ControlAccess: UInt8, Sendable {
    case read
    case history
    case change
}

public struct ControlCommandSpec: Equatable, Sendable {
    public let path: [String]
    public let access: ControlAccess
    public let takesFile: Bool
    public let needsFile: Bool
    public let mayLoosen: Bool
}

public enum ControlCatalog {
    public static let specs: [ControlCommandSpec] = {
        var answer = ControlLibrary.catalog.ask()
        return answer?.list { wire in
            guard let path = wire.list({ $0.text() }), let access = wire.number(UInt8.self).flatMap(ControlAccess.init), let takesFile = wire.flag(),
                  let needsFile = wire.flag(), let mayLoosen = wire.flag() else { return nil }
            return ControlCommandSpec(path: path, access: access, takesFile: takesFile, needsFile: needsFile, mayLoosen: mayLoosen)
        } ?? []
    }()

    public static func spec(exactly path: [String]) -> ControlCommandSpec? { specs.first { $0.path == path } }
}

public enum ControlExit {
    public static let success: Int32 = 0
    public static let failed: Int32 = 1
    public static let usage: Int32 = 64
    public static let notFound: Int32 = 66
    public static let unavailable: Int32 = 69
    public static let tryLater: Int32 = 75
    public static let refused: Int32 = 77
}
