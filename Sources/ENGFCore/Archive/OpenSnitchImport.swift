import ENGFRust
import Foundation

public enum OpenSnitchImport {
    public static let maxRules = 2_000
    public static let maxBytes = 5 * 1024 * 1024

    public struct Skipped: Sendable, Equatable {
        public let name: String
        public let reason: String
    }

    public struct Result: Sendable, Equatable {
        public var rules: [Rule]
        public var skipped: [Skipped]
    }

    private enum Problem: UInt8 {
        case action, temporary, noCondition, matchesAll, serverTwice, hostMatch, address, portTwice, port, protocolTwice, transport, operand

        func words(_ text: String) -> String {
            switch self {
            case .action: tr("unknown action")
            case .temporary: tr("temporary rule (\(String(text.prefix(20))))")
            case .noCondition: tr("no condition")
            case .matchesAll: tr("would match every application and every server")
            case .serverTwice: tr("two conditions on the server")
            case .hostMatch: tr("unsupported \(text) match on the host")
            case .address: tr("address or network not understood")
            case .portTwice: tr("two conditions on the port")
            case .port: tr("port not understood")
            case .protocolTwice: tr("two conditions on the protocol")
            case .transport: tr("protocol \(String(text.prefix(12))) not supported")
            case .operand: tr("uses \(String(text.prefix(40))), which a Mac does not have")
            }
        }
    }

    private struct Document {
        let name: String?
        let details: String
        let isEnabled: Bool
        let pattern: String?
        let problem: String?
        let action: RuleAction
        var condition: RuleCondition

        init?(_ reader: inout WireReader) {
            guard let name = reader.optionalText(), let details = reader.text(), let isEnabled = reader.flag(), let pattern = reader.optionalText(),
                  let problem = reader.optional({ left in left.number().flatMap(Problem.init).flatMap { why in left.text().map(why.words) } }),
                  let action = reader.number(UInt8.self).flatMap(RuleAction.init(wireCode:)), let server = reader.importedServer(),
                  let port = reader.importedPort(), let transport = reader.importedTransport() else { return nil }
            (self.name, self.details, self.isEnabled, self.pattern, self.problem, self.action) = (name, details, isEnabled, pattern, problem, action)
            condition = RuleCondition(server: server, port: port, transport: transport)
        }
    }

    public static func convert(_ documents: [Data], groupID: UUID, now: Date = Date()) -> Result {
        var result = Result(rules: [], skipped: [])
        for data in documents {
            guard data.count <= maxBytes else { result.skipped.append(Skipped(name: tr("A file"), reason: tr("too large"))); continue }
            guard let parsed = read(data) else { result.skipped.append(Skipped(name: tr("A file"), reason: tr("not an OpenSnitch rule file"))); continue }
            for document in parsed {
                guard result.rules.count < maxRules else {
                    result.skipped.append(Skipped(name: document.name ?? tr("A rule"), reason: tr("more than \(maxRules) rules")))
                    continue
                }
                let rule = rule(from: document, groupID: groupID, order: result.rules.count, now: now)
                if let problem = patternProblem(document) ?? document.problem ?? RuleValidator.validate(rule).first {
                    result.skipped.append(Skipped(name: document.name ?? tr("A rule"), reason: problem))
                } else {
                    result.rules.append(rule)
                }
            }
        }
        return result
    }

    private static func read(_ data: Data) -> [Document]? {
        let read = data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return WireReader.filled(room: bytes.count + 1024) { engf_opensnitch_read(bytes.baseAddress, bytes.count, $0, $1) }
        }
        var reader = WireReader(read)
        return reader.list { Document(&$0) }
    }

    private static func patternProblem(_ document: Document) -> String? {
        guard let pattern = document.pattern, !HostRegex.isValid(pattern) else { return nil }
        return tr("host pattern not understood")
    }

    private static func rule(from document: Document, groupID: UUID, order: Int, now: Date) -> Rule {
        var condition = document.condition
        if let pattern = document.pattern { condition.server = .regex(".*(?:\(pattern)).*") }
        return Rule(name: String((document.name ?? "").prefix(120)), notes: String(document.details.prefix(500)), action: document.action,
                    condition: condition, isEnabled: document.isEnabled, createdAt: now, groupID: groupID, sortOrder: order,
                    isPriority: false, isUnapproved: true)
    }
}
