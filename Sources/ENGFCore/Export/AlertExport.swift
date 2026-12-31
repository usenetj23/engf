import CryptoKit
import ENGFRust
import Foundation

public enum AlertExportFormat: String, CaseIterable, Sendable {
    case csv, json, stix, ecs, yaraL

    public var title: String {
        switch self {
        case .csv: "CSV"
        case .json: "JSON"
        case .stix: "STIX 2.1"
        case .ecs: "ECS (JSON Lines)"
        case .yaraL: "YARA-L"
        }
    }
    public var fileExtension: String {
        switch self {
        case .csv: "csv"
        case .json, .stix: "json"
        case .ecs: "ndjson"
        case .yaraL: "yaral"
        }
    }
}

public enum AlertExport {
    public static func data(_ alerts: [SecurityAlert], as format: AlertExportFormat, now: Date = Date(),
                            state: ((SecurityAlert) -> String)? = nil) -> Data {
        Localization.inEnglish {
            switch format {
            case .csv: Data(csv(alerts, state: state).utf8)
            case .json: json(alerts)
            case .stix: stix(alerts, now: now)
            case .ecs: Data(Tool.ecs.bytes(room: room(alerts)) { $0.list(alerts) { $0.finding($1) } })
            case .yaraL: Data(Tool.yaraL.bytes(room: room(alerts)) { $0.list(alerts) { $0.finding($1) } })
            }
        }
    }

    private static func iso(_ date: Date) -> String { date.formatted(.iso8601) }

    private static func csv(_ alerts: [SecurityAlert], state: ((SecurityAlert) -> String)?) -> String {
        let rows = alerts.map { a in
            ([iso(a.occurredAt), a.severity.rawValue, a.kind.rawValue, a.entity, a.appNames.joined(separator: "; "), a.message]
                + (state.map { [$0(a)] } ?? []))
                .map(CSV.field).joined(separator: ",")
        }
        let header = "time,severity,kind,entity,apps,message" + (state == nil ? "" : ",state")
        return ([header] + rows).joined(separator: "\r\n") + "\r\n"
    }

    private static func json(_ alerts: [SecurityAlert]) -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return (try? encoder.encode(alerts)) ?? Data("[]".utf8)
    }

    private static func room(_ alerts: [SecurityAlert]) -> Int { 1024 + alerts.count * 2048 }

    private static func stix(_ alerts: [SecurityAlert], now: Date) -> Data {
        let block = RuleWire.written { $0.list(alerts) { $0.finding($1) } }, moment = Array(iso(now).utf8)
        let hash: EngfHash = { bytes, count, out in
            for (place, byte) in SHA256.hash(data: UnsafeRawBufferPointer(start: bytes, count: count)).enumerated() { out[place] = byte }
        }
        return Data(block.read { block, count in
            WireReader.filled(room: room(alerts)) { engf_stix(block, count, moment, moment.count, hash, $0, $1) }
        })
    }
}

extension RuleWire {
    mutating func finding(_ alert: SecurityAlert) {
        exactText(alert.id)
        exactText(alert.kind.rawValue)
        exactText(Localization.inEnglish { alert.kind.title })
        switch alert.severity { case .critical: byte(0); case .warning: byte(1); case .info: byte(2) }
        exactText(alert.severity.rawValue)
        exactText(Localization.inEnglish { alert.severity.title })
        exactText(alert.entity)
        flag(alert.kind.entityIsHost)
        list(alert.appNames) { $0.exactText($1) }
        exactText(alert.message)
        exactText(alert.occurredAt.formatted(.iso8601))
        number(Int64(alert.occurredAt.timeIntervalSince1970 * 1000))
        list(alert.kind.attackTechniques) { w, technique in
            w.exactText(technique.id)
            w.exactText(technique.name)
            w.exactText(technique.subtechniqueName)
            w.optionalExactText(technique.parentID)
            w.exactText(technique.url?.absoluteString ?? "")
            w.list(technique.tactics) { $0.exactText($1) }
        }
    }
}
