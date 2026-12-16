import CryptoKit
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
        switch format {
        case .csv: Data(csv(alerts, state: state).utf8)
        case .json: json(alerts)
        case .stix: stix(alerts, now: now)
        case .ecs: ecs(alerts)
        case .yaraL: Data(yaraL(alerts).utf8)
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

    private static func hostAlerts(_ alerts: [SecurityAlert]) -> [(SecurityAlert, address: IPAddress?)] {
        alerts.compactMap { a in
            guard a.kind.entityIsHost else { return nil }
            let address = IPAddress(a.entity)
            guard address != nil || DomainName.isValid(a.entity) else { return nil }
            return (a, address)
        }
    }

    private static func uuid(_ seed: String) -> String {
        var bytes = Array(SHA256.hash(data: Data(seed.utf8)).prefix(16))
        bytes[6] = bytes[6] & 0x0F | 0x50
        bytes[8] = bytes[8] & 0x3F | 0x80
        return NSUUID(uuidBytes: bytes).uuidString.lowercased()
    }

    private static func stix(_ alerts: [SecurityAlert], now: Date) -> Data {
        let indicators: [[String: Any]] = hostAlerts(alerts).map { a, address in
            let type = address.map { $0.isIPv4 ? "ipv4-addr" : "ipv6-addr" } ?? "domain-name"
            return [
                "type": "indicator", "spec_version": "2.1", "id": "indicator--\(uuid(a.id))",
                "created": iso(now), "modified": iso(now), "valid_from": iso(a.occurredAt),
                "name": "\(a.kind.title): \(a.entity)", "description": a.message,
                "pattern": "[\(type):value = '\(a.entity)']", "pattern_type": "stix",
            ]
        }
        var patterns: [String: [String: Any]] = [:]
        var relationships: [[String: Any]] = []
        for (a, _) in hostAlerts(alerts) {
            for technique in a.kind.attackTechniques {
                let patternID = "attack-pattern--\(uuid("mitre-attack|\(technique.id)"))"
                patterns[technique.id] = [
                    "type": "attack-pattern", "spec_version": "2.1", "id": patternID,
                    "created": iso(now), "modified": iso(now), "name": technique.name,
                    "external_references": [["source_name": "mitre-attack", "external_id": technique.id,
                                             "url": technique.url?.absoluteString ?? ""]],
                    "kill_chain_phases": technique.tactics.map { ["kill_chain_name": "mitre-attack", "phase_name": $0.lowercased().replacingOccurrences(of: " ", with: "-")] },
                ]
                relationships.append([
                    "type": "relationship", "spec_version": "2.1", "id": "relationship--\(uuid("\(a.id)|indicates|\(technique.id)"))",
                    "created": iso(now), "modified": iso(now), "relationship_type": "indicates",
                    "source_ref": "indicator--\(uuid(a.id))", "target_ref": patternID,
                ])
            }
        }
        let objects = indicators + patterns.keys.sorted().compactMap { patterns[$0] } + relationships
        let bundle: [String: Any] = ["type": "bundle", "id": "bundle--\(uuid(indicators.compactMap { $0["id"] as? String }.joined()))",
                                     "objects": objects]
        return (try? JSONSerialization.data(withJSONObject: bundle, options: [.prettyPrinted, .sortedKeys])) ?? Data()
    }

    private static func ecs(_ alerts: [SecurityAlert]) -> Data {
        var out = Data()
        for a in alerts {
            var object: [String: Any] = [
                "@timestamp": iso(a.occurredAt),
                "event": ["kind": "alert", "dataset": "engf.alert", "id": a.id,
                          "severity": a.severity == .critical ? 8 : a.severity == .warning ? 5 : 2],
                "rule": ["name": a.kind.title, "id": a.kind.rawValue],
                "message": a.message,
                "process": ["name": a.appNames.joined(separator: ", ")],
            ]
            if a.kind.entityIsHost {
                if IPAddress(a.entity) != nil { object["destination"] = ["ip": a.entity]; object["related"] = ["ip": [a.entity]] }
                else { object["destination"] = ["domain": a.entity]; object["url"] = ["domain": a.entity] }
            }
            let techniques = a.kind.attackTechniques
            if !techniques.isEmpty { object["threat"] = ecsThreat(techniques) }
            guard let line = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) else { continue }
            out.append(line)
            out.append(0x0A)
        }
        return out
    }

    private static func ecsThreat(_ techniques: [AttackTechnique]) -> [String: Any] {
        var ids: [String] = [], names: [String] = [], subIDs: [String] = [], subNames: [String] = []
        var tactics: [String] = []
        for technique in techniques {
            if let parent = technique.parentID {
                let parentName = technique.name.split(separator: ":", maxSplits: 1).first.map(String.init) ?? technique.name
                if !ids.contains(parent) { ids.append(parent); names.append(parentName) }
                subIDs.append(technique.id); subNames.append(technique.subtechniqueName)
            } else if !ids.contains(technique.id) {
                ids.append(technique.id); names.append(technique.name)
            }
            for tactic in technique.tactics where !tactics.contains(tactic) { tactics.append(tactic) }
        }
        var technique: [String: Any] = ["id": ids, "name": names]
        if !subIDs.isEmpty { technique["subtechnique"] = ["id": subIDs, "name": subNames] }
        return ["framework": "MITRE ATT&CK", "technique": technique, "tactic": ["name": tactics]]
    }

    private static func yaraL(_ alerts: [SecurityAlert]) -> String {
        func quoted(_ value: String) -> String {
            "\"" + value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                .split(whereSeparator: \.isNewline).joined(separator: " ") + "\""
        }
        return hostAlerts(alerts).map { a, address in
            let name = "engf_\(a.kind.rawValue)_\(a.entity)".map { $0.isASCII && ($0.isLetter || $0.isNumber) ? $0 : "_" }
            return """
            rule \(String(name)) {
              meta:
                author = "eNGF"
                description = \(quoted(a.message))
                severity = \(quoted(a.severity.title))
              events:
                $e.metadata.event_type = "NETWORK_CONNECTION"
                $e.target.\(address == nil ? "hostname" : "ip") = \(quoted(a.entity))
              condition:
                $e
            }
            """
        }.joined(separator: "\n\n") + "\n"
    }
}
