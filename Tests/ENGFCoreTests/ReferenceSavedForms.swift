import Foundation
@testable import ENGFCore


struct ReferenceOffenses: Codable, Equatable {
    struct Policy: Codable, Equatable { var lookback: TimeInterval = 7 * 86_400, escalationFactor = 2.0, maxTtlSeconds: TimeInterval = 7 * 86_400 }
    struct Offense: Codable, Equatable { var kind: String, entity: String, count: Int, floorProtected: Bool, firstSeen: Date, lastSeen: Date }

    var policy: Policy
    var offenses: [String: Offense]

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        policy = try c.decodeIfPresent(Policy.self, forKey: .policy) ?? Policy()
        offenses = try c.decodeIfPresent([String: Offense].self, forKey: .offenses) ?? [:]
    }
}

struct ReferenceFeedback: Codable, Equatable {
    struct Mark: Codable, Equatable { var kind: String, entity: String, count: Int, firstMarkedAt: Date, lastMarkedAt: Date }

    var version: Int
    var marks: [String: Mark]

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decodeIfPresent(Int.self, forKey: .version) ?? 1
        marks = try c.decodeIfPresent([String: Mark].self, forKey: .marks) ?? [:]
    }
}

struct ReferenceReviews: Codable, Equatable {
    enum State: String, Codable, CaseIterable { case open, reviewed, resolved }
    struct Mark: Codable, Equatable { var state: State, at: Date }

    var marks: [String: Mark]

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        marks = (try? c.decodeIfPresent([String: Mark].self, forKey: .marks)) ?? [:]
    }
}

struct ReferenceLanBaseline: Codable, Equatable {
    struct Device: Codable, Equatable {
        var id: UUID, address: String, mac: String?, vendor: String?, hostname: String?, label: String?, blessed: Bool, firstSeen: Date, lastSeen: Date, source: String
    }

    var records: [Device]
}

struct ReferenceVolumes: Codable, Equatable {
    struct Baseline: Codable, Equatable {
        var mean: Double, spread: Double, samples: Int, peak: Double

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            mean = try c.decodeIfPresent(Double.self, forKey: .mean) ?? 0
            spread = try c.decodeIfPresent(Double.self, forKey: .spread) ?? 0
            samples = try c.decodeIfPresent(Int.self, forKey: .samples) ?? 0
            peak = try c.decodeIfPresent(Double.self, forKey: .peak) ?? 0
        }
    }

    var baselines: [String: Baseline]
    var lastBucket: Int

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        baselines = try c.decodeIfPresent([String: Baseline].self, forKey: .baselines) ?? [:]
        lastBucket = try c.decodeIfPresent(Int.self, forKey: .lastBucket) ?? 0
    }
}

struct ReferenceLaunchItems: Codable, Equatable { var known: [String: String] }

struct ReferenceCustomRule: Codable, Equatable {
    struct Clause: Codable, Equatable {
        var field: CustomRuleField, op: CustomRuleOperator, values: [String], upperValues: [String]

        private enum CodingKeys: String, CodingKey { case field, op, values, upperValues }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            func trimmed(_ values: [String]?) -> [String] { (values ?? []).map { $0.trimmingCharacters(in: .whitespaces) } }
            field = try c.decode(CustomRuleField.self, forKey: .field)
            op = try c.decode(CustomRuleOperator.self, forKey: .op)
            values = trimmed(try c.decodeIfPresent([String].self, forKey: .values))
            upperValues = trimmed(try c.decodeIfPresent([String].self, forKey: .upperValues))
        }

        func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(field, forKey: .field); try c.encode(op, forKey: .op); try c.encode(values, forKey: .values)
            try c.encodeIfPresent(upperValues.isEmpty ? nil : upperValues, forKey: .upperValues)
        }
    }

    var id: UUID, title: String, notes: String, isEnabled: Bool, severity: AlertSeverity, matchMode: CustomAlertRule.MatchMode, clauses: [Clause]
    var sigmaID: String?, createdAt: Date, hitCount: Int, lastHitAt: Date?

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        title = try c.decode(String.self, forKey: .title)
        notes = try c.decodeIfPresent(String.self, forKey: .notes) ?? ""
        isEnabled = try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true
        severity = try c.decodeIfPresent(AlertSeverity.self, forKey: .severity) ?? .warning
        matchMode = try c.decodeIfPresent(CustomAlertRule.MatchMode.self, forKey: .matchMode) ?? .all
        clauses = try c.decode([Clause].self, forKey: .clauses)
        sigmaID = try c.decodeIfPresent(String.self, forKey: .sigmaID)
        createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date(timeIntervalSince1970: 0)
        hitCount = try c.decodeIfPresent(Int.self, forKey: .hitCount) ?? 0
        lastHitAt = try c.decodeIfPresent(Date.self, forKey: .lastHitAt)
    }
}

enum ReferenceCustomRuleFile {
    private struct Envelope: Codable { var format = CustomAlertRuleJSON.formatName, version = 1, rules: [ReferenceCustomRule] }

    static var encoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    static var decoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }

    static func text(_ rules: [ReferenceCustomRule]) throws -> String { String(decoding: try encoder.encode(Envelope(rules: rules)), as: UTF8.self) }
}
