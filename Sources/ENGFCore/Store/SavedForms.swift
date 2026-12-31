import Foundation

public protocol SavedInLibrary: Sendable {
    init(saved: String) throws
    var saved: String? { get }
}

enum SavedModel: UInt8 {
    case offenses = 11, feedback, reviews, policies, lanBaseline, volumes, launchItems, customRule

    struct Unreadable: Error {}

    func read<T>(_ saved: String, _ make: (inout WireReader) -> T?) throws -> T {
        let read = Tool.savedRead.read(room: saved.utf8.count + 1024, { $0.byte(rawValue); $0.exactText(saved) }, make)
        guard let read else { throw Unreadable() }
        return read
    }

    func written(_ write: (inout RuleWire) -> Void) -> String? {
        let text = Tool.savedWrite.bytes(room: 16 << 10) { $0.byte(rawValue); write(&$0) }
        return text.isEmpty ? nil : String(decoding: text, as: UTF8.self)
    }
}

private extension RuleWire {
    mutating func whole(_ value: Int) { number(Int64(value)) }

    mutating func named<T>(_ items: [String: T], _ write: (inout RuleWire, T) -> Void) {
        list(items) { $0.exactText($1.key); write(&$0, $1.value) }
    }
}

private extension WireReader {
    mutating func time() -> Date? { real().map(Date.init(timeIntervalSinceReferenceDate:)) }

    mutating func named<T>(_ read: (inout WireReader) -> T?) -> [String: T]? {
        list { reader in reader.text().flatMap { name in read(&reader).map { (name, $0) } } }.map { Dictionary($0) { $1 } }
    }
}

extension OffenseLedger: SavedInLibrary {
    public init(saved: String) throws {
        self = try SavedModel.offenses.read(saved) { reader in
            guard let lookback = reader.real(), let factor = reader.real(), let longest = reader.real(), let offenses = reader.named({ reader -> PatternOffense? in
                guard let kind = reader.text(), let entity = reader.text(), let count = reader.whole(), let isProtected = reader.flag(),
                      let first = reader.time(), let last = reader.time() else { return nil }
                return PatternOffense(kind: kind, entity: entity, count: count, floorProtected: isProtected, firstSeen: first, lastSeen: last)
            }) else { return nil }
            return OffenseLedger(policy: EscalationPolicy(lookback: lookback, escalationFactor: factor, maxTtlSeconds: longest), offenses: offenses)
        }
    }

    public var saved: String? {
        SavedModel.offenses.written {
            $0.real(policy.lookback); $0.real(policy.escalationFactor); $0.real(policy.maxTtlSeconds)
            $0.named(offenses) {
                $0.exactText($1.kind); $0.exactText($1.entity); $0.whole($1.count); $0.flag($1.floorProtected)
                $0.time($1.firstSeen); $0.time($1.lastSeen)
            }
        }
    }
}

extension AlertFeedbackLedger: SavedInLibrary {
    public init(saved: String) throws {
        self = try SavedModel.feedback.read(saved) { reader in
            guard let version = reader.whole(), let marks = reader.named({ reader -> AlertMark? in
                guard let kind = reader.text(), let entity = reader.text(), let count = reader.whole(), let first = reader.time(), let last = reader.time()
                else { return nil }
                return AlertMark(kind: kind, entity: entity, count: count, firstMarkedAt: first, lastMarkedAt: last)
            }) else { return nil }
            return AlertFeedbackLedger(version: version, marks: marks)
        }
    }

    public var saved: String? {
        SavedModel.feedback.written {
            $0.whole(version)
            $0.named(marks) { $0.exactText($1.kind); $0.exactText($1.entity); $0.whole($1.count); $0.time($1.firstMarkedAt); $0.time($1.lastMarkedAt) }
        }
    }
}

extension FindingReviewLedger: SavedInLibrary {
    public init(saved: String) throws {
        self = try SavedModel.reviews.read(saved) { reader in
            reader.named { reader -> ReviewMark? in
                guard let state = reader.text().flatMap(ReviewState.init), let at = reader.time() else { return nil }
                return ReviewMark(state: state, at: at)
            }.map(FindingReviewLedger.init)
        }
    }

    public var saved: String? {
        SavedModel.reviews.written { $0.named(marks) { $0.exactText($1.state.rawValue); $0.time($1.at) } }
    }
}

extension LanBaselineStore: SavedInLibrary {
    public init(saved: String) throws {
        self = try SavedModel.lanBaseline.read(saved) { reader in
            reader.list { reader -> LanDeviceRecord? in
                guard let id = reader.text().flatMap(UUID.init), let address = reader.text(), let mac = reader.optionalText(), let vendor = reader.optionalText(),
                      let hostname = reader.optionalText(), let label = reader.optionalText(), let blessed = reader.flag(), let first = reader.time(),
                      let last = reader.time(), let source = reader.text() else { return nil }
                var record = LanDeviceRecord(id: id, address: "", mac: mac, vendor: vendor, hostname: hostname, label: label, blessed: blessed,
                                             firstSeen: first, lastSeen: last, source: source)
                record.address = address
                return record
            }.map { LanBaselineStore(records: $0) }
        }
    }

    public var saved: String? {
        SavedModel.lanBaseline.written {
            $0.list(records) {
                $0.exactText($1.id.uuidString); $0.exactText($1.address); $0.optionalExactText($1.mac); $0.optionalExactText($1.vendor)
                $0.optionalExactText($1.hostname); $0.optionalExactText($1.label); $0.flag($1.blessed); $0.time($1.firstSeen); $0.time($1.lastSeen)
                $0.exactText($1.source)
            }
        }
    }
}

extension VolumeBaselineState: SavedInLibrary {
    public init(saved: String) throws {
        self = try SavedModel.volumes.read(saved) { reader in
            guard let baselines = reader.named({ reader -> TrafficBaseline? in
                guard let mean = reader.real(), let spread = reader.real(), let samples = reader.whole(), let peak = reader.real() else { return nil }
                return TrafficBaseline(mean: mean, spread: spread, samples: samples, peak: peak)
            }), let last = reader.whole() else { return nil }
            return VolumeBaselineState(baselines: baselines, lastBucket: last)
        }
    }

    public var saved: String? {
        SavedModel.volumes.written {
            $0.named(baselines) { $0.real($1.mean); $0.real($1.spread); $0.whole($1.samples); $0.real($1.peak) }
            $0.whole(lastBucket)
        }
    }
}

extension LaunchItemLedger: SavedInLibrary {
    public init(saved: String) throws {
        self = try SavedModel.launchItems.read(saved) { reader in reader.named { $0.text() }.map(LaunchItemLedger.init) }
    }

    public var saved: String? { SavedModel.launchItems.written { $0.named(known) { $0.exactText($1) } } }
}

extension CustomAlertRule {
    init?(_ reader: inout WireReader) {
        guard let id = reader.optionalText(), let title = reader.text(), let notes = reader.text(), let isEnabled = reader.flag(),
              let severity = reader.text().flatMap(AlertSeverity.init), let mode = reader.text().flatMap(MatchMode.init),
              let clauses = reader.list({ reader -> CustomRuleClause? in
                  guard let field = reader.text().flatMap(CustomRuleField.init), let op = reader.text().flatMap(CustomRuleOperator.init),
                        let values = reader.list({ $0.text() }), let upper = reader.list({ $0.text() }) else { return nil }
                  return CustomRuleClause(field: field, op: op, values: values, upperValues: upper)
              }), let sigmaID = reader.optionalText(), let created = reader.time(), let hits = reader.whole(),
              let isHit = reader.flag() else { return nil }
        var lastHit: Date?
        if isHit {
            guard let time = reader.time() else { return nil }
            lastHit = time
        }
        self.init(id: id.flatMap(UUID.init) ?? UUID(), title: title, notes: notes, isEnabled: isEnabled, severity: severity, matchMode: mode, clauses: clauses,
                  sigmaID: sigmaID, createdAt: created, hitCount: hits, lastHitAt: lastHit)
    }

    func write(to wire: inout RuleWire) {
        wire.optionalExactText(id.uuidString); wire.exactText(title); wire.exactText(notes); wire.flag(isEnabled)
        wire.exactText(severity.rawValue); wire.exactText(matchMode.rawValue)
        wire.list(clauses) {
            $0.exactText($1.field.rawValue); $0.exactText($1.op.rawValue)
            $0.list($1.values) { $0.exactText($1) }
            $0.list($1.upperValues) { $0.exactText($1) }
        }
        wire.optionalExactText(sigmaID); wire.time(createdAt); wire.whole(hitCount)
        wire.optional(lastHitAt) { $0.time($1) }
    }
}
