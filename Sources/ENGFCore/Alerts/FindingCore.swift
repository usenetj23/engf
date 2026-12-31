import ENGFRust
import Foundation

enum FindingCore {
    enum Question: UInt8 {
        case kinds, merge, incidents, fatigue, address, offense, response, notice, launchItem, ownSignature, audit, privacy
        case volume, kept, takesPlace, criticals, program, visibleName
    }

    static func ask(_ question: Question, _ write: (inout RuleWire) -> Void = { _ in }) -> PcapBlock? {
        RuleWire.written(write).read { block, count in engf_findings_ask(question.rawValue, block, count).map { PcapBlock($0) } }
    }
}

extension SecurityAlertKind {
    struct Facts: Equatable {
        let number: UInt8
        let isAboutHost: Bool
        let advice: AIRecommendation
    }

    static let facts: [SecurityAlertKind: Facts] = {
        var block = FindingCore.ask(.kinds)
        let read = block?.list { (name: $0.text(), isAboutHost: $0.flag(), advice: $0.number(UInt8.self)) } ?? []
        let advice: [AIRecommendation] = [.block, .monitor, .log, .none]
        return Dictionary(uniqueKeysWithValues: read.enumerated().compactMap { number, fact in
            SecurityAlertKind(rawValue: fact.name).map { ($0, Facts(number: UInt8(number), isAboutHost: fact.isAboutHost, advice: advice[Int(fact.advice)])) }
        })
    }()

    private static let numbered = Dictionary(uniqueKeysWithValues: facts.map { ($1.number, $0) })

    init?(wireCode: UInt8) {
        guard let kind = Self.numbered[wireCode] else { return nil }
        self = kind
    }

    var wireCode: UInt8 { Self.facts[self]?.number ?? .max }
}

extension AlertSeverity {
    init(wireCode: UInt8) { self = switch wireCode { case 0: .info; case 1: .warning; default: .critical } }

    var wireCode: UInt8 { switch self { case .info: 0; case .warning: 1; case .critical: 2 } }
}

extension RuleWire {
    mutating func raised(_ alert: SecurityAlert) {
        byte(alert.kind.wireCode); byte(alert.severity.wireCode); time(alert.occurredAt)
        text(alert.entity)
        list(alert.appNames) { $0.text($1) }
    }
}

extension SecurityAlert {
    public static func uniqued(_ alerts: [SecurityAlert]) -> [SecurityAlert] {
        guard var block = FindingCore.ask(.merge, { $0.list(alerts) { $0.raised($1) } }) else { return alerts }
        let names = alerts.flatMap(\.appNames)
        return block.list { block in
            var alert = alerts[block.count()]
            if let merged = block.optional({ $0.list { $0.count() } }) { alert.appNames = merged.map { names[$0] } }
            return alert
        }
    }
}
