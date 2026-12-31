import ENGFRust
import Foundation

public final class DNSLookupWatch {
    public struct Finding: Sendable, Hashable {
        public var application: String
        public var txtCount: Int
        public var usualTXT: Double
        public var hasManyTXT: Bool
        public var domain: String?
        public var names: Int
        public var occurredAt: Date
    }

    private let lookups = engf_dns_watch_new()

    public init() {}

    deinit { engf_dns_watch_free(lookups) }

    public func observe(_ records: [DNSQueryRecord], now: Date) -> [Finding] {
        var w = RuleWire(reserving: 4 + records.count * 72)
        w.list(records.filter { $0.application != nil }) { w, record in
            w.text(record.application ?? ""); w.text(record.name); w.text(record.type); w.time(record.time)
        }
        let suffixes = DomainName.installedList.withLock { $0 }
        let answer = withExtendedLifetime(suffixes) {
            engf_dns_watch_observe(lookups, w.bytes, w.bytes.count, now.timeIntervalSinceReferenceDate, SharedInfrastructure.cloudEdges.domains, suffixes.rules)
        }
        guard let answer else { return [] }
        var block = PcapBlock(answer)
        return block.list {
            Finding(application: $0.text(), txtCount: $0.count(), usualTXT: $0.double(), hasManyTXT: $0.flag(), domain: $0.optional { $0.text() },
                    names: $0.count(), occurredAt: $0.time())
        }
    }
}

extension DNSLookupWatch.Finding {
    public func alert(applicationName: String) -> SecurityAlert {
        let different = String(names), texts = String(txtCount)
        let what = switch (domain, hasManyTXT) {
        case (let domain?, true): stored("\(different) different names under \(domain) and \(texts) TXT lookups")
        case (let domain?, false): stored("\(different) different names under \(domain)")
        case (nil, true): stored("\(texts) TXT lookups")
        case (nil, false): ""
        }
        let message = usualTXT < 1
            ? stored("\(applicationName) made \(what) in 10 minutes through the DNS proxy; it normally makes almost none")
            : stored("\(applicationName) made \(what) in 10 minutes through the DNS proxy; it normally makes about \(String(Int(usualTXT.rounded())))")
        return SecurityAlert(kind: .dnsLookupVolume, severity: .warning, message: message,
                             entity: "app:\(applicationName)", appNames: [applicationName], occurredAt: occurredAt)
    }
}
