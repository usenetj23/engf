import Foundation
import ENGFCore

nonisolated struct ApplicationRow: Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let signing: CodeSigning
    let signingRank: Int
    let ruleCount: Int
    let allowed: Int
    let denied: Int
    let sent: UInt64
    let received: UInt64
    let lastActivity: Date
    let hasActivity: Bool
    let isLive: Bool
    let offersOldTLS: Bool
    let lacksPostQuantum: Bool
}

extension ApplicationRow {
    init(_ summary: ApplicationSummary, tls: TlsPostureLedger.Summary?) {
        self.init(id: summary.id, name: summary.app.name, signing: summary.app.signing, signingRank: SigningStyle(summary.app.signing).rank,
                  ruleCount: summary.ruleCount, allowed: summary.allowedCount, denied: summary.deniedCount,
                  sent: summary.bytesSent, received: summary.bytesReceived,
                  lastActivity: summary.lastSeen ?? .distantPast, hasActivity: summary.lastSeen != nil, isLive: summary.isLive,
                  offersOldTLS: tls?.offersLegacyTLS ?? false, lacksPostQuantum: tls?.lacksPostQuantum ?? false)
    }
}

enum ApplicationFilter: String, CaseIterable, Hashable, Identifiable {
    case all, withRules, denied, unsigned, oldTLS, noPostQuantum

    var id: String { rawValue }

    private static let titles: [Self: String] = [
        .all: "All", .withRules: "With Rules", .denied: "Denied Activity", .unsigned: "Unsigned",
        .oldTLS: "Old TLS", .noPostQuantum: "No Post-Quantum",
    ]

    var title: String { Self.titles[self] ?? rawValue }

    private static let tests: [Self: (ApplicationRow) -> Bool] = [
        .withRules: { $0.ruleCount > 0 },
        .denied: { $0.denied > 0 },
        .unsigned: { !$0.signing.isVerified },
        .oldTLS: \.offersOldTLS,
        .noPostQuantum: \.lacksPostQuantum,
    ]

    func includes(_ row: ApplicationRow) -> Bool { Self.tests[self]?(row) ?? true }
}

struct ApplicationListing {
    enum Scope {
        case everything
        case group(AppGroup)
        case automatic(AutomaticAppGroup)

        init(id: UUID?, groups: [AppGroup]) {
            if let group = groups.first(where: { $0.id == id }) {
                self = .group(group)
            } else if let automatic = AutomaticAppGroup.allCases.first(where: { $0.id == id }) {
                self = .automatic(automatic)
            } else {
                self = .everything
            }
        }

        var name: String? {
            switch self {
            case .everything: nil
            case .group(let group): group.name
            case .automatic(let automatic): automatic.title
            }
        }

        func admits(_ app: AppIdentity) -> Bool {
            switch self {
            case .everything: true
            case .group(let group): group.contains(app)
            case .automatic(let automatic): automatic.contains(app)
            }
        }
    }

    let total: Int
    let rows: [ApplicationRow]
    let scope: Scope
    let filter: ApplicationFilter

    init(all: [ApplicationSummary], found: [ApplicationSummary], scope: Scope, filter: ApplicationFilter,
         tls: (String) -> TlsPostureLedger.Summary?) {
        total = all.count
        self.scope = scope
        self.filter = filter
        rows = found.filter { scope.admits($0.app) }.map { ApplicationRow($0, tls: tls($0.id)) }.filter(filter.includes)
    }

    var subtitle: String {
        let noun = total == 1 ? "application" : "applications"
        return rows.count == total ? "\(total) \(noun)" : "\(rows.count) of \(total) \(noun)"
    }

    func emptyReason(search: String) -> String {
        if !search.isEmpty { return "Nothing matches “\(search)”." }
        if let name = scope.name { return "No application of “\(name)” is listed with this filter." }
        return "No application matches the “\(filter.title)” filter."
    }

    var canWiden: Bool { filter != .all || scope.name != nil }
}
