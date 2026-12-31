import Foundation
import ENGFCore

enum AutomaticAppGroup: CaseIterable {
    case unsigned, adHoc

    var id: UUID {
        switch self {
        case .unsigned: UUID(uuidString: "A0700000-0000-4000-8000-000000000001")!
        case .adHoc: UUID(uuidString: "A0700000-0000-4000-8000-000000000002")!
        }
    }

    var title: String {
        switch self { case .unsigned: tr("Unsigned"); case .adHoc: tr("Ad hoc signed") }
    }

    var symbolName: String {
        switch self { case .unsigned: "exclamationmark.shield"; case .adHoc: "shield.lefthalf.filled" }
    }

    func contains(_ app: AppIdentity) -> Bool {
        switch self {
        case .unsigned: app.signing.kind == .unsigned
        case .adHoc: app.signing.kind == .adHoc
        }
    }
}

extension AppModel {
    var automaticAppGroupCounts: [AutomaticAppGroup: Int] {
        var counts: [AutomaticAppGroup: Int] = [:]
        for total in connectionTotals.byApplication() {
            for group in AutomaticAppGroup.allCases where group.contains(total.app) { counts[group, default: 0] += 1 }
        }
        return counts
    }
}
