import SwiftUI
import ENGFCore

nonisolated enum MonitorRowOrder {
    static func sorted(_ rows: [MonitorRow], using sortOrder: [KeyPathComparator<MonitorRow>]) -> [MonitorRow] {
        let values = values(rows, using: sortOrder), keys = rows.map { FlowTraffic.key($0.id) }
        return rows.indices.sorted { (values[$0], keys[$0]) < (values[$1], keys[$1]) }.map { rows[$0] }
    }

    static func values(_ rows: [MonitorRow], using sortOrder: [KeyPathComparator<MonitorRow>]) -> [Double] {
        let columns = sortOrder.compactMap { column($0, rows) }
        guard columns.count == sortOrder.count else { return places(rows.indices.sorted { sortOrder.compare(rows[$0], rows[$1]) == .orderedAscending }) { sortOrder.compare(rows[$0], rows[$1]) == .orderedSame } }
        guard columns.count != 1 else { return columns[0] }
        let first = rows.indices.sorted { a, b in columns.lazy.map { ($0[a], $0[b]) }.first { $0 != $1 }.map { $0 < $1 } ?? false }
        return places(first) { a, b in columns.allSatisfy { $0[a] == $0[b] } }
    }

    private static func places(_ order: [Int], areEqual: (Int, Int) -> Bool) -> [Double] {
        var places = [Double](repeating: 0, count: order.count)
        for (before, i) in zip(order, order.dropFirst()) { places[i] = places[before] + (areEqual(before, i) ? 0 : 1) }
        return places
    }

    private static func column(_ comparator: KeyPathComparator<MonitorRow>, _ rows: [MonitorRow]) -> [Double]? {
        let sign: Double = comparator.order == .forward ? 1 : -1
        func by(_ value: (MonitorRow) -> Double) -> [Double] { rows.map { sign * value($0) } }
        func text(_ value: (MonitorRow) -> String) -> [Double] {
            let texts = rows.map(value), different = Array(Set(texts))
            let order = different.indices.sorted { different[$0].localizedStandardCompare(different[$1]) == .orderedAscending }
            let places = places(order) { different[$0].localizedStandardCompare(different[$1]) == .orderedSame }
            let place = Dictionary(uniqueKeysWithValues: zip(different, places))
            return texts.map { sign * (place[$0] ?? 0) }
        }
        let keyPath = comparator.keyPath
        if keyPath == \MonitorRow.lastSeen { return by { $0.lastSeen.timeIntervalSinceReferenceDate } }
        if keyPath == \MonitorRow.sent { return by { Double($0.sent) } }
        if keyPath == \MonitorRow.received { return by { Double($0.received) } }
        if keyPath == \MonitorRow.port { return by { Double($0.port) } }
        if keyPath == \MonitorRow.ruleRank { return by { Double($0.ruleRank) } }
        if keyPath == \MonitorRow.title { return text { $0.title } }
        if keyPath == \MonitorRow.location { return text { $0.location } }
        if keyPath == \MonitorRow.connections { return by { Double($0.connections) } }
        if keyPath == \MonitorRow.total { return by { Double($0.total) } }
        if keyPath == \MonitorRow.firstSeen { return by { $0.firstSeen.timeIntervalSinceReferenceDate } }
        if keyPath == \MonitorRow.localPort { return by { Double($0.localPort) } }
        if keyPath == \MonitorRow.pid { return by { Double($0.pid) } }
        if keyPath == \MonitorRow.totalRate { return by { $0.totalRate } }
        if keyPath == \MonitorRow.historyTotal { return by { $0.historyTotal } }
        if keyPath == \MonitorRow.ruleIDText { return text { $0.ruleIDText } }
        if keyPath == \MonitorRow.reputationRank { return by { Double($0.reputationRank) } }
        if keyPath == \MonitorRow.application { return text { $0.application } }
        if keyPath == \MonitorRow.address { return text { $0.address } }
        if keyPath == \MonitorRow.protocolName { return text { $0.protocolName } }
        if keyPath == \MonitorRow.applicationProtocol { return text { $0.applicationProtocol } }
        if keyPath == \MonitorRow.directionName { return text { $0.directionName } }
        if keyPath == \MonitorRow.interfaceName { return text { $0.interfaceName } }
        if keyPath == \MonitorRow.stateName { return text { $0.stateName } }
        if keyPath == \MonitorRow.decidedBy { return text { $0.decidedBy } }
        if keyPath == \MonitorRow.owner { return text { $0.owner } }
        if keyPath == \MonitorRow.userName { return text { $0.userName } }
        if keyPath == \MonitorRow.bundleID { return text { $0.bundleID } }
        if keyPath == \MonitorRow.signature { return text { $0.signature } }
        if keyPath == \MonitorRow.path { return text { $0.path } }
        return nil
    }
}
