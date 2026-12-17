import Foundation
import ENGFCore

final class MapDataCache {
    struct Places: Equatable {
        var aggregate = MapAggregate.empty
        var hasLocations = false
    }

    private struct Scope: Equatable {
        var version: Int
        var filter: MapFilter
        var part: MapReplay.Part?
        var scope: ViewScope
        var narrowing: AppModel.Narrowing
    }

    struct Timeline: Equatable {
        var columns = MonitorChartColumns()
        var series = FlowTraffic.Series(received: [], sent: [])
    }

    private struct TimelineKey: Equatable {
        var scope: Scope
        var tenth: Int
    }

    private struct RowsKey: Equatable {
        var scope: Scope
        var selection: MapSelection
    }

    private let places = Remembered<Scope, Places>()
    private let rows = Remembered<RowsKey, [Connection]>()
    private let timeline = Remembered<TimelineKey, Timeline>()
    private let apps = Remembered<Int, [AppIdentity]>()
    private let countries = Remembered<Int, [ViewScope.Country]>()
    private static let trafficSeconds = 3.0
    var builds: Int { places.builds + rows.builds + apps.builds + countries.builds }

    func places(_ model: AppModel, filter: MapFilter, part: MapReplay.Part? = nil) -> Places {
        guard model.settings.showLocations else { return Places() }
        let scope = Self.scope(model, filter, part)
        return places.value(for: scope) {
            if let part {
                let sums = model.sums(of: model.narrowedList(filter.range, by: scope.narrowing), part.resolution, in: part.interval)
                return Places(aggregate: MapAggregate.make(from: sums, activeSince: Date(timeIntervalSince1970: 0)), hasLocations: true)
            }
            let aggregate = MapAggregate.make(from: model.sums(of: model.narrowedList(filter.range, by: scope.narrowing), in: filter.range),
                                              activeSince: Date().addingTimeInterval(-Self.trafficSeconds))
            return Places(aggregate: aggregate, hasLocations: !aggregate.pins.isEmpty
                          || model.viewScope.filter(model.connectionsInRange(filter.range)).contains { $0.endpoint.geo.map { !$0.isLocal } ?? false })
        }
    }

    func rows(_ model: AppModel, filter: MapFilter, part: MapReplay.Part? = nil, selection: MapSelection) -> [Connection] {
        guard let code = selection.countryCode else { return [] }
        let scope = Self.scope(model, filter, part)
        return rows.value(for: RowsKey(scope: scope, selection: selection)) {
            let selected = model.narrowedList(filter.range, by: scope.narrowing).narrowed { $0.endpoint.geo?.countryCode == code && selection.includes($0) }
            let counted = part.map { model.counted(selected, $0.resolution, in: $0.interval) } ?? model.counted(Array(selected), in: filter.range)
            return counted.sorted { $0.connectionCount > $1.connectionCount }
        }
    }

    func timeline(_ model: AppModel, filter: MapFilter, now: Date = Date()) -> Timeline {
        let key = TimelineKey(scope: Self.scope(model, filter, nil), tenth: Int(now.timeIntervalSince1970 / 10))
        return timeline.value(for: key) {
            let columns = MonitorChartColumns.make(range: filter.range, span: nil, now: now)
            let located = model.narrowedList(filter.range, by: key.scope.narrowing).narrowed { $0.endpoint.geo.map { !$0.isLocal } ?? false }
            let split = model.flowTraffic.split(columns.resolution, edges: columns.edges, flows: located.keys, members: Array(repeating: 0, count: located.count), limit: 0)
            return Timeline(columns: columns, series: split.rest)
        }
    }

    func countries(_ model: AppModel) -> [ViewScope.Country] {
        guard model.settings.showLocations else { return [] }
        _ = model.connections
        return countries.value(for: model.dataVersion) { model.scopeCountries() }
    }

    func locatedApps(_ model: AppModel) -> [AppIdentity] {
        guard model.settings.showLocations else { return [] }
        let connections = model.connections
        return apps.value(for: model.dataVersion) {
            var seen = Set<String>()
            return connections.compactMap { c in c.endpoint.geo.map({ !$0.isLocal }) ?? false && seen.insert(c.app.id).inserted ? c.app : nil }
                .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        }
    }

    private static func scope(_ model: AppModel, _ filter: MapFilter, _ part: MapReplay.Part?) -> Scope {
        _ = model.connections
        return Scope(version: model.dataVersion, filter: filter, part: part, scope: model.viewScope, narrowing: model.narrowing(search: filter.search))
    }
}
