import Foundation
import ENGFCore

struct TrafficDetails: Equatable {
    var narrowedReport: TrafficReport?
    var transfers: [AppTraffic]
    var ports: [PortTraffic]
    var browsers: [BrowserSites]
}

final class TrafficDetailsCache {
    private struct Scope: Equatable {
        var version: Int
        var range: TrafficRange
        var appID: String?
        var scope: ViewScope
        var showLocations: Bool
        var narrowing: AppModel.Narrowing

        var isNarrowed: Bool { scope.country != nil || narrowing.isActive }
    }

    private struct GraphKey: Equatable {
        var scope: Scope
        var resolved: [String: String]
    }

    private let details = Remembered<Scope, TrafficDetails>()
    private let graph = Remembered<GraphKey, GraphData>()
    var builds: Int { details.builds + graph.builds }

    func details(_ model: AppModel, range: TrafficRange, appID: String?, search: String = "") -> TrafficDetails {
        let scope = Self.scope(model, range: range, appID: appID, search: search)
        return details.value(for: scope) {
            let sums = Self.sums(model, scope)
            return TrafficDetails(
                narrowedReport: scope.isNarrowed ? scope.scope.apply(to: AppModel.trafficReport(from: sums, range: range, appID: appID, showLocations: scope.showLocations)) : nil,
                transfers: scope.isNarrowed ? AppModel.applicationTraffic(from: sums) : model.allApplicationTraffic(range: range, appID: appID),
                ports: PortTraffic.summarize(sums),
                browsers: BrowserSites.summarize(sums))
        }
    }

    func graphData(_ model: AppModel, range: TrafficRange, appID: String?, search: String = "") -> GraphData {
        let key = GraphKey(scope: Self.scope(model, range: range, appID: appID, search: search), resolved: model.resolvedHosts)
        return graph.value(for: key) {
            var data = GraphData(Self.sums(model, key.scope), resolved: key.resolved)
            data.version = graph.builds + 1
            return data
        }
    }

    private static func scope(_ model: AppModel, range: TrafficRange, appID: String?, search: String = "") -> Scope {
        _ = model.connections
        _ = model.trafficRevision
        return Scope(version: model.dataVersion, range: range, appID: appID, scope: model.viewScope, showLocations: model.settings.showLocations,
                     narrowing: model.narrowing(search: search))
    }

    private static func sums(_ model: AppModel, _ scope: Scope) -> ConnectionSums {
        model.sums(of: model.narrowedList(scope.range, appID: scope.appID, by: scope.narrowing), in: scope.range)
    }
}
