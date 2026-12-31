import Foundation
import ENGFCore

extension AppModel {
    static let hiddenHost = stored("Hidden")

    func isHidden(_ app: AppIdentity) -> Bool { settings.hiddenApps.contains { $0.id == app.id } }

    public func hideConnections(of app: AppIdentity) {
        guard !isHidden(app), settings.hiddenApps.count < HiddenApp.maximum, permitsChange(by: .user) else { return }
        updateSettings(by: .user) { $0.hiddenApps.append(HiddenApp(id: app.id, name: app.name)) }
        removeFromHistory(flows.values.filter { $0.app.id == app.id })
        if let watch = newApps[app.id], rule(id: watch.ruleID)?.action != .deny { dismissNewApp(app.id) }
    }

    public func showConnections(of appID: String) {
        guard permitsChange(by: .user) else { return }
        updateSettings(by: .user) { $0.hiddenApps.removeAll { $0.id == appID } }
        let rows = flows.values.filter { $0.app.id == appID && $0.id == Self.hiddenFlowID(appID) }
        removeFromHistory(Array(rows))
        hiddenFlowIDs = hiddenFlowIDs.filter { $0.value != Self.hiddenFlowID(appID) }
    }

    static func hiddenFlowID(_ appID: String) -> String { "hidden|\(appID)" }

    func hiding(_ c: Connection) -> Connection {
        var shown = c
        shown.id = Self.hiddenFlowID(c.app.id)
        shown.endpoint = Endpoint(host: nil, ip: "", port: 0, transport: c.endpoint.transport)
        shown.endpoint.host = Self.hiddenHost
        shown.pid = nil
        return shown
    }

    func storedID(_ id: String) -> String { hiddenFlowIDs[id] ?? id }

    func forgetEndedHiddenFlows() {
        hiddenFlowIDs = hiddenFlowIDs.filter { flows[$0.value]?.isLive == true }
        if hiddenFlowIDs.count >= Self.maxHiddenFlows { hiddenFlowIDs.removeAll() }
    }

    func hiddenRowHasOtherFlows(_ row: String, except id: String) -> Bool {
        hiddenFlowIDs.contains { $0.value == row && $0.key != id }
    }
}
