import Foundation
import ENGFCore

extension AppModel {
    private static let maximumHoodTools = 200

    func hoodTool(for alert: PendingAlert) -> String? {
        if let known = hoodTools[alert.id] { return known }
        guard let pid = alert.pid, HoodWrapper.isHood(path: alert.app.path), hoodToolsAsked.insert(alert.id).inserted else { return nil }
        if hoodToolsAsked.count > Self.maximumHoodTools { hoodToolsAsked = [alert.id]; hoodTools = [:] }
        let (id, path) = (alert.id, alert.app.path)
        Task {
            if let line = await Self.readHoodTool(path: path, pid: pid) { hoodTools[id] = line }
        }
        return nil
    }

    @concurrent private static func readHoodTool(path: String, pid: Int32) async -> String? { HoodWrapper.describe(path: path, pid: pid) }
}
