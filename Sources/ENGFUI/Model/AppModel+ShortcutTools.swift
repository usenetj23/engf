import Foundation
import ENGFCore

extension AppModel {
    public func shortcutExitCountry() throws -> String {
        try requireReading()
        return exitStatusText
    }

    public static func shortcutSiteHost(_ text: String) -> String? { SiteCheckModel.normalize(text) }

    public func shortcutSiteCheck(host: String) async throws -> [String] {
        try requireReading()
        guard let host = Self.shortcutSiteHost(host) else { throw ShortcutError.badValue }
        auditLog?.append("shortcut", "siteCheck \(host)")
        let report = await runSiteCheck(host: host) { _ in }
        return report.steps.map { "\($0.kind.title): \($0.detail)" } + [report.conclusion]
    }
}
