import AppIntents
import ENGFCore
import ENGFUI

struct ExitCountryIntent: AppIntent {
    static let title: LocalizedStringResource = "Get eNGF Exit Country"
    static let description = IntentDescription("Says which country this Mac's traffic leaves through, as rules with an exit country see it. Never the address. Needs Shortcuts may read connections in eNGF Settings.")
    func perform() async throws -> some TextResult {
        let done = try await loadedModel().shortcutExitCountry()
        return text(done)
    }
}

struct SiteCheckIntent: AppIntent {
    static let title: LocalizedStringResource = "Check a Site with eNGF"
    static let description = IntentDescription("Runs Site Check for one host: eNGF rules, DNS, TCP, TLS and the route, then names the first step that fails. Contacts only that host. Needs Shortcuts may read connections in eNGF Settings.")
    @Parameter(title: "Host") var host: String
    func perform() async throws -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
        let lines = try await loadedModel().shortcutSiteCheck(host: host)
        return listing(lines)
    }
}
