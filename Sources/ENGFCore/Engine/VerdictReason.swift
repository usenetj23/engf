import Foundation

enum VerdictReason {
    private static let slot = StoredTemplate.slot

    static let filterOff = stored("Filter is off, connection not evaluated")
    static let systemEssential = stored("Network address setup by macOS, always allowed")
    static let killSwitch = stored("VPN kill switch: this connection would not go through a VPN")
    static let localIncoming = stored("No rule matched: incoming connections from the local network are allowed")
    static let lockdownIncoming = stored("Lockdown is on: incoming connections need an explicit Allow rule")
    static let lockdownLocal = stored("Lockdown is on: the local network stays reachable")
    static let lockdown = stored("Lockdown is on: only connections with an Allow rule go through")
    static let noRules = stored("The rules could not be read: only what the Mac needs goes through")
    static let closedDenied = stored("eNGF was closed: connections it would ask about are blocked")
    static let closedAllowed = stored("No rule matched. Allowed because eNGF was not running to ask")
    static let closedAsked = stored("Blocked because eNGF was not running to ask")
    static let quitAllowed = stored("Allowed because eNGF quit before the question was answered")
    static let quitDenied = stored("Blocked because eNGF quit before the question was answered")
    private static let incomingAllowed = stored("No rule matched: incoming connections are allowed by default")
    private static let incomingDenied = stored("No rule matched: incoming connections are denied by default")
    private static let alertMode = stored("No rule matched: Alert Mode asks you")
    private static let silentAllow = stored("No rule matched: Silent Allow lets it through")
    private static let silentDeny = stored("No rule matched: Silent Deny blocks it")
    private static let programChanged = stored("The program changed since its rule was made.")
    private static let pausedForNow = stored("Protection is paused until the Mac restarts, so every connection is allowed")

    private static let pausedUntil = StoredTemplate(stored("Protection is paused until \(slot), so every connection is allowed"))
    private static let callModeText = StoredTemplate(stored("Call or game mode is on: new connections of \(slot) are blocked until it ends"))
    private static let dataLimitText = StoredTemplate(stored("Data limit reached: \(slot) used its daily data, new connections are blocked until \(slot)"))
    private static let blocklistText = StoredTemplate(stored("Blocked by blocklist “\(slot)” (matches \(slot))"))
    private static let blocklistAliasText = StoredTemplate(stored("Blocked by blocklist “\(slot)” (matches \(slot)) because \(slot) is an alias of \(slot)"))
    private static let vpnOnly = StoredTemplate(stored("Only through VPN: \(slot)"))
    private static let exitKnown = StoredTemplate(stored("Exit country: \(slot) is allowed \(slot), the exit country is \(slot)"))
    private static let exitUnknown = StoredTemplate(stored("Exit country: \(slot) is allowed \(slot), the exit country is not known"))
    private static let lockdownDenied = StoredTemplate(stored("Lockdown is on: only Allow rules pass (“\(slot)” would have denied it)"))
    private static let lockdownAsked = StoredTemplate(stored("Lockdown is on: only Allow rules pass (“\(slot)” would have asked about it)"))
    private static let monitoringDenied = StoredTemplate(stored("Monitoring mode: “\(slot)” would have denied it; the connection was allowed"))
    private static let monitoringAsked = StoredTemplate(stored("Monitoring mode: “\(slot)” would have asked about it; the connection was allowed"))
    static let reportOnlyPrefix = "Report only:"
    private static let reportOnlyText = StoredTemplate(stored("Report only: “\(slot)” would have denied it; the connection was allowed"))

    static func paused(until end: Date?) -> String {
        end.map { pausedUntil($0.formatted(date: .omitted, time: .shortened)) } ?? pausedForNow
    }

    static func callMode(_ app: AppRef) -> String { callModeText(app.name) }

    static func dataLimit(_ app: AppRef, until end: Date) -> String {
        dataLimitText(app.name, end.formatted(date: .omitted, time: .shortened))
    }

    static func blocklist(_ name: String, entry: String, alias: String?, host: String?) -> String {
        guard let alias, let host else { return blocklistText(name, entry) }
        return blocklistAliasText(name, entry, host, alias)
    }

    static func rule(_ rule: Rule, _ appGroups: [AppGroup]) -> String {
        let title = rule.storedTitle(appGroups: appGroups)
        let name = rule.name.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty || name == title ? title : "\(name): \(title)"
    }

    static func aliases(in reason: String) -> [String: [String]] {
        guard var answer = ControlLibrary.alias.ask({ $0.exactText(reason) }), let host = answer.text(), let alias = answer.text() else { return [:] }
        return [host: [alias]]
    }

    static func incomingDefault(_ action: RuleAction) -> String { action == .allow ? incomingAllowed : incomingDenied }

    static func unmatched(_ mode: OperatingMode) -> String {
        switch mode {
        case .alert: alertMode
        case .silentAllow: silentAllow
        case .silentDeny: silentDeny
        }
    }

    static func noting(programChanged isChanged: Bool, _ reason: String) -> String {
        isChanged ? "\(programChanged) \(reason)" : reason
    }

    static func onlyThroughVPN(_ rule: Rule, _ appGroups: [AppGroup]) -> String { vpnOnly(rule.storedTitle(appGroups: appGroups)) }

    static func exitCountry(_ rule: Rule, _ appGroups: [AppGroup], exit: String?) -> String {
        let title = rule.storedTitle(appGroups: appGroups), allowed = Localization.inEnglish { rule.exitCountry?.phrase } ?? ""
        return exit.map { exitKnown(title, allowed, CountryCatalog.storedName(of: $0)) } ?? exitUnknown(title, allowed)
    }

    static func lockdown(_ rule: Rule, _ appGroups: [AppGroup]) -> String {
        (rule.action == .ask ? lockdownAsked : lockdownDenied)(rule.storedTitle(appGroups: appGroups))
    }

    static func monitoring(_ verdict: Verdict) -> String {
        (verdict.action == .ask ? monitoringAsked : monitoringDenied)(verdict.reason)
    }

    static func reportOnly(_ verdict: Verdict) -> String { reportOnlyText(verdict.reason) }
}
