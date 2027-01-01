import ENGFRust
import Foundation

public extension AppSettings {
    func loweredProtection(by file: AppSettings) -> [String] {
        let unread = [tr("it could not be read")]
        guard let old = try? JSONEncoder().encode(self), let new = try? JSONEncoder().encode(file) else { return unread }
        let answer = old.withUnsafeBytes { old in
            new.withUnsafeBytes { new in
                let (old, new) = (old.bindMemory(to: UInt8.self), new.bindMemory(to: UInt8.self))
                return engf_settings_weakened(old.baseAddress, old.count, new.baseAddress, new.count)
            }
        }
        guard var block = answer.map({ PcapBlock($0) }) else { return unread }
        return block.list { block in
            let setting = block.text(), how = Weakening(rawValue: block.number()), number = block.count(), text = block.optional { $0.text() }
            return how?.sentence(setting, number, text) ?? setting
        }
    }
}

private enum Weakening: UInt8 {
    case on, off, weaker, fewer, shorter, gone, sends, added, changed

    func sentence(_ setting: String, _ number: Int, _ given: String?) -> String {
        let text = given ?? ""
        return switch (setting, self) {
        case ("commandLineEnabled", .on): tr("command line access")
        case ("commandLineMayChange", .on): tr("changes from the command line")
        case ("aiAppsMayAsk", .on): tr("access for AI apps (MCP)")
        case ("shortcutsMayLowerProtection", .on): tr("Shortcuts that lower protection")
        case ("shortcutsMayReadConnections", .on): tr("Shortcuts that read connections")
        case ("allowUnanswered", .on): tr("allowing unanswered alerts")
        case ("newAppsLetThrough", .on): tr("letting new applications through")
        case ("allowIncomingFromLocalNetwork", .on): tr("incoming connections from the local network")
        case ("aiIncludesCommandLine", .on): tr("command lines in AI questions")
        case ("helpersAnyProgram", .on): tr("rules that allow any helper program")
        case ("switchProfilesAutomatically", .on): tr("automatic profile switching")
        case ("syslogAuditRecords", .on): tr("audit log forwarding")
        case ("commandLineAsksFirst", .off): tr("changes from the command line without a question")
        case ("markAutoRulesUnapproved", .off): tr("auto-added rules joining without approval")
        case ("settingsEditingProtected", .off): tr("no settings lock")
        case ("ignoreSyntheticInput", .off): tr("accepting synthetic clicks")
        case ("reviewsAIRequests", .off): tr("AI questions sent without showing them")
        case ("inspectionEnabled", .off): tr("no deep packet inspection")
        case ("intrusionDetection", .off): tr("no intrusion detection")
        case ("intrusionPrevention", .off): tr("no intrusion prevention")
        case ("inspectionBlocksMismatch", .off): tr("no blocking of protocol mismatches")
        case ("inspectionBlocksWeakTls", .off): tr("no blocking of weak TLS")
        case ("spoofDetectionEnabled", .off): tr("no network spoof detection")
        case ("volumeBaselineEnabled", .off): tr("no unusual data volume detection")
        case ("vpnKillSwitch", .off): tr("no VPN kill switch")
        case ("inspectionUsesImportedRules", .off): tr("no imported inspection rules")
        case ("attackPatternAutoBlockEnabled", .off): tr("no automatic block of attack patterns")
        case ("autoLockdownOnCritical", .off): tr("no lockdown on critical findings")
        case ("readServerNames", .off): tr("no server names from TLS")
        case ("blocksWhenClosed", .off): tr("unknown connections allowed while eNGF is closed")
        case ("blocklistsFollowAliases", .off): tr("blocklists that do not follow DNS aliases")
        case ("countsUnknownCountries", .off): tr("country rules that leave out unknown countries")
        case ("callModeOn", .off): tr("no call mode")
        case ("keepsEvidence", .off): tr("no evidence kept with critical findings")
        case ("recordsTlsPosture", .off): tr("no TLS figures per application")
        case ("showAlerts", .off): tr("no connection alerts")
        case ("notificationsEnabled", .off): tr("no notifications")
        case ("notifyOnThreats", .off): tr("no notifications of threats")
        case ("autoUpdateBlocklists", .off): tr("no automatic blocklist updates")
        case ("switchProfilesAutomatically", .off): tr("no automatic profile switching")
        case ("askOnUnknownNetwork", .off): tr("no question on unknown networks")
        case ("reviewBlocklistUpdates", .off): tr("blocklist updates taken without review")
        case ("dnsSinkholeBlocklists", .off): tr("no DNS answers from blocklists")
        case ("dnsProtectionEnabled", .off): tr("no DNS protection")
        case ("hostsGuardEnabled", .off): tr("no hosts file guard")
        case ("tripwireCanariesEnabled", .off): tr("no canary files")
        case ("honeyPortEnabled", .off): tr("no decoy port")
        case ("canaryWatchEnabled", .off): tr("no watch on canary files")
        case ("autostartWatchEnabled", .off): tr("no watch on shell startup files, cron tables and login hooks")
        case ("processTreeEnabled", .off): tr("no process tree")
        case ("asksAfterSecretRead", .off): tr("no question after secrets are read")
        case ("launchBlockingEnabled", .off): tr("no launch blocking")
        case ("launchAskEnabled", .off): tr("no question before downloaded programs open")
        case ("checksKnownFlaws", .off): tr("no check for known flaws")
        case ("asksNewServersOfFlawed", .off): tr("no question for programs with known flaws")
        case ("lockHidesContent", .off): tr("content shown while locked")
        case ("revertRiskyChanges", .off): tr("no undo of risky changes")
        case ("encryptSavedConfiguration", .off): tr("saved configuration not encrypted")
        case ("ruleSyncSealed", .off): tr("rule sync without a seal")
        case ("newAppsHeld", .off): tr("no holding of new applications")
        case ("newAppReportDays", .off): tr("no reports on new applications")
        case ("notifications", .fewer): tr("fewer kinds of notifications (\(number))")
        case ("attackPatternAutoBlockTTLMinutes", .shorter): tr("shorter blocks of attack patterns")
        case ("captureAccessMode", .weaker): tr("weaker packet capture protection")
        case ("fileProtectionMode", .weaker): tr("weaker protection of eNGF’s files")
        case ("secretAccessMode", .weaker): tr("weaker protection of secrets")
        case ("envFileMode", .weaker): tr("weaker protection of .env files")
        case ("encryptionMode", .weaker): tr("weaker ransomware protection")
        case ("connectionRates", .weaker): tr("weaker connection rate limits")
        case ("connectionRates", .off): tr("no scan detection")
        case ("inspectionCatalogRules", .fewer): tr("fewer inspection rules (\(number))")
        case ("inspectionDropRules", .fewer): tr("fewer inspection rules that block (\(number))")
        case ("dnsBlockedSuffixes", .fewer): tr("fewer blocked DNS names (\(number))")
        case ("dnsBlockedTypes", .fewer): tr("fewer blocked DNS record types (\(number))")
        case ("callModeApps", .fewer): tr("fewer applications blocked in call mode (\(number))")
        case ("launchRules", .fewer): tr("fewer launch blocks (\(number))")
        case ("appLimits", .weaker): tr("looser application limits (\(number))")
        case ("accessRules", .fewer): tr("fewer access blocks (\(number))")
        case ("launchRules", .added): tr("letting \(text) run")
        case ("launchAllowances", .added): tr("letting \(text) run")
        case ("alertsClearedAt", .changed): tr("cleared findings")
        case ("historyRetentionDays", .shorter): tr("history kept for \(number) days")
        case ("evidenceRetentionDays", .shorter): tr("evidence kept for \(number) days")
        case ("alertTimeout", .shorter): tr("unanswered alerts allowed sooner")
        case ("syslogTarget", .gone): tr("no log forwarding")
        case ("syslogTransport", .weaker): tr("log forwarding without encryption")
        case ("webhookURL", .gone): tr("no webhook")
        case ("syslogPinnedSHA256", .changed): tr("another certificate for log forwarding")
        case ("detonationAnalyzerPath", .sends): tr("running \(text)")
        case ("webhookURL", .sends): tr("webhook to \(text)")
        case ("syslogTarget", .sends): tr("log forwarding to \(text)")
        case ("dnsUpstreamURL", .sends): tr("DNS through \(text)")
        case ("exitLookupURL", .sends): tr("exit lookup through \(text)")
        case ("aiEndpointURL", .sends): tr("AI questions to \(text)")
        case ("threatIntelBaseURL", .sends): tr("reputation lookups to \(text)")
        case ("dnsSinkholeAddress", .sends): tr("sending blocked names to \(text)")
        case ("dnsAppResolvers", .added): tr("DNS resolvers for single apps")
        case ("dnsOverrides", .added): tr("redirecting names in the hosts file")
        case ("inspectionExemptApps", .added): tr("no intrusion prevention for \(text)")
        case ("alertsIgnoredHosts", .added): tr("silencing alerts for \(text)")
        case ("alertsIgnoredKinds", .added): tr("silencing \(SecurityAlertKind(rawValue: text)?.title ?? text) findings")
        case ("localRanges", .added): tr("treating \(text) as the local network")
        case ("encryptionRules", .added): given.map { tr("no ransomware check for \($0)") } ?? tr("no ransomware check for a program")
        case ("captureAccessRules", .added): given.map { tr("packet capture for \($0)") } ?? tr("packet capture for a program")
        case ("envFileRules", .added): given.map { tr("reading .env files by \($0)") } ?? tr("reading .env files by a program")
        case ("secretAccessRules", .added): given.map { tr("reading secrets by \($0)") } ?? tr("reading secrets by a program")
        case ("ruleSyncFolders", .added): tr("rule sync with \(text)")
        case ("ruleSyncTrustedPeers", .added): tr("trusting rules from \(text)")
        case ("ruleSyncTrustedPeers", .changed): tr("trusting new keys for \(text)")
        default: setting
        }
    }
}
