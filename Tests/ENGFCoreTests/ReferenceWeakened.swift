import Foundation
@testable import ENGFCore


extension AppSettings {
    func referenceLoweredProtection(by file: AppSettings) -> [String] {
        var found: [String] = []
        func turnsOn(_ path: KeyPath<AppSettings, Bool>, _ name: String) { if file[keyPath: path] && !self[keyPath: path] { found.append(name) } }
        func turnsOff(_ path: KeyPath<AppSettings, Bool>, _ name: String) { if !file[keyPath: path] && self[keyPath: path] { found.append(name) } }
        func sends(_ path: KeyPath<AppSettings, String>, _ text: (String) -> String) {
            let value = file[keyPath: path]
            if !value.isEmpty && value != self[keyPath: path] { found.append(text(value)) }
        }
        turnsOn(\.commandLineEnabled, tr("command line access"))
        turnsOn(\.commandLineMayChange, tr("changes from the command line"))
        turnsOn(\.aiAppsMayAsk, tr("access for AI apps (MCP)"))
        turnsOff(\.commandLineAsksFirst, tr("changes from the command line without a question"))
        turnsOn(\.shortcutsMayLowerProtection, tr("Shortcuts that lower protection"))
        turnsOn(\.shortcutsMayReadConnections, tr("Shortcuts that read connections"))
        turnsOn(\.allowUnanswered, tr("allowing unanswered alerts"))
        turnsOn(\.newAppsLetThrough, tr("letting new applications through"))
        turnsOn(\.allowIncomingFromLocalNetwork, tr("incoming connections from the local network"))
        turnsOff(\.markAutoRulesUnapproved, tr("auto-added rules joining without approval"))
        turnsOff(\.settingsEditingProtected, tr("no settings lock"))
        turnsOff(\.ignoreSyntheticInput, tr("accepting synthetic clicks"))
        turnsOn(\.aiIncludesCommandLine, tr("command lines in AI questions"))
        turnsOff(\.reviewsAIRequests, tr("AI questions sent without showing them"))
        turnsOn(\.helpersAnyProgram, tr("rules that allow any helper program"))
        turnsOff(\.inspectionEnabled, tr("no deep packet inspection"))
        turnsOff(\.intrusionDetection, tr("no intrusion detection"))
        turnsOff(\.intrusionPrevention, tr("no intrusion prevention"))
        turnsOff(\.inspectionBlocksMismatch, tr("no blocking of protocol mismatches"))
        turnsOff(\.inspectionBlocksWeakTls, tr("no blocking of weak TLS"))
        turnsOff(\.spoofDetectionEnabled, tr("no network spoof detection"))
        turnsOff(\.volumeBaselineEnabled, tr("no unusual data volume detection"))
        turnsOff(\.vpnKillSwitch, tr("no VPN kill switch"))
        turnsOff(\.inspectionUsesImportedRules, tr("no imported inspection rules"))
        turnsOff(\.attackPatternAutoBlockEnabled, tr("no automatic block of attack patterns"))
        turnsOff(\.autoLockdownOnCritical, tr("no lockdown on critical findings"))
        turnsOff(\.readServerNames, tr("no server names from TLS"))
        turnsOff(\.blocksWhenClosed, tr("unknown connections allowed while eNGF is closed"))
        turnsOff(\.blocklistsFollowAliases, tr("blocklists that do not follow DNS aliases"))
        turnsOff(\.countsUnknownCountries, tr("country rules that leave out unknown countries"))
        if newAppReportDays > 0 {
            if newAppsHeld && (!file.newAppsHeld || file.newAppReportDays <= 0) { found.append(tr("no holding of new applications")) }
            else if file.newAppReportDays <= 0 { found.append(tr("no reports on new applications")) }
        }
        turnsOff(\.callModeOn, tr("no call mode"))
        turnsOff(\.keepsEvidence, tr("no evidence kept with critical findings"))
        turnsOff(\.recordsTlsPosture, tr("no TLS figures per application"))
        turnsOff(\.showAlerts, tr("no connection alerts"))
        turnsOff(\.notificationsEnabled, tr("no notifications"))
        turnsOff(\.notifyOnThreats, tr("no notifications of threats"))
        let notices: [KeyPath<AppSettings, Bool>] = [\.notifyOnPrompts, \.notifyOnDevices, \.notifyOnTimeouts, \.notifyOnListFailures, \.notifyOnSilentDecisions, \.notifyOnProfileSwitch]
        let silenced = notices.count { self[keyPath: $0] && !file[keyPath: $0] }
        if silenced > 0 { found.append(tr("fewer kinds of notifications (\(silenced))")) }
        turnsOff(\.autoUpdateBlocklists, tr("no automatic blocklist updates"))
        turnsOff(\.switchProfilesAutomatically, tr("no automatic profile switching"))
        turnsOn(\.switchProfilesAutomatically, tr("automatic profile switching"))
        turnsOff(\.askOnUnknownNetwork, tr("no question on unknown networks"))
        turnsOff(\.reviewBlocklistUpdates, tr("blocklist updates taken without review"))
        if attackPatternAutoBlockEnabled && file.attackPatternAutoBlockTTLMinutes < attackPatternAutoBlockTTLMinutes { found.append(tr("shorter blocks of attack patterns")) }
        turnsOff(\.dnsSinkholeBlocklists, tr("no DNS answers from blocklists"))
        turnsOff(\.dnsProtectionEnabled, tr("no DNS protection"))
        turnsOff(\.hostsGuardEnabled, tr("no hosts file guard"))
        turnsOff(\.tripwireCanariesEnabled, tr("no canary files"))
        turnsOff(\.honeyPortEnabled, tr("no decoy port"))
        turnsOff(\.canaryWatchEnabled, tr("no watch on canary files"))
        turnsOff(\.autostartWatchEnabled, tr("no watch on shell startup files, cron tables and login hooks"))
        turnsOff(\.processTreeEnabled, tr("no process tree"))
        turnsOff(\.asksAfterSecretRead, tr("no question after secrets are read"))
        turnsOff(\.launchBlockingEnabled, tr("no launch blocking"))
        turnsOff(\.launchAskEnabled, tr("no question before downloaded programs open"))
        turnsOff(\.checksKnownFlaws, tr("no check for known flaws"))
        turnsOff(\.asksNewServersOfFlawed, tr("no question for programs with known flaws"))
        turnsOff(\.lockHidesContent, tr("content shown while locked"))
        turnsOff(\.revertRiskyChanges, tr("no undo of risky changes"))
        turnsOff(\.encryptSavedConfiguration, tr("saved configuration not encrypted"))
        turnsOff(\.ruleSyncSealed, tr("rule sync without a seal"))
        func weakens(_ path: KeyPath<AppSettings, CaptureAccessMode>, _ name: String) {
            if file[keyPath: path] != self[keyPath: path], self[keyPath: path] == .enforce || file[keyPath: path] == .off { found.append(name) }
        }
        weakens(\.captureAccessMode, tr("weaker packet capture protection"))
        weakens(\.fileProtectionMode, tr("weaker protection of eNGF’s files"))
        weakens(\.secretAccessMode, tr("weaker protection of secrets"))
        weakens(\.envFileMode, tr("weaker protection of .env files"))
        weakens(\.encryptionMode, tr("weaker ransomware protection"))
        if file.connectionRates.isLooser(than: connectionRates) { found.append(tr("weaker connection rate limits")) }
        if !file.connectionRates.detectsScans && connectionRates.detectsScans { found.append(tr("no scan detection")) }
        func drops(_ count: Int, _ text: (Int) -> String) { if count > 0 { found.append(text(count)) } }
        drops(inspectionCatalogRules.subtracting(file.inspectionCatalogRules).count) { tr("fewer inspection rules (\($0))") }
        drops(inspectionDropRules.subtracting(file.inspectionDropRules).count) { tr("fewer inspection rules that block (\($0))") }
        drops(Set(dnsBlockedSuffixes).subtracting(file.dnsBlockedSuffixes).count) { tr("fewer blocked DNS names (\($0))") }
        drops(Set(dnsBlockedTypes).subtracting(file.dnsBlockedTypes).count) { tr("fewer blocked DNS record types (\($0))") }
        drops(Set(callModeApps).subtracting(file.callModeApps).count) { tr("fewer applications blocked in call mode (\($0))") }
        drops(launchRules.count { rule in !rule.allow && !file.launchRules.contains { $0.hasSameContent(as: rule) } }) { tr("fewer launch blocks (\($0))") }
        let looser = file.appLimits == appLimits ? 0 : appLimits.count { $0.isLoosened(in: file.appLimits, beside: appLimits) }
        if looser > 0 { found.append(tr("looser application limits (\(looser))")) }
        let denied: [KeyPath<AppSettings, [CaptureAccessRule]>] = [\.captureAccessRules, \.secretAccessRules, \.encryptionRules, \.envFileRules]
        drops(denied.map { path in self[keyPath: path].count { rule in !rule.allow && !file[keyPath: path].contains { $0.content == rule.content } } }.reduce(0, +)) { tr("fewer access blocks (\($0))") }
        for rule in file.launchRules where rule.allow && !launchRules.contains(where: { $0.hasSameContent(as: rule) }) { found.append(tr("letting \(rule.value) run")) }
        if let cleared = file.alertsClearedAt, cleared > alertsClearedAt ?? .distantPast { found.append(tr("cleared findings")) }
        if file.historyRetentionDays < historyRetentionDays { found.append(tr("history kept for \(file.historyRetentionDays) days")) }
        if file.evidenceRetentionDays < evidenceRetentionDays { found.append(tr("evidence kept for \(file.evidenceRetentionDays) days")) }
        if file.allowUnanswered && allowUnanswered && file.alertTimeout < alertTimeout { found.append(tr("unanswered alerts allowed sooner")) }
        if !syslogTarget.isEmpty && file.syslogTarget.isEmpty { found.append(tr("no log forwarding")) }
        if syslogTransport == .tls && file.syslogTransport != .tls && !file.syslogTarget.isEmpty { found.append(tr("log forwarding without encryption")) }
        if !webhookURL.isEmpty && file.webhookURL.isEmpty { found.append(tr("no webhook")) }
        if !syslogPinnedSHA256.isEmpty && file.syslogPinnedSHA256 != syslogPinnedSHA256 { found.append(tr("another certificate for log forwarding")) }
        sends(\.detonationAnalyzerPath) { tr("running \($0)") }
        sends(\.webhookURL) { tr("webhook to \($0)") }
        sends(\.syslogTarget) { tr("log forwarding to \($0)") }
        turnsOn(\.syslogAuditRecords, tr("audit log forwarding"))
        sends(\.dnsUpstreamURL) { tr("DNS through \($0)") }
        sends(\.exitLookupURL) { tr("exit lookup through \($0)") }
        sends(\.aiEndpointURL) { tr("AI questions to \($0)") }
        sends(\.threatIntelBaseURL) { tr("reputation lookups to \($0)") }
        sends(\.dnsSinkholeAddress) { tr("sending blocked names to \($0)") }
        if file.dnsAppResolvers.contains(where: { !dnsAppResolvers.contains($0) }) { found.append(tr("DNS resolvers for single apps")) }
        if file.dnsOverrides.contains(where: { !dnsOverrides.contains($0) }) { found.append(tr("redirecting names in the hosts file")) }
        for app in file.inspectionExemptApps where !inspectionExemptApps.contains(app) { found.append(tr("no intrusion prevention for \(app.name)")) }
        for host in file.alertsIgnoredHosts where !alertsIgnoredHosts.contains(host) { found.append(tr("silencing alerts for \(host)")) }
        for kind in file.alertsIgnoredKinds where !alertsIgnoredKinds.contains(kind) { found.append(tr("silencing \(SecurityAlertKind(rawValue: kind)?.title ?? kind) findings")) }
        for range in file.localRanges where !localRanges.contains(range) { found.append(tr("treating \(range) as the local network")) }
        for rule in file.encryptionRules where rule.allow && !encryptionRules.contains(rule) { found.append((rule.path ?? rule.signingID).map { tr("no ransomware check for \($0)") } ?? tr("no ransomware check for a program")) }
        for rule in file.captureAccessRules where rule.allow && !captureAccessRules.contains(rule) { found.append((rule.path ?? rule.signingID).map { tr("packet capture for \($0)") } ?? tr("packet capture for a program")) }
        for rule in file.envFileRules where rule.allow && !envFileRules.contains(rule) { found.append((rule.path ?? rule.signingID).map { tr("reading .env files by \($0)") } ?? tr("reading .env files by a program")) }
        for rule in file.secretAccessRules where rule.allow && !secretAccessRules.contains(rule) { found.append((rule.path ?? rule.signingID).map { tr("reading secrets by \($0)") } ?? tr("reading secrets by a program")) }
        for allowance in file.launchAllowances where !launchAllowances.contains(allowance) { found.append(tr("letting \(allowance.name) run")) }
        for folder in file.ruleSyncFolders where !ruleSyncFolders.contains(folder) { found.append(tr("rule sync with \(folder)")) }
        let trustedByID = Dictionary(ruleSyncTrustedPeers.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for card in file.ruleSyncTrustedPeers {
            if let mine = trustedByID[card.id] {
                if mine.signingKey != card.signingKey || mine.agreementKey != card.agreementKey { found.append(tr("trusting new keys for \(card.name)")) }
            } else {
                found.append(tr("trusting rules from \(card.name)"))
            }
        }
        return found
    }
}

private extension AppLimit {
    func isLoosened(in file: [AppLimit], beside own: [AppLimit]) -> Bool {
        if let mine = dailyBytes, mine > 0 {
            guard file.contains(where: { $0.appID == appID && $0.app.namesSameProgram(as: app) && $0.hasDailyLimit && ($0.dailyBytes ?? 0) <= mine }) else { return true }
        }
        let mine = speed
        guard mine.isActive else { return false }
        let theirs = file.filter { $0.speed.isActive && ($0.app.namesSameProgram(as: app) || ($0.app.mayNameSameProgram(as: app) && !own.map(\.speed).contains($0.speed))) }
        func rises(_ path: KeyPath<SpeedLimit, Int?>, _ other: SpeedLimit) -> Bool { mine[keyPath: path].map { (other[keyPath: path] ?? .max) > $0 } ?? false }
        return !theirs.contains { $0.app.namesSameProgram(as: app) } || theirs.contains { other in
            rises(\.downBytesPerSecond, other.speed) || rises(\.upBytesPerSecond, other.speed) || (limitsOtherUDP && !other.limitsOtherUDP)
        }
    }
}

private extension AppRef {
    func namesSameProgram(as other: AppRef) -> Bool {
        identifyBy == other.identifyBy && bundleID == other.bundleID && teamID == other.teamID && path == other.path && pinnedHash == other.pinnedHash
    }

    func mayNameSameProgram(as other: AppRef) -> Bool {
        if let bundleID, let otherID = other.bundleID, bundleID == otherID || bundleID.hasPrefix(otherID + ".") { return true }
        return namesSameProgram(as: other) || (path != nil && path == other.path)
    }
}

private extension ConnectionRatePolicy {
    func isLooser(than other: ConnectionRatePolicy) -> Bool {
        guard other.mode != .off else { return false }
        return mode.strictness < other.mode.strictness
            || maxConnections * other.windowSeconds > other.maxConnections * windowSeconds
            || (other.mode == .block && blockMinutes < other.blockMinutes)
    }
}

extension ConnectionRateMode {
    var strictness: Int {
        switch self {
        case .off: 0
        case .warn: 1
        case .block: 2
        }
    }
}

extension CaptureAccessRule {
    func namesSameProgram(as other: CaptureAccessRule) -> Bool {
        signingID == other.signingID && teamID == other.teamID && path == other.path && place == other.place
    }
}
