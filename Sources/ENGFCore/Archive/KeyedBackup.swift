import Foundation
import CryptoKit
import CommonCrypto

public struct KeyedBackup: Codable, Sendable {
    public var backup: SettingsBackup
    public var feedKeys: [UUID: String]
    public var aiKeys: [UUID: String]?

    public init(backup: SettingsBackup, feedKeys: [UUID: String], aiKeys: [UUID: String]? = nil) {
        self.backup = backup; self.feedKeys = feedKeys; self.aiKeys = aiKeys
    }

    public var services: [String] {
        let s = backup.settings
        var names: [String] = []
        if s.threatIntelProvider != .none { names.append(s.threatIntelProvider.title + (s.threatIntelAPIKey.isEmpty ? "" : " (key)")) }
        for account in s.threatIntelBackups { names.append(account.provider.title + (account.apiKey.isEmpty ? "" : " (key)")) }
        for (raw, key) in s.threatIntelParkedKeys.sorted(by: { $0.key < $1.key }) where !key.isEmpty {
            names.append((ThreatIntelProvider(rawValue: raw)?.title ?? raw) + " (key)")
        }
        if !s.shodanAPIKey.isEmpty { names.append("Shodan (key)") }
        if !s.censysToken.isEmpty { names.append("Censys (key)") }
        if !s.urlscanAPIKey.isEmpty { names.append("urlscan.io (key)") }
        if s.lookUpPrograms || !s.openHashToken.isEmpty { names.append("OpenHash" + (s.openHashToken.isEmpty ? "" : " (key)")) }
        if s.aiExplanationsEnabled || !(aiKeys ?? [:]).isEmpty { names.append("AI explanations" + ((aiKeys ?? [:]).isEmpty ? "" : " (key)")) }
        if !feedKeys.isEmpty { names.append("\(feedKeys.count) blocklist feed key\(feedKeys.count == 1 ? "" : "s")") }
        return names
    }
}

public enum KeyedBackupFile {
    public static let marker = Data("ENGFKBK1".utf8)
    public static let fileExtension = "engfbackup"
    public static let minimumPasswordLength = 12
    static let iterations: UInt32 = 600_000
    static let iterationRange: ClosedRange<UInt32> = 100_000...5_000_000
    static let saltLength = 16
    static let headerLength = 8 + 4 + 16

    public enum Failure: Error, Equatable, LocalizedError {
        case shortPassword, notThisKind, wrongPassword, unreadable, locked
        public var errorDescription: String? {
            switch self {
            case .locked: "Settings are locked. Unlock them to back up the keys."
            case .shortPassword: "The password needs at least \(KeyedBackupFile.minimumPasswordLength) characters."
            case .notThisKind: "This is not an eNGF backup with keys."
            case .wrongPassword: "The password is wrong, or the file was changed."
            case .unreadable: "The backup could not be read."
            }
        }
    }

    public static func isKeyedBackup(_ data: Data) -> Bool { data.starts(with: marker) }

    public static func seal(_ backup: KeyedBackup, password: String) throws -> Data {
        guard password.count >= minimumPasswordLength else { throw Failure.shortPassword }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        let plain = try encoder.encode(backup)
        var salt = Data(count: saltLength)
        guard salt.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, saltLength, $0.baseAddress!) }) == errSecSuccess
        else { throw Failure.unreadable }
        var count = iterations.bigEndian
        let header = marker + Data(bytes: &count, count: 4) + salt
        let key = try derive(password, salt: salt, iterations: iterations)
        guard let combined = try AES.GCM.seal(plain, using: key, authenticating: header).combined else { throw Failure.unreadable }
        return header + combined
    }

    public static func open(_ data: Data, password: String) throws -> KeyedBackup {
        guard isKeyedBackup(data), data.count > headerLength, data.count <= SettingsBackup.maxBytes else { throw Failure.notThisKind }
        let header = data.prefix(headerLength)
        let count = header.dropFirst(8).prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard iterationRange.contains(count) else { throw Failure.unreadable }
        let salt = header.suffix(saltLength)
        let key = try derive(password, salt: Data(salt), iterations: count)
        let plain: Data
        do {
            let box = try AES.GCM.SealedBox(combined: data.dropFirst(headerLength))
            plain = try AES.GCM.open(box, using: key, authenticating: Data(header))
        } catch { throw Failure.wrongPassword }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        guard let keyed = try? decoder.decode(KeyedBackup.self, from: plain) else { throw Failure.unreadable }
        let checked = try SettingsBackup.decode(try { let e = JSONEncoder(); e.dateEncodingStrategy = .secondsSince1970; return try e.encode(keyed.backup) }())
        return KeyedBackup(backup: checked, feedKeys: keyed.feedKeys, aiKeys: keyed.aiKeys)
    }

    static func derive(_ password: String, salt: Data, iterations: UInt32) throws -> SymmetricKey {
        let secret = Array(password.utf8)
        var key = [UInt8](repeating: 0, count: 32)
        let status = salt.withUnsafeBytes { saltBytes in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), secret.map { Int8(bitPattern: $0) }, secret.count,
                                 saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                 CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations, &key, key.count)
        }
        guard status == kCCSuccess else { throw Failure.unreadable }
        return SymmetricKey(data: key)
    }
}

public extension AppSettings {
    func loweredProtection(by file: AppSettings) -> [String] {
        var found: [String] = []
        func turnsOn(_ path: KeyPath<AppSettings, Bool>, _ name: String) { if file[keyPath: path] && !self[keyPath: path] { found.append(name) } }
        func turnsOff(_ path: KeyPath<AppSettings, Bool>, _ name: String) { if !file[keyPath: path] && self[keyPath: path] { found.append(name) } }
        func sends(_ path: KeyPath<AppSettings, String>, _ name: String) {
            let value = file[keyPath: path]
            if !value.isEmpty && value != self[keyPath: path] { found.append("\(name) \(value)") }
        }
        turnsOn(\.commandLineEnabled, "command line access")
        turnsOn(\.commandLineMayChange, "changes from the command line")
        turnsOn(\.shortcutsMayLowerProtection, "Shortcuts that lower protection")
        turnsOn(\.shortcutsMayReadConnections, "Shortcuts that read connections")
        turnsOn(\.allowUnanswered, "allowing unanswered alerts")
        turnsOn(\.newAppsLetThrough, "letting new applications through")
        turnsOn(\.allowIncomingFromLocalNetwork, "incoming connections from the local network")
        turnsOff(\.markAutoRulesUnapproved, "auto-added rules joining without approval")
        turnsOff(\.settingsEditingProtected, "no settings lock")
        turnsOff(\.ignoreSyntheticInput, "accepting synthetic clicks")
        turnsOn(\.aiIncludesCommandLine, "command lines in AI questions")
        turnsOff(\.reviewsAIRequests, "AI questions sent without showing them")
        turnsOn(\.helpersAnyProgram, "rules that allow any helper program")
        turnsOff(\.inspectionEnabled, "no deep packet inspection")
        turnsOff(\.intrusionDetection, "no intrusion detection")
        turnsOff(\.intrusionPrevention, "no intrusion prevention")
        turnsOff(\.inspectionBlocksMismatch, "no blocking of protocol mismatches")
        turnsOff(\.inspectionBlocksWeakTls, "no blocking of weak TLS")
        turnsOff(\.spoofDetectionEnabled, "no network spoof detection")
        turnsOff(\.volumeBaselineEnabled, "no unusual data volume detection")
        turnsOff(\.vpnKillSwitch, "no VPN kill switch")
        turnsOff(\.inspectionUsesImportedRules, "no imported inspection rules")
        turnsOff(\.attackPatternAutoBlockEnabled, "no automatic block of attack patterns")
        turnsOff(\.autoLockdownOnCritical, "no lockdown on critical findings")
        turnsOff(\.readServerNames, "no server names from TLS")
        if newAppReportDays > 0 {
            if newAppsHeld && (!file.newAppsHeld || file.newAppReportDays <= 0) { found.append("no holding of new applications") }
            else if file.newAppReportDays <= 0 { found.append("no reports on new applications") }
        }
        turnsOff(\.callModeOn, "no call mode")
        turnsOff(\.keepsEvidence, "no evidence kept with critical findings")
        turnsOff(\.recordsTlsPosture, "no TLS figures per application")
        turnsOff(\.showAlerts, "no connection alerts")
        turnsOff(\.notificationsEnabled, "no notifications")
        turnsOff(\.notifyOnThreats, "no notifications of threats")
        let notices: [KeyPath<AppSettings, Bool>] = [\.notifyOnPrompts, \.notifyOnDevices, \.notifyOnTimeouts, \.notifyOnListFailures, \.notifyOnSilentDecisions, \.notifyOnProfileSwitch]
        let silenced = notices.count { self[keyPath: $0] && !file[keyPath: $0] }
        if silenced > 0 { found.append("fewer kinds of notifications (\(silenced))") }
        turnsOff(\.autoUpdateBlocklists, "no automatic blocklist updates")
        turnsOff(\.switchProfilesAutomatically, "no automatic profile switching")
        turnsOn(\.switchProfilesAutomatically, "automatic profile switching")
        turnsOff(\.askOnUnknownNetwork, "no question on unknown networks")
        turnsOff(\.reviewBlocklistUpdates, "blocklist updates taken without review")
        if attackPatternAutoBlockEnabled && file.attackPatternAutoBlockTTLMinutes < attackPatternAutoBlockTTLMinutes { found.append("shorter blocks of attack patterns") }
        turnsOff(\.dnsSinkholeBlocklists, "no DNS answers from blocklists")
        turnsOff(\.dnsProtectionEnabled, "no DNS protection")
        turnsOff(\.hostsGuardEnabled, "no hosts file guard")
        turnsOff(\.tripwireCanariesEnabled, "no tripwire files")
        turnsOff(\.honeyPortEnabled, "no decoy port")
        turnsOff(\.canaryWatchEnabled, "no watch on tripwire files")
        turnsOff(\.autostartWatchEnabled, "no watch on login items")
        turnsOff(\.processTreeEnabled, "no process tree")
        turnsOff(\.asksAfterSecretRead, "no question after secrets are read")
        turnsOff(\.launchBlockingEnabled, "no launch blocking")
        turnsOff(\.launchAskEnabled, "no question before downloaded programs open")
        turnsOff(\.checksKnownFlaws, "no check for known flaws")
        turnsOff(\.asksNewServersOfFlawed, "no question for programs with known flaws")
        turnsOff(\.lockHidesContent, "content shown while locked")
        turnsOff(\.revertRiskyChanges, "no undo of risky changes")
        turnsOff(\.encryptSavedConfiguration, "saved configuration not encrypted")
        turnsOff(\.ruleSyncSealed, "rule sync without a seal")
        func weakens(_ path: KeyPath<AppSettings, CaptureAccessMode>, _ name: String) {
            if file[keyPath: path] != self[keyPath: path], self[keyPath: path] == .enforce || file[keyPath: path] == .off { found.append(name) }
        }
        weakens(\.captureAccessMode, "weaker packet capture protection")
        weakens(\.fileProtectionMode, "weaker protection of eNGF’s files")
        weakens(\.secretAccessMode, "weaker protection of secrets")
        weakens(\.encryptionMode, "weaker ransomware protection")
        if file.connectionRates.isLooser(than: connectionRates) { found.append("weaker connection rate limits") }
        if !file.connectionRates.detectsScans && connectionRates.detectsScans { found.append("no scan detection") }
        func drops(_ count: Int, _ name: String) { if count > 0 { found.append("fewer \(name) (\(count))") } }
        drops(inspectionCatalogRules.subtracting(file.inspectionCatalogRules).count, "inspection rules")
        drops(inspectionDropRules.subtracting(file.inspectionDropRules).count, "inspection rules that block")
        drops(Set(dnsBlockedSuffixes).subtracting(file.dnsBlockedSuffixes).count, "blocked DNS names")
        drops(Set(dnsBlockedTypes).subtracting(file.dnsBlockedTypes).count, "blocked DNS record types")
        drops(Set(callModeApps).subtracting(file.callModeApps).count, "applications blocked in call mode")
        drops(launchRules.count { rule in !rule.allow && !file.launchRules.contains { $0.hasSameContent(as: rule) } }, "launch blocks")
        let looser = file.appLimits == appLimits ? 0 : appLimits.count { $0.isLoosened(in: file.appLimits, beside: appLimits) }
        if looser > 0 { found.append("looser application limits (\(looser))") }
        let denied: [KeyPath<AppSettings, [CaptureAccessRule]>] = [\.captureAccessRules, \.secretAccessRules, \.encryptionRules]
        drops(denied.map { path in self[keyPath: path].count { rule in !rule.allow && !file[keyPath: path].contains { $0.content == rule.content } } }.reduce(0, +), "access blocks")
        for rule in file.launchRules where rule.allow && !launchRules.contains(where: { $0.hasSameContent(as: rule) }) { found.append("letting \(rule.value) run") }
        if let cleared = file.alertsClearedAt, cleared > alertsClearedAt ?? .distantPast { found.append("cleared findings") }
        if file.historyRetentionDays < historyRetentionDays { found.append("history kept for \(file.historyRetentionDays == 1 ? "1 day" : "\(file.historyRetentionDays) days")") }
        if file.evidenceRetentionDays < evidenceRetentionDays { found.append("evidence kept for \(file.evidenceRetentionDays == 1 ? "1 day" : "\(file.evidenceRetentionDays) days")") }
        if file.allowUnanswered && allowUnanswered && file.alertTimeout < alertTimeout { found.append("unanswered alerts allowed sooner") }
        if !syslogTarget.isEmpty && file.syslogTarget.isEmpty { found.append("no log forwarding") }
        if syslogTransport == .tls && file.syslogTransport != .tls && !file.syslogTarget.isEmpty { found.append("log forwarding without encryption") }
        if !webhookURL.isEmpty && file.webhookURL.isEmpty { found.append("no webhook") }
        if !syslogPinnedSHA256.isEmpty && file.syslogPinnedSHA256 != syslogPinnedSHA256 { found.append("another certificate for log forwarding") }
        sends(\.detonationAnalyzerPath, "running")
        sends(\.webhookURL, "webhook to")
        sends(\.syslogTarget, "log forwarding to")
        turnsOn(\.syslogAuditRecords, "audit log forwarding")
        sends(\.dnsUpstreamURL, "DNS through")
        sends(\.exitLookupURL, "exit lookup through")
        sends(\.aiEndpointURL, "AI questions to")
        sends(\.threatIntelBaseURL, "reputation lookups to")
        sends(\.dnsSinkholeAddress, "sending blocked names to")
        if file.dnsAppResolvers.contains(where: { !dnsAppResolvers.contains($0) }) { found.append("DNS resolvers for single apps") }
        if file.dnsOverrides.contains(where: { !dnsOverrides.contains($0) }) { found.append("redirecting names in the hosts file") }
        for app in file.inspectionExemptApps where !inspectionExemptApps.contains(app) { found.append("no intrusion prevention for \(app.name)") }
        for host in file.alertsIgnoredHosts where !alertsIgnoredHosts.contains(host) { found.append("silencing alerts for \(host)") }
        for kind in file.alertsIgnoredKinds where !alertsIgnoredKinds.contains(kind) { found.append("silencing \(kind) findings") }
        for range in file.localRanges where !localRanges.contains(range) { found.append("treating \(range) as the local network") }
        for rule in file.encryptionRules where rule.allow && !encryptionRules.contains(rule) { found.append("no ransomware check for \(rule.path ?? rule.signingID ?? "a program")") }
        for rule in file.captureAccessRules where rule.allow && !captureAccessRules.contains(rule) { found.append("packet capture for \(rule.path ?? rule.signingID ?? "a program")") }
        for rule in file.secretAccessRules where rule.allow && !secretAccessRules.contains(rule) { found.append("reading secrets by \(rule.path ?? rule.signingID ?? "a program")") }
        for allowance in file.launchAllowances where !launchAllowances.contains(allowance) { found.append("letting \(allowance.name) run") }
        for folder in file.ruleSyncFolders where !ruleSyncFolders.contains(folder) { found.append("rule sync with \(folder)") }
        let trustedByID = Dictionary(ruleSyncTrustedPeers.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for card in file.ruleSyncTrustedPeers {
            if let mine = trustedByID[card.id] {
                if mine.signingKey != card.signingKey || mine.agreementKey != card.agreementKey { found.append("trusting new keys for \(card.name)") }
            } else {
                found.append("trusting rules from \(card.name)")
            }
        }
        return found
    }

    func takingEverything(from file: AppSettings) -> AppSettings {
        var result = file
        func keep<Value>(_ path: WritableKeyPath<AppSettings, Value>) { result[keyPath: path] = self[keyPath: path] }
        keep(\.ruleSyncID); keep(\.reportFolderBookmark); keep(\.reportLastRun); keep(\.learningUntil); keep(\.learningReviewSince)
        keep(\.callProfileID)
        result.appLimits = AppLimit.keepingLiftedDays(file.appLimits, from: appLimits)
        return result
    }
}
