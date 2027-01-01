import Foundation

public struct SettingsEffects: Sendable, Equatable {
    public var reconfiguresFilter = false
    public var restartsResolver = false
    public var changesTripwires = false
    public var changesHomeSource = false
    public var endsAlerts = false
    public var togglesLocations = false
    public var reconnectsSyslog = false
    public var changesForwarding = false
    public var changesCaptureAccess = false

    public init(from old: AppSettings, to new: AppSettings) {
        let changed = Comparison(old: old, new: new)
        reconfiguresFilter = Self.filterChanged(changed)
        restartsResolver = Self.resolverChanged(changed)
        changesTripwires = changed[\.tripwireCanariesEnabled] || changed[\.tripwireCanaryLocation]
            || changed[\.honeyPortEnabled] || changed[\.spoofDetectionEnabled]
        changesHomeSource = changed[\.homeLocationSource]
        endsAlerts = old.showAlerts && !new.showAlerts
        togglesLocations = changed[\.showLocations]
        reconnectsSyslog = changed[\.syslogTarget] || changed[\.syslogTransport] || changed[\.syslogPinnedSHA256]
        changesForwarding = !reconnectsSyslog && (changed[\.syslogAuditRecords] || changed[\.syslogFormat])
        changesCaptureAccess = changed[\.captureAccessMode] || changed[\.captureAccessRules]
            || changed[\.fileProtectionMode] || changed[\.systemNoticesEnabled]
            || changed[\.processTreeEnabled] || changed[\.secretAccessMode] || changed[\.secretAccessRules] || changed[\.asksAfterSecretRead]
            || changed[\.canaryWatchEnabled] || changed[\.tripwireCanariesEnabled] || changed[\.autostartWatchEnabled] || changed[\.tellingLaunchesEnabled]
            || changed[\.encryptionMode] || changed[\.encryptionRules]
            || changed[\.envFileMode] || changed[\.envFileRules]
            || changed[\.launchBlockingEnabled] || changed[\.launchRules] || changed[\.launchAskEnabled] || changed[\.launchAllowances]
    }

    private struct Comparison {
        let old: AppSettings, new: AppSettings
        subscript<Value: Equatable>(_ key: KeyPath<AppSettings, Value>) -> Bool { old[keyPath: key] != new[keyPath: key] }
    }

    private static func filterChanged(_ changed: Comparison) -> Bool {
        let differing: [Bool] = [
            changed[\.allowIncomingFromLocalNetwork], changed[\.alertTimeout], changed[\.allowUnanswered], changed[\.blocksWhenClosed],
            changed[\.readServerNames], changed[\.blocklistsFollowAliases], changed[\.countsUnknownCountries], changed[\.localRanges], changed[\.encryptSavedConfiguration],
            changed[\.helpersAnyProgram], changed[\.vpnKillSwitch], changed[\.routingEnabled], changed[\.callModeOn],
            changed[\.callModeApps], changed[\.appLimits], changed[\.dataLimitWarningPercent],
            changed[\.inspectionEnabled], changed[\.intrusionDetection], changed[\.intrusionPrevention],
            changed[\.inspectionCatalogRules], changed[\.inspectionUsesImportedRules],
            changed[\.inspectionDropRules], changed[\.inspectionExemptApps], changed[\.inspectionBlocksMismatch],
            changed[\.inspectionBlocksWeakTls], changed[\.keepsEvidence], changed[\.recordsTlsPosture],
            changed[\.switchProfilesAutomatically],
        ]
        return differing.contains(true)
    }

    private static func resolverChanged(_ changed: Comparison) -> Bool {
        let differing: [Bool] = [
            changed[\.dnsProtectionEnabled], changed[\.dnsUpstreamURL], changed[\.dnsAppResolvers],
            changed[\.dnsBlockedSuffixes], changed[\.dnsOverrides], changed[\.dnsBlockedTypes],
            changed[\.dnsSinkholeAddress], changed[\.dnsSinkholeBlocklists],
        ]
        return differing.contains(true)
    }
}
