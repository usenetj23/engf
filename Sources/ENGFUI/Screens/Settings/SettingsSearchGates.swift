import Foundation
import ENGFCore

extension SettingsSearch {
    nonisolated struct Scope: Sendable {
        var features: FeatureAvailability
        var settings: AppSettings
        var hasSystemDNS = false
        var hasEvidence = false
        var namesProfile = false
        var isManaged = false
        var managedLocks = false
        var managedRefused = false

        init(features: FeatureAvailability, settings: AppSettings, hasSystemDNS: Bool = false, hasEvidence: Bool = false,
             namesProfile: Bool = false) {
            self.features = features
            self.settings = settings
            self.hasSystemDNS = hasSystemDNS
            self.hasEvidence = hasEvidence
            self.namesProfile = namesProfile
        }

        @MainActor init(_ model: AppModel) {
            self.init(features: model.features, settings: model.settings, hasSystemDNS: model.systemDNS != nil,
                      hasEvidence: !model.evidenceFindingIDs.isEmpty,
                      namesProfile: model.dnsProxyState == .active && model.dnsBypassed && model.newestProfile != nil)
            (isManaged, managedLocks, managedRefused) = (model.managedSettings != nil, model.managedLocksSettings, model.managedRefusal != nil)
        }
    }

    nonisolated struct Gate: Sendable {
        let shows: @Sendable (Scope) -> Bool
        let redirect: (tab: SettingsTab, label: String)?
    }

    nonisolated static let gates: [String: Gate] = {
        var gates: [String: Gate] = [:]
        func entries(_ tab: SettingsTab, _ section: String, _ labels: [String], to redirect: (SettingsTab, String)?,
                     shows: @escaping @Sendable (Scope) -> Bool) {
            for label in labels { gates["\(tab.rawValue)|\(section)|\(label)"] = Gate(shows: shows, redirect: redirect) }
        }
        func section(_ tab: SettingsTab, _ section: String, to redirect: (SettingsTab, String)?, shows: @escaping @Sendable (Scope) -> Bool) {
            gates["\(tab.rawValue)|\(section)"] = Gate(shows: shows, redirect: redirect)
        }

        let inspection = (SettingsTab.protection, "Inspection")
        entries(.protection, "Inspection", ["Block connections whose protocol does not match the port",
                                            "Block connections that negotiate weak TLS", "Record TLS posture of programs",
                                            "Detect with inspection rules"], to: inspection) { $0.features.inspection }
        entries(.protection, "Inspection", ["Drop connections that match a Drop rule"], to: inspection) { $0.features.detection }
        entries(.protection, "", ["Use the rules imported in Captures", "Never dropped", "Add Application…"], to: inspection) {
            $0.features.detection
        }
        section(.data, "Evidence", to: inspection) { $0.features.detection || $0.hasEvidence }
        entries(.data, "Evidence", ["Keep evidence for critical findings", "Keep evidence for"], to: inspection) {
            $0.features.detection
        }
        for name in ["Packet Capture Access", "eNGF's Files", "System Notices", "Process Tree", "Passwords and Keys",
                     "Programs That May Not Open", "Downloaded Programs", "Files Encrypted Quickly"] {
            section(.protection, name, to: nil) { $0.features.captureAccess }
        }
        section(.protection, "System Encrypted DNS", to: nil) { $0.hasSystemDNS }
        entries(.protection, "VPN", ["Exit address lookup", "HTTPS address", "Exit country now"],
                to: (.protection, "VPN")) { $0.features.exitCountry }

        let forwarding = (SettingsTab.data, "Forwarding and Audit")
        entries(.data, "Forwarding and Audit", ["Syslog transport", "Syslog connection", "Syslog format", "Send audit log to syslog"],
                to: forwarding) { $0.features.syslog }
        entries(.data, "Forwarding and Audit", ["Pinned certificate"], to: forwarding) {
            $0.features.syslog && $0.settings.syslogTransport == .tls
        }
        entries(.data, "Reports", ["Report folder", "Choose…"], to: (.data, "Reports")) {
            $0.features.reports || $0.settings.reportFolderBookmark != nil
        }

        let provider = (SettingsTab.intelligence, "Threat Intelligence")
        section(.intelligence, "Shodan", to: provider) { $0.settings.threatIntelProvider != .none || $0.features.shodan }
        section(.intelligence, "Censys", to: provider) { $0.settings.threatIntelProvider != .none || $0.features.censys }
        section(.intelligence, "urlscan.io", to: provider) { $0.settings.threatIntelProvider != .none || $0.features.urlscan }
        entries(.intelligence, "OpenHash", ["Token"], to: (.intelligence, "Look up programs at OpenHash")) {
            $0.settings.lookUpPrograms || !$0.settings.openHashToken.isEmpty
        }
        entries(.intelligence, "Known Flaws", ["Lists", "Update Now", "Ask about new servers of programs with a flaw used in attacks"],
                to: (.intelligence, "Check programs for known flaws")) { $0.settings.checksKnownFlaws }
        section(.intelligence, "Accounts", to: provider) { _ in false }
        let chosen = (SettingsTab.intelligence, "Reputation provider")
        entries(.intelligence, "Threat Intelligence", ["Platform address"], to: chosen) { $0.settings.threatIntelProvider.needsBaseURL }
        entries(.intelligence, "Threat Intelligence", ["Check new addresses automatically"], to: chosen) {
            $0.settings.threatIntelProvider != .none
        }
        entries(.intelligence, "Threat Intelligence", ["Account plan", "Checks used today"], to: chosen) {
            $0.settings.threatIntelProvider == .abuseipdb
        }
        entries(.intelligence, "Threat Intelligence", ["In use now"], to: chosen) {
            $0.settings.threatIntelProvider != .none && !$0.settings.threatIntelBackups.isEmpty
        }
        entries(.intelligence, "", ["Add Backup Provider"], to: chosen) { $0.settings.threatIntelProvider != .none }
        entries(.intelligence, "", ["Platform address"], to: chosen) { $0.settings.threatIntelBackups.contains { $0.provider.needsBaseURL } }
        entries(.intelligence, "", ["Account plan"], to: chosen) { $0.settings.threatIntelBackups.contains { $0.provider == .abuseipdb } }
        entries(.intelligence, "", ["Checks used today"], to: chosen) { $0.settings.threatIntelBackups.contains(where: \.isConfigured) }

        let explain = (SettingsTab.intelligence, "Explain connections with AI")
        entries(.intelligence, "AI Explanations", ["Show what is sent before asking", "Include the command line"], to: explain) { $0.settings.aiExplanationsEnabled }
        entries(.intelligence, "", ["Model server address"], to: explain) {
            $0.settings.aiExplanationsEnabled && $0.settings.aiProvider == .custom
        }
        entries(.intelligence, "", ["API key"], to: explain) { $0.settings.aiExplanationsEnabled && $0.settings.aiProvider.needsKey }
        entries(.intelligence, "", ["List Models"], to: explain) { $0.settings.aiExplanationsEnabled && $0.settings.aiProvider != .apple }

        entries(.protection, "DNS Protection", ["Last configuration profile"], to: (.protection, "Filter DNS lookups")) {
            $0.settings.dnsProtectionEnabled && $0.namesProfile
        }
        entries(.protection, "DNS Protection", ["Show DNS Log", "Also answer blocklisted domains, for every app", "Encrypt Again",
                                                "Use Network DNS for 5 Minutes", "Upstream resolver", "Public resolver", "Operator",
                                                "Resolver per application (identifier and resolver per line)", "Blocked domain suffixes",
                                                "Blocked record types", "Overrides (address and name per line)", "Sinkhole address"],
                to: (.protection, "Filter DNS lookups")) { $0.settings.dnsProtectionEnabled }
        entries(.protection, "Connection Rates", ["Within"], to: (.protection, "Connection rate limit")) {
            $0.settings.connectionRates.mode != .off
        }
        entries(.protection, "Tripwire", ["Folders", "Files", "Reset Canaries"], to: (.protection, "Place canary files")) {
            $0.settings.tripwireCanariesEnabled
        }
        entries(.protection, "Tripwire", ["Watch who changes the canary files"], to: (.protection, "Place canary files")) {
            $0.settings.tripwireCanariesEnabled && $0.features.captureAccess
        }
        entries(.protection, "Tripwire", ["Listening"], to: (.protection, "Listen on a decoy port")) { $0.settings.honeyPortEnabled }
        entries(.protection, "Tripwire", ["DNS over HTTPS list"], to: (.protection, "Update the list of DNS over HTTPS services")) {
            $0.settings.updatesDoHList
        }
        entries(.general, "Settings Lock", ["Also hide rules and activity", "Lock again after", "Settings lock", "Lock Now",
                                            "Failed unlock attempts"], to: (.general, "Require authentication to change settings")) {
            $0.settings.settingsEditingProtected || $0.managedLocks
        }
        entries(.data, "Managed Settings", ["Mode", "Managed rules", "Settings lock", "Uninstall"], to: nil) { $0.isManaged }
        entries(.data, "Managed Settings", ["Profile refused"], to: nil) { $0.managedRefused }
        entries(.data, "Command Line and Profiles", ["engfctl may change protection and read history", "AI apps may read and ask for changes (MCP)"],
                to: (.data, "Allow engfctl to read and block")) { $0.settings.commandLineEnabled }
        entries(.data, "Command Line and Profiles", ["Ask before engfctl loosens protection"], to: (.data, "Allow engfctl to read and block")) {
            $0.settings.commandLineEnabled && $0.settings.commandLineMayChange
        }

        let showLocations = (SettingsTab.locations, "Show approximate locations")
        entries(.locations, "", ["Your location on the map", "Location access is off", "Open Settings…", "Location unavailable"],
                to: showLocations) { $0.features.locations }
        entries(.locations, "Database", ["Location database", "Update the city database monthly", "Reveal in Finder"],
                to: showLocations) { $0.features.locations }
        return gates
    }()

    static func gate(of entry: Entry) -> Gate? { gates[entry.id] ?? gates["\(entry.tab.rawValue)|\(entry.section)"] }

    static func results(for text: String, in entries: [Entry] = index, scope: Scope) -> [Entry] {
        var seen: Set<String> = []
        return results(for: text, in: entries).compactMap { entry -> Entry? in
            guard let gate = gate(of: entry), !gate.shows(scope) else { return entry }
            guard let target = gate.redirect else { return nil }
            return index.first { $0.tab == target.tab && $0.label == target.label }
        }
        .filter { seen.insert($0.id).inserted }
    }
}
