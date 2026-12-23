import Foundation
import ENGFCore

extension AppModel {
    static let canariesPerFolder = 2


    func applyTripwireSettings(now: Date = Date()) {
        syncCanaries(now: now)
        syncHoneyPort()
        if !settings.spoofDetectionEnabled { spoofDetector.reset() }
    }

    func stopTripwires() {
        honeyPort?.stop()
        honeyPort = nil
        honeyPortListening = nil
    }


    var canaryFolders: [URL] {
        settings.tripwireCanaryLocation.folders.map { canaryHome.appendingPathComponent($0, isDirectory: true) }
    }

    func syncCanaries(now: Date = Date()) {
        guard settings.tripwireCanariesEnabled else {
            if let monitor = canaryMonitor {
                monitor.removeCanaries()
                canaryMonitor = nil
                persist(.setting(StoreKey.tripwireCanaries, ""))
            }
            setCanaryPaths([])
            return
        }
        let folders = canaryFolders
        guard let first = folders.first else { return }
        let monitor = canaryMonitor ?? TripwireMonitor(directory: first)
        let wanted = Set(folders.map { $0.standardizedFileURL.path })
        if !Set(monitor.managedFiles.map(\.directoryPath)).isSubset(of: wanted) {
            monitor.removeCanaries()
        }
        do {
            for folder in folders {
                try monitor.ensureCanaries(in: folder, count: Self.canariesPerFolder, now: now)
            }
        } catch {
            fail("Couldn’t create the canary files", error.localizedDescription)
        }
        canaryMonitor = monitor
        persistCanaries()
    }

    public func resetCanaries() {
        canaryMonitor?.removeCanaries()
        syncCanaries()
    }

    func persistCanaries() {
        guard let monitor = canaryMonitor else { return }
        setCanaryPaths(monitor.managedFiles.filter { $0.trippedAt == nil }.map(\.path))
        guard let json = try? monitor.encodeToJSON() else { return }
        persist(.setting(StoreKey.tripwireCanaries, String(decoding: json, as: UTF8.self)))
    }

    private func setCanaryPaths(_ paths: [String]) {
        guard paths != canaryPaths else { return }
        canaryPaths = paths
        if watchesCanariesLive { syncCaptureAccess() }
    }

    func noteCanaryChanges(_ events: [CanaryEvent]) {
        guard watchesCanariesLive, let monitor = canaryMonitor else { return }
        var current: [String: String] = [:]
        for file in monitor.managedFiles where file.trippedAt == nil {
            current[file.path] = file.path
            current[Self.kernelPath(file.path)] = file.path
        }
        var tripped = false
        for event in events {
            guard let path = current[event.path] ?? current[Self.kernelPath(event.path)] else { continue }
            if event.action == .delete || Self.isFileProvider(event.process), monitor.isIntact(path: path) { continue }
            current = current.filter { $0.value != path }
            monitor.markTripped(path: path, at: event.at)
            tripped = true
            let program = AppIdentityResolver.programName(path: event.process.path)
            let url = URL(fileURLWithPath: path)
            let alert = SecurityAlert(kind: .canaryTampered, severity: .critical,
                                      message: "\(program) \(Self.canaryPhrase(event.action)) canary file \"\(url.lastPathComponent)\" in \(url.deletingLastPathComponent().lastPathComponent).",
                                      entity: path, appNames: [program], occurredAt: event.at)
            raiseSticky(alert)
            auditLog?.append(alert.kind.title.lowercased(), alert.message, at: alert.occurredAt)
        }
        if tripped { persistCanaries() }
    }

    private static func isFileProvider(_ process: CaptureProcess) -> Bool {
        process.isPlatformBinary && process.signingID == "com.apple.fileproviderd"
    }

    static func kernelPath(_ path: String) -> String {
        let url = URL(fileURLWithPath: path)
        guard let folder = realpath(url.deletingLastPathComponent().path, nil) else { return path }
        defer { free(folder) }
        return String(cString: folder) + "/" + url.lastPathComponent
    }

    private static func canaryPhrase(_ action: FileAction) -> String {
        switch action {
        case .delete: "deleted"
        case .rename: "renamed or moved"
        case .create: "replaced"
        case .link: "made a hard link to"
        default: "changed"
        }
    }

    func scanCanaries(now: Date) {
        guard settings.tripwireCanariesEnabled, let monitor = canaryMonitor else { return }
        let findings = monitor.scan(now: now)
        guard !findings.isEmpty else { return }
        for finding in findings {
            monitor.markTripped(path: finding.path, at: now)
            let url = URL(fileURLWithPath: finding.path)
            let what = finding.kind == .modified ? "was modified" : "was deleted or renamed"
            raiseSticky(SecurityAlert(kind: .canaryTampered, severity: .critical,
                                      message: "Canary file \"\(url.lastPathComponent)\" in \(url.deletingLastPathComponent().lastPathComponent) \(what).",
                                      entity: finding.path, appNames: [], occurredAt: now))
        }
        persistCanaries()
    }


    func syncHoneyPort() {
        guard settings.honeyPortEnabled else {
            stopTripwires()
            return
        }
        guard honeyPort == nil else { return }
        let monitor = HoneyPortMonitor()
        do {
            let port: UInt16
            if let preferred = try? monitor.start(port: honeyPortPreferredPort) {
                port = preferred
            } else {
                port = try monitor.start(port: 0)
            }
            honeyPort = monitor
            honeyPortListening = port
        } catch {
            fail("Couldn’t open the honeyport", error.localizedDescription)
        }
    }

    func pollHoneyPort(now: Date) {
        guard let monitor = honeyPort else { return }
        for hit in monitor.poll(now: now) {
            let source = hit.source.isEmpty ? "an unknown sender" : hit.source
            raiseSticky(SecurityAlert(kind: .honeyPortProbe, severity: .warning,
                                      message: "\(source) sent a packet to eNGF’s decoy UDP port \(hit.port).",
                                      entity: hit.source.isEmpty ? "port \(hit.port)" : hit.source,
                                      appNames: [], occurredAt: hit.detectedAt), keepFirstDate: false)
        }
    }


    func observeNeighbours(_ discovered: [LanDevice], now: Date) {
        guard settings.spoofDetectionEnabled else { return }
        let gateways = Set(discovered.filter { $0.source == .gateway }.map(\.ip)
                           + discovered.filter { $0.source == .ndp && $0.flags.contains("r") }.map(\.ip))
        var macsByIP: [String: Set<String>] = [:]
        for device in discovered where device.source == .arp || device.source == .ndp {
            guard let mac = device.mac, !device.isPermanent, !device.isMulticast else { continue }
            macsByIP[device.ip, default: []].insert(mac)
        }
        for (ip, macs) in macsByIP.sorted(by: { $0.key < $1.key }) {
            guard macs.count == 1, let mac = macs.first,
                  let event = spoofDetector.observe(ip: ip, mac: mac, now: now) else { continue }
            let isGateway = gateways.contains(ip)
            guard isGateway || lanBaseline.record(for: ip)?.blessed == true else { continue }
            let who = isGateway ? "\(ip) (your router)" : ip
            raiseSticky(SecurityAlert(kind: .arpSpoof, severity: isGateway ? .critical : .warning,
                                      message: "\(who) now answers from \(event.newMac) instead of \(event.oldMac).",
                                      entity: ip, appNames: [], occurredAt: now), keepFirstDate: false)
        }
    }

    func checkWiFiTwin(now: Date) {
        guard settings.spoofDetectionEnabled, let ssid = network.ssid, !ssid.isEmpty,
              let bssid = currentWiFiBSSID(), !bssid.isEmpty else { return }
        if let event = spoofDetector.checkWifi(ssid: ssid, bssid: bssid, now: now) {
            raiseSticky(SecurityAlert(kind: .wifiTwin, severity: .warning,
                                      message: "\"\(event.ssid)\" is now served by access point \(event.observedBSSID), not \(event.baselineBSSID).",
                                      entity: event.ssid, appNames: [], occurredAt: now))
        } else {
            spoofDetector.feedWifiContext(ssid: ssid, bssid: bssid, now: now)
        }
    }

    func networkChangedForSpoofDetection() {
        spoofDetector.resetMACObservations()
    }


    func pollTripwires(now: Date) {
        scanCanaries(now: now)
        pollHoneyPort(now: now)
        checkWiFiTwin(now: now)
    }

    func noteDNSCommand(_ found: DNSCommandAnswer) {
        let asker = found.application.map { id in
            flows.values.first { $0.app.signing.identifier == id || $0.app.bundleID == id }?.app.name ?? id
        }
        let who = asker ?? "A program"
        let entity = found.host ?? found.server
        let isNew = stickyAlerts["\(SecurityAlertKind.dnsCommand.rawValue)|\(entity)"] == nil
        raiseSticky(SecurityAlert(kind: .dnsCommand, severity: .critical,
                                  message: "\(who) asked \(found.server) for the TXT record of \(found.name) and got a command, which eNGF withheld: \(found.excerpt)",
                                  entity: entity, appNames: asker.map { [$0] } ?? [], occurredAt: found.at), keepFirstDate: false)
        if isNew, !isLate(found.at) { refreshSecurityIntelligence(now: clock()) }
    }

    func pollDNSLookups(now: Date) {
        guard settings.dnsProtectionEnabled, dnsProxyState == .active, let reader = dnsLogReader, !dnsLookupReading,
              now.timeIntervalSince(dnsLookupPolledAt) >= Self.dnsLookupInterval else { return }
        dnsLookupReading = true
        dnsLookupPolledAt = now
        Task { @MainActor [weak self] in
            let snapshot = await reader()
            guard let self else { return }
            self.dnsLookupReading = false
            guard let snapshot else { return }
            self.applyDNSUpstreamHealth(snapshot.entries, now: now)
            self.applyDNSLookups(snapshot.entries, now: now)
        }
    }

    static let dnsLookupInterval: TimeInterval = 60

    func applyDNSLookups(_ records: [DNSQueryRecord], now: Date) {
        let found = dnsLookupWatch.observe(records, now: now)
        guard !found.isEmpty else { return }
        for finding in found {
            let name = flows.values.first { $0.app.signing.identifier == finding.application || $0.app.bundleID == finding.application }?.app.name
                ?? finding.application
            raiseSticky(finding.alert(applicationName: name), keepFirstDate: true)
        }
        refreshSecurityIntelligence(now: now)
    }

    func raiseSticky(_ alert: SecurityAlert, keepFirstDate: Bool = true) {
        var alert = alert
        if keepFirstDate, let existing = stickyAlerts[alert.id] { alert.occurredAt = existing.occurredAt }
        stickyAlerts[alert.id] = alert
    }
}
