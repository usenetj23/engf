
import Foundation
import ENGFCore

public enum DNSProxyState: Equatable, Sendable {
    case inactive, active
    case failed(String)
}

extension AppModel {
    nonisolated static var dnsNotStartedTitle: String { tr("DNS protection not started") }
    nonisolated static var dnsStartFailedTitle: String { tr("DNS resolver failed to start") }

    public func setDNSProxyState(_ state: DNSProxyState) {
        guard dnsProxyState != state else { return }
        dnsProxyState = state
        dnsBypassed = false
        dnsUpstreamHealth = .healthy
        refreshListener()
        if state == .active { Task { try? await Task.sleep(for: .seconds(3)); await checkDNSBypass() } }
    }

    var dnsProxySettingsForTesting: DNSProxySettings { dnsProxySettings }

    var dnsProxySettings: DNSProxySettings {
        DNSProxySettings(blockedSuffixes: settings.dnsBlockedSuffixes + sentSinkholeDomains, overrides: settings.dnsOverrides,
                         sinkholeAddress: settings.dnsSinkholeAddress, upstream: settings.dnsUpstreamURL,
                         blockedTypes: settings.dnsBlockedTypes.compactMap(UInt16.init(exactly:)),
                         applicationResolvers: settings.dnsAppResolvers,
                         domainResolvers: activeProfile?.dnsDomainResolvers,
                         networkDNSUntil: networkDNSUntil, listGroups: sentSinkholeGroups)
    }

    public func useNetworkDNS(for duration: TimeInterval = 300) {
        let until = clock().addingTimeInterval(duration)
        networkDNSUntil = until
        networkDNSExpiry?.cancel()
        networkDNSExpiry = Task { [weak self] in
            try? await Task.sleep(for: .seconds(duration))
            guard !Task.isCancelled, let self, self.networkDNSUntil == until else { return }
            self.encryptAgain()
        }
        refreshDNSResolver()
    }

    public func encryptAgain() {
        networkDNSExpiry?.cancel()
        networkDNSExpiry = nil
        guard networkDNSUntil != nil else { return }
        networkDNSUntil = nil
        refreshDNSResolver()
    }

    var canUseNetworkDNS: Bool { settings.dnsProtectionEnabled && dnsProxyState == .active && !settings.dnsUpstreamURL.isEmpty }

    public func refreshDNSResolver() {
        guard !storeUnreadable, !holdsForRows, damagedSettings.ofDNS.isEmpty else { return }
        let names = settings.dnsProtectionEnabled && settings.dnsSinkholeBlocklists ? sinkholeNames() : (blocked: [], groups: [])
        sentSinkholeDomains = names.blocked
        sentSinkholeGroups = names.groups
        dnsUpstreamHealth = .healthy
        onDNSProxyChanged?(settings.dnsProtectionEnabled ? dnsProxySettings : nil)
        refreshListener()
    }

    private func refreshListener() {
        dnsResolver?.stop()
        dnsResolver = nil
        dnsResolverRunning = false
        guard settings.dnsProtectionEnabled, dnsProxyState != .active else {
            clearDNSError()
            return
        }

        let policy = dnsProxySettings.policy
        let parsed = DNSUpstreamSet.parse(settings.dnsUpstreamURL)
        guard let upstreams = parsed.set else {
            if onDNSProxyChanged != nil && parsed.rejected.isEmpty { clearDNSError(); return }
            lastError = ModelError(title: Self.dnsNotStartedTitle,
                                   message: parsed.rejected.isEmpty
                                       ? tr("No valid upstream resolver configured. Add one in Settings, Protection, DNS Protection (for example 1.1.1.1 or https://cloudflare-dns.com/dns-query).")
                                       : tr("Rejected upstream entries: \(parsed.rejected.joined(separator: ", "))"))
            return
        }

        let resolver = DNSResolver(policy: policy, upstreams: dnsProxySettings.upstreams ?? upstreams)
        do {
            let port = try resolver.start(port: dnsResolverPort)
            dnsResolver = resolver
            dnsResolverRunning = true
            clearDNSError()
            NSLog("eNGF: DNS resolver listening on 127.0.0.1:%d, upstreams: %@", port, upstreams.description)
        } catch {
            lastError = ModelError(title: Self.dnsStartFailedTitle,
                                   message: "\(error)")
        }
    }

    static let dnsHealthWindow: TimeInterval = 2 * dnsLookupInterval

    func applyDNSUpstreamHealth(_ records: [DNSQueryRecord], now: Date) {
        let settings = dnsProxySettings
        guard let primary = DNSUpstreamSet.parse(settings.upstream).set?.primary else { dnsUpstreamHealth = .healthy; return }
        let health = DNSUpstreamHealth.assess(records, primary: primary.logName, backups: Set(settings.backupUpstreams.map(\.logName)),
                                              since: now.addingTimeInterval(-Self.dnsHealthWindow))
        guard health != dnsUpstreamHealth else { return }
        let previous = dnsUpstreamHealth
        dnsUpstreamHealth = health
        let online = !networkReported || !network.activeKinds.isEmpty
        if Self.notifiesDNSUpstream(from: previous, to: health, online: online) { notifyDNSUpstream(health) }
    }

    static func notifiesDNSUpstream(from old: DNSUpstreamHealth, to new: DNSUpstreamHealth, online: Bool) -> Bool {
        if case .noneAnswers = new, !online { return false }
        return new.severity > old.severity
    }

    private func notifyDNSUpstream(_ health: DNSUpstreamHealth) {
        guard settings.notificationsEnabled else { return }
        switch health {
        case .healthy: return
        case .usingBackup(let failing, let backup):
            SystemNotifier.post(title: tr("DNS server not answering"), body: tr("\(failing) does not answer. Lookups go to \(backup) for now."),
                                category: "dns")
        case .noneAnswers(let failing):
            SystemNotifier.post(title: tr("No DNS server answers"), body: tr("\(failing) and the backup servers do not answer. Names cannot be looked up."),
                                category: "dns")
        }
    }

    private func clearDNSError() {
        guard let title = lastError?.title,
              title == Self.dnsNotStartedTitle || title == Self.dnsStartFailedTitle else { return }
        lastError = nil
    }
}
