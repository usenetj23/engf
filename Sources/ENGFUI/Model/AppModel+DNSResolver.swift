
import Foundation
import ENGFCore

public enum DNSProxyState: Equatable, Sendable {
    case inactive, active
    case failed(String)
}

extension AppModel {
    static let dnsNotStartedTitle = "DNS protection not started"
    static let dnsStartFailedTitle = "DNS resolver failed to start"

    public func setDNSProxyState(_ state: DNSProxyState) {
        guard dnsProxyState != state else { return }
        dnsProxyState = state
        dnsBypassed = false
        refreshListener()
        if state == .active { Task { try? await Task.sleep(for: .seconds(3)); await checkDNSBypass() } }
    }

    private var dnsProxySettings: DNSProxySettings {
        DNSProxySettings(blockedSuffixes: settings.dnsBlockedSuffixes + sentSinkholeDomains, overrides: settings.dnsOverrides,
                         sinkholeAddress: settings.dnsSinkholeAddress, upstream: settings.dnsUpstreamURL,
                         blockedTypes: settings.dnsBlockedTypes.compactMap(UInt16.init(exactly:)))
    }

    public func refreshDNSResolver() {
        sentSinkholeDomains = settings.dnsProtectionEnabled && settings.dnsSinkholeBlocklists ? sinkholeDomains() : []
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
                                       ? "No valid upstream resolver configured. Add one in Settings → Security → DNS Protection (for example 1.1.1.1 or https://cloudflare-dns.com/dns-query)."
                                       : "Rejected upstream entries: \(parsed.rejected.joined(separator: ", "))")
            return
        }

        let resolver = DNSResolver(policy: policy, upstreams: upstreams)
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

    private func clearDNSError() {
        guard let title = lastError?.title,
              title == Self.dnsNotStartedTitle || title == Self.dnsStartFailedTitle else { return }
        lastError = nil
    }
}
