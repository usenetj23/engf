import Foundation
import ENGFCore

extension AppModel {
    public var urlscanReady: Bool { !settings.urlscanAPIKey.isEmpty }

    static func urlscanTarget(host: String?, ip: String?) -> String? {
        if let host, IPAddress(host) == nil, trancoDomain(of: host) != nil { return host }
        return ip.flatMap { ThreatIntelFetcher.isShareable($0) ? $0 : nil }
    }

    public func lookUpAtUrlscan(_ target: String) {
        guard urlscanReady, !urlscanBusy.contains(target) else { return }
        urlscanBusy.insert(target)
        let key = settings.urlscanAPIKey
        let fetcher = threatIntelFetcher
        Task { @MainActor [weak self] in
            do {
                self?.urlscanReports[target] = try await fetcher.urlscan(target: target, apiKey: key)
                self?.urlscanProblems[target] = nil
            } catch {
                self?.urlscanProblems[target] = (error as? VirusTotalFailure)?.message ?? String(error.localizedDescription.prefix(200))
            }
            self?.urlscanBusy.remove(target)
        }
    }
}
