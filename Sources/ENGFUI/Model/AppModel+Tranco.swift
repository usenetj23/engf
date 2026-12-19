import Foundation
import ENGFCore

extension AppModel {
    public static func trancoDomain(of host: String) -> String? {
        let local = [".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain", ".corp", ".test"]
        guard IPAddress(host) == nil, host.contains("."), !local.contains(where: host.lowercased().hasSuffix) else { return nil }
        let base = DomainName.baseDomain(of: host)
        return base.contains(".") ? base : nil
    }

    public func lookUpAtTranco(_ domain: String) {
        guard settings.lookUpPopularity else {
            trancoProblems[domain] = "Turn on Look up popularity at Tranco in Settings, Privacy & Data, to ask Tranco."
            return
        }
        guard !trancoBusy.contains(domain) else { return }
        trancoBusy.insert(domain)
        let fetcher = threatIntelFetcher
        Task { @MainActor [weak self] in
            do {
                self?.trancoRanks[domain] = try await fetcher.tranco(domain: domain)
                self?.trancoProblems[domain] = nil
            } catch {
                self?.trancoProblems[domain] = (error as? VirusTotalFailure)?.message ?? String(error.localizedDescription.prefix(200))
            }
            self?.trancoBusy.remove(domain)
        }
    }
}
