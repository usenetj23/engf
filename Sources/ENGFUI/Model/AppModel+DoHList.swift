import Foundation
import ENGFCore

extension AppModel {
    func restoreDoHList(_ raw: String?) {
        guard let raw, let list = try? JSONDecoder().decode(DoHList.self, from: Data(raw.utf8)) else { return }
        setDoHList(list)
    }

    func refreshDoHListIfDue(now: Date = Date()) {
        guard settings.updatesDoHList, !isRefreshingDoHList, DoHList.isDue(dohList, now: now) else { return }
        isRefreshingDoHList = true
        let fetch = fetchDoHList
        let validators = dohList.flatMap { $0.domains.isEmpty ? nil : $0.validators }
        Task { [weak self] in
            let result: Result<BlocklistParser.Result, Error>
            do { result = .success(try await fetch(AppDoH.listURL, validators)) } catch { result = .failure(error) }
            self?.applyDoHList(result, at: now)
        }
    }

    func applyDoHList(_ result: Result<BlocklistParser.Result, Error>, at now: Date) {
        isRefreshingDoHList = false
        var list = dohList ?? DoHList(domains: [], updatedAt: .distantPast, checkedAt: now)
        list.checkedAt = now
        if case .failure(let error) = result, case BlocklistDownload.Failure.notModified = error {
            list.lastError = nil
            finishDoHList(list)
            return
        }
        switch result {
        case .success(let parsed):
            let domains = AppDoH.domains(from: parsed)
            if Set(domains) != dohListDomains { list.domains = domains; list.updatedAt = now }
            list.refreshInterval = parsed.refreshInterval
            list.etag = parsed.etag
            list.lastModified = parsed.lastModified
            list.lastError = nil
        case .failure(let error):
            list.lastError = error.localizedDescription
            log.error("DoH list download failed: \(error.localizedDescription, privacy: .public)")
        }
        finishDoHList(list)
    }

    private func finishDoHList(_ list: DoHList) {
        setDoHList(list)
        if let data = try? JSONEncoder().encode(list) { persist(.setting(StoreKey.dohList, String(decoding: data, as: UTF8.self))) }
    }

    private func setDoHList(_ list: DoHList) {
        dohList = list
        dohListDomains = Set(list.domains)
    }
}
