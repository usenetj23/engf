import Foundation
import ENGFCore

extension AppModel {
    func persistSettings(replacing old: AppSettings) {
        guard let store = intelCredentials else { persist(.appSettings(settings)); return }
        let now = settings.secrets
        for id in Set(old.secrets.keys).subtracting(now.keys) { store.removeAPIKey(for: id) }
        var kept = Set<UUID>()
        for (id, key) in now {
            if key.isEmpty {
                if old.secrets[id]?.isEmpty == false { store.removeAPIKey(for: id) }
            } else if key != old.secrets[id] || store.apiKey(for: id) != key {
                do { try store.setAPIKey(key, for: id) }
                catch { kept.insert(id); fail(tr("Couldn’t save a key in the Keychain"), error.localizedDescription) }
            }
        }
        var stored = settings
        stored.replaceSecrets { id, key in kept.contains(id) ? key : "" }
        let haveLeft = !keysInDatabase.isSubset(of: kept)
        keysInDatabase = kept
        guard haveLeft else { persist(.appSettings(stored)); return }
        persist(.settingsWithoutMovedKeys(stored))
        (isKeysCleanupDue, keysCleanupTriedAt) = (true, .distantPast)
    }

    func restoreSecrets() {
        guard let store = intelCredentials else { return }
        keysInDatabase = Set(settings.secrets.filter { !$0.value.isEmpty }.keys)
        settings.replaceSecrets { id, key in key.isEmpty ? store.apiKey(for: id) ?? "" : key }
        if !keysInDatabase.isEmpty { persistSettings(replacing: settings) }
    }

    func cleanUpKeys(now: Date) {
        guard isKeysCleanupDue, Due.isDue(keysCleanupTriedAt, every: Self.cleanupInterval, now: now) else { return }
        keysCleanupTriedAt = now
        persist(.cleanUp(due: StoreKey.keysCleanup) { [weak self] result in
            Task { @MainActor in
                guard let self, result == .done, self.keysCleanupTriedAt == now else { return }
                self.isKeysCleanupDue = false
                self.persist(.setting(StoreKey.keysCleanup, ""))
            }
        })
    }
}
