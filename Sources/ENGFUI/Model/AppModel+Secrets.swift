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
                catch { kept.insert(id); fail("Couldn’t save a key in the Keychain", error.localizedDescription) }
            }
        }
        var stored = settings
        stored.replaceSecrets { id, key in kept.contains(id) ? key : "" }
        persist(.appSettings(stored))
    }

    func restoreSecrets() {
        guard let store = intelCredentials else { return }
        let inDatabase = settings.secrets.values.contains { !$0.isEmpty }
        settings.replaceSecrets { id, key in key.isEmpty ? store.apiKey(for: id) ?? "" : key }
        if inDatabase {
            persistSettings(replacing: settings)
            persist(.compact)
        }
    }
}
