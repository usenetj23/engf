import Foundation
import ENGFCore

extension AppModel {
    public var versionLibrary: ConfigurationSnapshots? {
        store.url.map { ConfigurationVersions.library(folder: $0.deletingLastPathComponent().appendingPathComponent("Snapshots", isDirectory: true)) }
    }

    static var currentBuild: String { Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "" }


    func noteVersionChange() {
        guard isLoaded, !persistenceClosed, !storeUnreadable, store.url != nil else { return }
        versionDebouncer.note(at: clock())
        scheduleVersion()
    }

    func tagVersion(_ source: ConfigurationSource, note: String? = nil) {
        versionDebouncer.tag(source, note: note, at: clock())
    }

    func auditShortcut(_ written: @autoclosure () -> String) {
        let detail = Localization.inEnglish { written() }
        auditLog?.append("shortcut", detail)
        tagVersion(.shortcuts, note: stored("Shortcut \(detail)"))
    }

    private func scheduleVersion() {
        guard versionTask == nil else { return }
        versionTask = Task { [weak self] in
            while let deadline = self?.versionDebouncer.deadline, let now = self?.clock() {
                let wait = deadline.timeIntervalSince(now)
                if wait > 0 { try? await Task.sleep(for: .seconds(wait)) }
                guard !Task.isCancelled, let self else { return }
                guard let burst = self.versionDebouncer.take(at: self.clock()) else { continue }
                let saved = await self.saveVersion(sources: burst.sources, note: burst.notes.joined(separator: "; "))
                if let saved { self.renewSeal(saved) }
            }
            self?.versionTask = nil
        }
    }

    func storedSetup() async throws -> SettingsBackup {
        var backup = try await store.backup()
        backup.settings = try await store.loadAppSettings()
        backup.settings.replaceSecrets { _, _ in "" }
        for key in ConfigurationFingerprint.protectionKeys { backup.values[key] = try await store.setting(key) }
        return backup
    }

    @discardableResult
    func saveVersion(sources: [ConfigurationSource], note: String?, forRecord: Bool = false) async -> (id: UUID, data: Data)? {
        guard let library = versionLibrary, !storeUnreadable else { return nil }
        await flushPersistence()
        guard forRecord || !hasUnsavedSetup else { return nil }
        let note = hasUnsavedSetup ? [stored("Not all changes were saved before eNGF quit"), note].compactMap(\.self).joined(separator: "; ") : note
        do {
            let setup = try await storedSetup()
            let now = clock()
            let version = await Task.detached(priority: .utility) {
                ConfigurationVersions.version(of: setup, sources: sources, note: note, now: now)
            }.value
            if lastVersion == nil, let newest = configurationVersions.first ?? library.list().first, let fingerprint = newest.fingerprint {
                lastVersion = (newest.id, fingerprint)
            }
            if let last = lastVersion, last.fingerprint == version.fingerprint, let data = await Task.detached(priority: .utility, operation: { library.whole(last.id) }).value {
                return (last.id, data)
            }
            let keeping = Set([closedChangeVersionID, sealedVersionID()].compactMap { $0 })
            let data = try await Task.detached(priority: .utility) { try library.write(version, now: now, keeping: keeping) }.value
            lastVersion = (version.id, version.fingerprint ?? "")
            configurationVersions = await Task.detached { library.list() }.value
            return (version.id, data)
        } catch {
            log.error("Saving a configuration version failed: \(error.localizedDescription, privacy: .public)")
            return nil
        }
    }

    func loadConfigurationVersions() {
        guard let library = versionLibrary else { return }
        Task { configurationVersions = await Task.detached { library.list() }.value }
    }


    func sealedVersionID() -> UUID? {
        ConfigurationSeal.decode(try? configurationSealStore?.storedKey(for: ConfigurationSeal.account))?.versionID
    }

    func sealConfiguration(source: ConfigurationSource, note: String? = nil) async {
        guard let sealStore = configurationSealStore, isLoaded, !storeUnreadable, closedChangeAlert == nil else { return }
        versionTask?.cancel()
        versionTask = nil
        let pending = versionDebouncer.flush()
        let sources = source == .quit ? pending?.sources ?? [.quit] : [source]
        let notes = source == .quit ? pending?.notes.joined(separator: "; ") : nil
        guard let saved = await saveVersion(sources: sources, note: note ?? notes, forRecord: true) else { return }
        do {
            try sealStore.setAPIKey(seal(of: saved).encoded, for: ConfigurationSeal.account)
            auditLog?.append("configuration recorded", "\(Localization.inEnglish { source.title }), version \(saved.id.uuidString)")
        } catch {
            auditLog?.append("configuration recorded", "The Keychain refused the record: \(error.localizedDescription)")
        }
    }

    private func seal(of saved: (id: UUID, data: Data)) -> ConfigurationSeal {
        ConfigurationSeal(versionID: saved.id, fileDigest: ConfigurationWatch.digest(of: saved.data), savedAt: clock(), build: Self.currentBuild)
    }

    private func renewSeal(_ saved: (id: UUID, data: Data)) {
        guard let sealStore = configurationSealStore, isLoaded, !storeUnreadable, closedChangeAlert == nil,
              sealedVersionID() != saved.id else { return }
        do { try sealStore.setAPIKey(seal(of: saved).encoded, for: ConfigurationSeal.account) } catch {
            log.error("Renewing the configuration record failed: \(error.localizedDescription, privacy: .public)")
        }
    }


    func readSetupAtLaunch() async -> (seal: ConfigurationSeal?, setup: SettingsBackup)? {
        guard let sealStore = configurationSealStore, versionLibrary != nil else { return nil }
        guard let setup = try? await storedSetup() else { return nil }
        let raw: String?
        do { raw = try sealStore.storedKey(for: ConfigurationSeal.account) } catch {
            auditLog?.append("configuration at launch", "The Keychain record could not be read: \(error.localizedDescription)")
            return nil
        }
        return (ConfigurationSeal.decode(raw), setup)
    }

    func checkChangesWhileClosed(_ found: (seal: ConfigurationSeal?, setup: SettingsBackup)?) {
        guard let found, let library = versionLibrary else { return }
        let build = Self.currentBuild
        tasks.append(Task { [weak self] in
            let result = await Task.detached(priority: .utility) {
                ClosedChangeCheck.evaluate(seal: found.seal, versionData: found.seal.flatMap { try? library.data(of: $0.versionID) },
                                           current: found.setup, build: build)
            }.value
            self?.applyClosedChange(result.outcome, version: result.version, at: self?.clock() ?? Date())
        })
    }

    func applyClosedChange(_ outcome: ClosedChangeCheck.Outcome, version: ConfigurationSnapshot?, at now: Date) {
        switch outcome {
        case .noRecord:
            auditLog?.append("configuration at launch", "No record from the last quit to compare with", at: now)
        case .same:
            auditLog?.append("configuration at launch", "Same as at quit", at: now)
        case .recordDamaged:
            closedChangeVersionID = nil
            closedChangeAlert = SecurityAlert(kind: .changedWhileClosed, severity: .warning,
                                              message: stored("The copy of the setup eNGF saved when it last quit is missing or was changed, so a change made while eNGF was closed cannot be ruled out"),
                                              entity: "configuration", appNames: [], occurredAt: now)
            auditLog?.append("changed while closed", "The record of the last quit names a version file that is missing or was changed", at: now)
        case .changed(let summary):
            closedChangeVersionID = version?.id
            let message = summary.updated
                ? stored("Changed while eNGF was closed: \(summary.text). eNGF was updated in between, which can also change saved values")
                : stored("Changed while eNGF was closed: \(summary.text)")
            closedChangeAlert = SecurityAlert(kind: .changedWhileClosed, severity: .warning,
                                              message: message,
                                              entity: "configuration", appNames: [], occurredAt: now)
            auditLog?.append("changed while closed", summary.detail, at: now)
        }
        if closedChangeAlert != nil { refreshSecurityIntelligence() }
    }


    public func acknowledgeClosedChange() async {
        guard closedChangeAlert != nil, permitsChange(by: .user) else { return }
        closedChangeAlert = nil
        closedChangeVersionID = nil
        auditLog?.append("changed while closed", "Acknowledged, the setup is kept as it is", at: clock())
        refreshSecurityIntelligence()
        await sealConfiguration(source: .app, note: stored("Changes made while eNGF was closed were acknowledged"))
    }

    public func rollBackClosedChange() async throws {
        guard let id = closedChangeVersionID, let library = versionLibrary, permitsChange(by: .user) else { return }
        let version = try await Task.detached { try library.load(id) }.value
        let current = try await currentSetup()
        let backup = ConfigurationVersions.filled(version, from: current)
        try await restoreBackup(backup, takingEverything: true, source: .rollback)
        guard isRestored else { return }
        auditLog?.append("changed while closed", "Rolled back to the version saved at quit, \(id.uuidString)", at: clock())
    }
}
