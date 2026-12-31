import Foundation
import ENGFCore

extension AppModel {
    private func blocklistIndex(_ id: UUID) -> Int? { blocklists.firstIndex { $0.id == id } }

    private func saveBlocklistFields(_ index: Int) { persist(.blocklist(blocklists[index], withEntries: false)) }

    static func blocklistError(_ code: Int, _ text: String) -> NSError {
        NSError(domain: "io.github.usenetj23.engf", code: code, userInfo: [NSLocalizedDescriptionKey: text])
    }

    public func setBlocklistInterval(_ id: UUID, _ interval: TimeInterval?) {
        guard let i = blocklistIndex(id), blocklists[i].chosenInterval != interval else { return }
        blocklists[i].chosenInterval = interval
        saveBlocklistFields(i)
    }

    @discardableResult
    private func changeBlocklist(_ id: UUID, by origin: ChangeOrigin, raisesProtection: Bool, note: (event: String, value: String)?, _ change: (inout Blocklist) -> Void) -> Bool {
        guard let i = blocklistIndex(id), permitsChange(by: origin, raisesProtection: raisesProtection) else { return false }
        change(&blocklists[i])
        saveBlocklistFields(i)
        if let note { auditLog?.append(note.event, "\(blocklists[i].name): \(note.value)") }
        noteVersionChange()
        return true
    }

    public func setBlocklistMachine(_ id: UUID, _ machineID: String?, by origin: ChangeOrigin = .user) {
        guard let list = blocklist(id), list.machineID != machineID else { return }
        let note = ("blocklist machine", machineID ?? "every Mac")
        if changeBlocklist(id, by: origin, raisesProtection: machineID == nil, note: note, { $0.machineID = machineID }) { pushConfiguration() }
    }

    public func toggleBlocklist(_ id: UUID, by origin: ChangeOrigin = .app) {
        guard let list = blocklist(id) else { return }
        let status: BlocklistStatus = list.isEnabled ? .off : .on
        let note = origin == .app ? nil : ("blocklist status", status.rawValue)
        if changeBlocklist(id, by: origin, raisesProtection: status == .on, note: note, { $0.status = status }) { pushConfiguration() }
    }

    public func setBlocklistScope(_ id: UUID, _ scope: BlocklistScope, by origin: ChangeOrigin = .user) {
        guard let list = blocklist(id), list.scope != scope else { return }
        let note = ("blocklist scope", scope.rawValue)
        if changeBlocklist(id, by: origin, raisesProtection: scope == .allApps, note: note, { $0.scope = scope }) { pushConfiguration() }
    }

    public func setBlocklistStatus(_ id: UUID, _ status: BlocklistStatus, by origin: ChangeOrigin = .user) {
        guard let list = blocklist(id), list.status != status else { return }
        let note = ("blocklist status", status.rawValue)
        if changeBlocklist(id, by: origin, raisesProtection: status == .on, note: note, { $0.status = status }) { pushConfiguration() }
    }

    public func setBlocklistDNSAnswer(_ id: UUID, _ answer: BlocklistDNSAnswer?, by origin: ChangeOrigin = .user) {
        guard let list = blocklist(id), list.dnsAnswer != answer else { return }
        let note = ("blocklist DNS answer", answer?.rawValue ?? "default")
        if changeBlocklist(id, by: origin, raisesProtection: answer != .reportOnly, note: note, { $0.dnsAnswer = answer }) { refreshSinkholeIfNeeded() }
    }

    @discardableResult
    func appendBlocklist(_ list: Blocklist) -> Blocklist {
        var placed = list
        placed.sortOrder = Self.slot(after: blocklists.map(\.sortOrder))
        blocklists.append(placed)
        persist(.blocklist(placed, withEntries: true))
        enableInActiveProfile(blocklist: placed.id)
        return placed
    }

    @discardableResult
    public func importBlocklist(url: URL) async throws -> Blocklist {
        let name = url.lastPathComponent
        let parsed = try await Task.detached(priority: .userInitiated) { try Self.readBlocklistFile(url) }.value
        guard !parsed.isOverLimit else {
            throw Self.blocklistError(4, tr("“\(name)” has more than \(BlocklistParser.maxEntries) entries."))
        }
        guard !parsed.entries.isEmpty else {
            throw Self.blocklistError(1, tr("“\(name)” has no valid domains, addresses or ranges."))
        }
        let path = Self.resolvedPath(url.path)
        if let i = blocklists.firstIndex(where: { $0.importedPath.map(Self.resolvedPath) == path }) {
            blocklists[i].entries = parsed.entries
            blocklists[i].skippedLines = parsed.rejectedLines
            blocklists[i].updatedAt = Date()
            persist(.blocklist(blocklists[i], withEntries: true))
            pushConfiguration()
            return blocklists[i]
        }
        var list = Blocklist(name: name, summary: stored("A plain-text list you imported. eNGF reads it as data only: one domain, address or range per line. eNGF reads the file again when it changes."),
                             source: .imported(path: path), entries: parsed.entries, updatedAt: Date())
        list.skippedLines = parsed.rejectedLines
        let added = appendBlocklist(list)
        pushConfiguration()
        return added
    }

    nonisolated private static func readBlocklistFile(_ url: URL) throws -> BlocklistParser.Result {
        if let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > BlocklistParser.maxBytes {
            throw CocoaError(.fileReadTooLarge)
        }
        return BlocklistParser.parse(try Data(contentsOf: url))
    }

    nonisolated private static func resolvedPath(_ path: String) -> String {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
    }

    public func exportBlocklist(_ id: UUID, to url: URL) throws {
        guard let list = blocklists.first(where: { $0.id == id }) else { throw Self.blocklistError(2, tr("The list no longer exists.")) }
        let text = list.entries.map(\.value).joined(separator: "\n").appending("\n")
        try text.write(to: url, atomically: true, encoding: .utf8)
    }

    public func removeBlocklist(_ id: UUID, by origin: ChangeOrigin = .user) {
        let list = blocklists.first { $0.id == id }
        guard list?.isBuiltIn != true, permitsChange(by: origin, raisesProtection: list?.isEnabled != true) else { return }
        if let list { auditLog?.append("blocklist removed", list.name) }
        if list?.feedAuth != nil { feedCredentials.removeAPIKey(for: id) }
        let changed = forgetBlocklist(id)
        if !changed.isEmpty { persist(.profiles(changed)) }
        persist(.deleteBlocklist(id))
        pushConfiguration()
    }

    func forgetBlocklist(_ id: UUID) -> [Profile] {
        blocklists.removeAll { $0.id == id }
        discardStagedUpdate(id)
        if selectedBlocklistID == id { selectedBlocklistID = nil }
        let named = profiles.indices.filter { profiles[$0].enabledBlocklistIDs.contains(id) }
        for i in named { profiles[i].enabledBlocklistIDs.remove(id) }
        return named.map { profiles[$0] }
    }
}

extension Blocklist {
    var importedPath: String? {
        if case .imported(let path) = source { path } else { nil }
    }
}
