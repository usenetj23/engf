import ENGFRust
import Foundation
import OSLog

public final class BlocklistContentStore: @unchecked Sendable {
    private let lock = NSLock()
    private let contents = FilterReading.Contents()
    private let directory: URL?
    private var savesFiles = true
    private var unsaved: Set<UUID> = []
    private var reportedUnsaved: Set<UUID> = []
    private var missing: Set<UUID> = []
    private static let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "blocklists")

    public init(directory: URL?) {
        self.directory = directory
        guard let directory else { return }
        let files = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        for file in files where file.pathExtension == "json" {
            if let data = try? Data(contentsOf: file) { _ = contents.add(data) }
        }
    }

    public func merge(_ update: TakenUpdate) -> FilterConfiguration? {
        lock.withLock {
            savesFiles = true
            let filled = contents.fill(update.reading)
            saveChanges()
            guard filled == .whole, let configuration = Self.filled(update.configuration, by: update.reading) else { return nil }
            missing.removeAll()
            return configuration
        }
    }

    public func fill(_ saved: FilterConfiguration) -> FilterConfiguration {
        lock.withLock {
            var configuration = saved
            configuration.blocklists = filled(saved.blocklists) ?? saved.blocklists.map { list in
                if let found = filled([list])?.first { return found }
                Self.log.fault("blocklist \(list.id.uuidString, privacy: .public) could not be filled")
                if list.entries.isEmpty { missing.insert(list.id) }
                return list
            }
            return configuration
        }
    }

    private func filled(_ lists: [Blocklist]) -> [Blocklist]? {
        guard !lists.isEmpty else { return [] }
        let configuration = FilterConfiguration(blocklists: lists)
        guard let bytes = FilterIPC.encode(configuration), let reading = try? FilterReading(bytes, isSaved: true), contents.fill(reading) == .whole,
              let changes = contents.changes, let filled = Self.filled(configuration, by: reading) else { return nil }
        missing.formUnion(changes.missing)
        saveChanges()
        return filled.blocklists
    }

    public func storageFault(in configuration: FilterConfiguration, now: Date = Date()) -> ConfigurationFault? {
        lock.withLock {
            let fresh = unsaved.subtracting(reportedUnsaved).subtracting(missing)
            defer { missing.removeAll(); reportedUnsaved.formUnion(fresh) }
            let names = { (ids: Set<UUID>) in configuration.blocklists.filter { ids.contains($0.id) }.map(\.name).sorted() }
            let partial = Set(configuration.blocklists.filter { missing.contains($0.id) && !$0.entries.isEmpty }.map(\.id))
            let empty = names(missing.subtracting(partial)), cut = names(partial), notSaved = names(fresh)
            guard !empty.isEmpty || !cut.isEmpty || !notSaved.isEmpty else { return nil }
            var parts: [String] = []
            if !empty.isEmpty { parts.append(stored("no stored entries for \(empty.joined(separator: ", ")), blocking nothing until eNGF sends them again")) }
            if !cut.isEmpty { parts.append(stored("only some of the stored entries of \(cut.joined(separator: ", ")) are left, the others block nothing until eNGF sends them again")) }
            if !notSaved.isEmpty { parts.append(stored("\(notSaved.joined(separator: ", ")) could not be saved and will be missing after a restart")) }
            return ConfigurationFault(kind: empty.isEmpty && cut.isEmpty ? .blocklistsUnsaved : .blocklistsMissing, reason: parts.joined(separator: "; "), at: now)
        }
    }

    public func forgetAll() {
        lock.withLock {
            contents.clear()
            unsaved.removeAll()
            reportedUnsaved.removeAll()
            missing.removeAll()
            savesFiles = false
        }
    }

    private static func filled(_ given: FilterConfiguration, by reading: FilterReading) -> FilterConfiguration? {
        var configuration = given
        for i in configuration.blocklists.indices {
            guard let entries = reading.entries(at: i) else { return nil }
            configuration.blocklists[i].entries = entries
        }
        return configuration
    }

    private func saveChanges() {
        guard savesFiles else { return }
        guard let changes = contents.changes else { Self.log.fault("the library did not say which blocklists to save"); return }
        for id in changes.gone {
            unsaved.remove(id)
            reportedUnsaved.remove(id)
            if let directory { try? FileManager.default.removeItem(at: Self.file(id, in: directory)) }
        }
        for (id, updatedAt) in changes.unwritten where directory == nil || isSaved(id) { contents.wrote(id, updatedAt) }
    }

    private static func file(_ id: UUID, in directory: URL) -> URL { directory.appendingPathComponent("\(id.uuidString).json") }

    private func isSaved(_ id: UUID) -> Bool {
        guard let directory else { return false }
        do {
            guard let data = contents.file(id) else { throw CocoaError(.fileWriteUnknown) }
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            try ProtectedFile.write(data, to: Self.file(id, in: directory))
            unsaved.remove(id)
            reportedUnsaved.remove(id)
            return true
        } catch let error as ProtectedFile.WriteError {
            Self.log.error("blocklist \(id.uuidString, privacy: .public) not saved: \(error.reason, privacy: .public)")
        } catch {
            Self.log.error("blocklist \(id.uuidString, privacy: .public) not saved: \(error.localizedDescription, privacy: .public)")
        }
        unsaved.insert(id)
        return false
    }
}
