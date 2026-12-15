import Foundation
import ENGFCore

extension AppModel {

    public var shortcutApplications: [(id: String, name: String)] {
        guard (try? requireReading()) != nil else { return [] }
        return scopeApplications().map { ($0.id, $0.name) }
    }

    public var shortcutCountries: [(code: String, name: String)] {
        guard (try? requireReading()) != nil else { return [] }
        return scopeCountries().map { ($0.code, $0.name) }
    }

    @discardableResult
    public func shortcutFilter(appID: String?, countryCode: String?, period: TrafficRange?) throws -> String {
        try requireReading()
        guard appID != nil || countryCode != nil || period != nil else { throw ShortcutError.nothingToSet }
        if let appID {
            guard let app = scopeApplications().first(where: { $0.id == appID }) else { throw ShortcutError.unknownApplication }
            filterEverything(byApp: app)
        }
        if let countryCode {
            guard let country = scopeCountries().first(where: { $0.code == countryCode }) else { throw ShortcutError.unknownItem }
            filterEverything(byCountry: country.code, name: country.name)
        }
        if let period {
            guard ViewScope.periods.contains(period) else { throw ShortcutError.badValue }
            viewScope.period = period
        }
        auditLog?.append("shortcut", "filter \(viewScope.summary)")
        return "Filter: \(viewScope.summary)"
    }

    @discardableResult
    public func shortcutClearFilter() -> String {
        clearViewScope()
        auditLog?.append("shortcut", "clearFilter")
        return "Filter cleared"
    }


    public func shortcutSnapshots() throws -> [(id: UUID, name: String, createdAt: Date)] {
        try requireReading()
        return (snapshotLibrary?.list() ?? []).map { ($0.id, $0.name, $0.createdAt) }
    }

    @discardableResult
    public func shortcutTakeSnapshot(name: String) async throws -> String {
        try requireUnlocked()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 80 else { throw ShortcutError.badValue }
        guard snapshotLibrary != nil else { throw ShortcutError.unknownItem }
        try await saveSnapshot(name: trimmed)
        auditLog?.append("shortcut", "snapshot \(trimmed)")
        return "Snapshot saved: \(trimmed)"
    }

    public func shortcutCheckRestore(_ id: UUID) throws -> String {
        try requireLowering()
        guard let header = snapshotLibrary?.list().first(where: { $0.id == id }) else { throw ShortcutError.unknownItem }
        return header.name
    }

    public func shortcutRestoreSnapshot(_ id: UUID, relaunch: Bool = true) async throws -> String {
        let name = try shortcutCheckRestore(id)
        guard let snapshot = try? snapshotLibrary?.load(id) else { throw ShortcutError.unknownItem }
        auditLog?.append("shortcut", "restoreSnapshot \(name)")
        try await restoreBackup(snapshot.backup)
        if relaunch, persistenceClosed { try Relaunch.now() }
        return "Restored \(name)"
    }


    public func shortcutReport(period: ComparisonPeriod, saveToFolder: Bool) async throws -> (data: Data, name: String) {
        try requireReading()
        let folder = saveToFolder ? Self.resolveReportFolder(settings.reportFolderBookmark) : nil
        if saveToFolder && folder == nil { throw ShortcutError.noReportFolder }
        guard let data = ReportPDF.data(for: makeReport(period: period)) else { throw ShortcutError.reportFailed }
        let name = reportFileName(period: period)
        if let folder {
            let opened = folder.startAccessingSecurityScopedResource()
            defer { if opened { folder.stopAccessingSecurityScopedResource() } }
            let file = folder.appendingPathComponent(name)
            do { try await Task.detached(priority: .utility) { try data.write(to: file, options: .atomic) }.value }
            catch { throw ShortcutError.reportFailed }
        }
        auditLog?.append("shortcut", "report \(period.title)\(saveToFolder ? " to folder" : "")")
        return (data, name)
    }


    public var shortcutScreens: [(id: String, title: String)] { Route.allCases.map { ($0.rawValue, $0.title) } }

    @discardableResult
    public func shortcutOpen(screen id: String) throws -> String {
        guard let route = Route(rawValue: id) else { throw ShortcutError.unknownItem }
        navigate(to: route)
        return "Opened \(route.title)"
    }
}
