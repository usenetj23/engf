import AppIntents
import ENGFCore
import ENGFUI
import UniformTypeIdentifiers

typealias TextResult = IntentResult & ReturnsValue<String> & ProvidesDialog

nonisolated func text(_ done: String) -> some TextResult { .result(value: done, dialog: "\(done)") }

struct FilterEverythingIntent: AppIntent {
    static let title: LocalizedStringResource = "Filter eNGF Everything"
    static let description = IntentDescription("Narrows the Network Monitor, Logs, Map and Traffic to an application, a country or a period. Values you leave empty stay as they are. Needs Shortcuts may read connections in eNGF Settings.")
    @Parameter(title: "Application") var application: AppChoice?
    @Parameter(title: "Country") var country: CountryChoice?
    @Parameter(title: "Period") var period: ScopePeriodChoice?
    func perform() async throws -> some TextResult {
        let model = try await loadedModel()
        let done = try await model.shortcutFilter(appID: application?.id, countryCode: country?.id, period: period?.range)
        return text(done)
    }
}

struct ClearFilterIntent: AppIntent {
    static let title: LocalizedStringResource = "Clear eNGF Filter"
    static let description = IntentDescription("Removes the filter set with Filter Everything.")
    func perform() async throws -> some TextResult {
        let done = try await loadedModel().shortcutClearFilter()
        return text(done)
    }
}

struct TakeSnapshotIntent: AppIntent {
    static let title: LocalizedStringResource = "Take eNGF Snapshot"
    static let description = IntentDescription("Keeps the current setup under a name. The oldest snapshot goes when there are 50. Needs unlocked settings.")
    @Parameter(title: "Name", default: "Shortcut") var name: String
    func perform() async throws -> some TextResult {
        let done = try await loadedModel().shortcutTakeSnapshot(name: name)
        return text(done)
    }
}

struct ListSnapshotsIntent: AppIntent {
    static let title: LocalizedStringResource = "Get eNGF Snapshots"
    static let description = IntentDescription("Lists the kept snapshots, newest first. Needs Shortcuts may read connections in eNGF Settings.")
    func perform() async throws -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
        let model = try await loadedModel()
        let snapshots = try await model.shortcutSnapshots()
        return listing(snapshots.map { "\($0.name), \($0.createdAt.formatted(date: .abbreviated, time: .shortened))" })
    }
}

struct RestoreSnapshotIntent: AppIntent {
    static let title: LocalizedStringResource = "Restore eNGF Snapshot"
    static let description = IntentDescription("Puts the whole setup back and restarts eNGF. The present setup is kept first. Needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Snapshot") var snapshot: SnapshotChoice
    func perform() async throws -> some TextResult {
        let model = try await loadedModel()
        let name = try await model.shortcutCheckRestore(snapshot.id)
        try await requestConfirmation(actionName: .continue, dialog: "Restore \(name) and restart eNGF?")
        let done = try await model.shortcutRestoreSnapshot(snapshot.id)
        return text(done)
    }
}

struct MakeReportIntent: AppIntent {
    static let title: LocalizedStringResource = "Make eNGF Report"
    static let description = IntentDescription("Draws the PDF report of a period and returns the file. It can also keep a copy in the report folder chosen in Settings. Needs Shortcuts may read connections in eNGF Settings.")
    @Parameter(title: "Period", default: .week) var period: ReportPeriodChoice
    @Parameter(title: "Also Save to Report Folder", default: false) var saveToFolder: Bool
    func perform() async throws -> some IntentResult & ReturnsValue<IntentFile> & ProvidesDialog {
        let model = try await loadedModel()
        let report = try await model.shortcutReport(period: period.period, saveToFolder: saveToFolder)
        let file = IntentFile(data: report.data, filename: report.name, type: .pdf)
        return .result(value: file, dialog: "\(report.name)")
    }
}

struct OpenScreenIntent: AppIntent {
    static let title: LocalizedStringResource = "Open eNGF Screen"
    static let description = IntentDescription("Opens the eNGF window on a screen.")
    @Parameter(title: "Screen") var screen: ScreenChoice
    func perform() async throws -> some TextResult {
        let done = try await loadedModel().shortcutOpen(screen: screen.id)
        return text(done)
    }
}
