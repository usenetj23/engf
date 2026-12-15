import Foundation
import PDFKit
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Report export") struct ReportExportTests {
    private func model() async throws -> AppModel {
        let model = AppModel(store: try Store(location: .memory))
        await model.load()
        return model
    }

    @Test func emptyModelStillMakesAReportWithAnEmptyComparison() async throws {
        let model = try await model()
        let report = model.makeReport(period: .week)
        #expect(report.totals == TrafficTotals())
        #expect(!report.comparison.hasPrevious)
        let blocks = ReportLayout.blocks(report)
        #expect(blocks.contains { $0.title == "Changes" })
    }

    @Test func drawsANonEmptyPDF() async throws {
        let model = try await model()
        let data = try #require(ReportPDF.data(for: model.makeReport(period: .day), paper: .a4))
        let document = try #require(PDFDocument(data: data))
        #expect(document.pageCount >= 1)
    }

    @Test func longTablesSpreadOverPages() {
        let rows = (0 ..< 120).map { ["row \($0)", "1 KB", "1"] }
        let blocks = [ReportBlock(title: "Long", headers: ["A", "B", "C"], rows: rows)]
        let pages = ReportLayout.pages(blocks, paper: .letter)
        #expect(pages.count > 1)
        #expect(pages.flatMap { $0 }.reduce(0) { $0 + $1.rows.count } == 120)
    }

    @Test func scheduledReportIsWrittenAndRecorded() async throws {
        let model = try await model()
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let bookmark = try AppModel.reportFolderBookmark(for: folder)
        model.updateSettings { $0.reportSchedule = .daily; $0.reportFolderBookmark = bookmark }
        let now = Date()
        model.runScheduledReportIfDue(now: now)
        await model.reportTask?.value
        let files = try FileManager.default.contentsOfDirectory(atPath: folder.path)
        #expect(files.count == 1 && files[0].hasSuffix(".pdf"))
        #expect(model.settings.reportLastRun == now)
    }
}
