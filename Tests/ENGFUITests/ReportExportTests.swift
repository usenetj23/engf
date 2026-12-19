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

    @Test func pdfHasTheAuditSection() async throws {
        let model = await ThisMacSectionTests.checked()
        model.securityAudit = AuditEngine.evaluate(alerts: [], connections: [], posture: model.auditPosture(now: Date()), now: Date())
        let report = model.makeReport(period: .day)
        let score = try #require(report.audit?.score)
        let blocks = ReportLayout.blocks(report)
        #expect(blocks.map(\.title).contains("Security audit") && blocks.contains { $0.title.hasPrefix("This Mac: ") })
        let data = try #require(ReportPDF.data(for: report, paper: .a4))
        let document = try #require(PDFDocument(data: data))
        #expect(document.pageCount == ReportLayout.pages(blocks, paper: .a4).count)
        let text = try #require(document.string)
        for needle in ["Security audit", "\(score) of 100", "Findings by severity", "Critical", "This Mac", "Screen Sharing"] {
            #expect(text.contains(needle), "\(needle)")
        }
        let copy = blocks.flatMap { [$0.title] + $0.headers + $0.rows.flatMap { $0 } }.joined(separator: " ")
        #expect(!copy.contains("\u{2014}") && !copy.contains("\u{2013}") && !copy.contains("\u{00B7}") && !copy.contains("\u{2022}"))
    }

    @Test func pdfSaysWhenThisMacWasNotRead() async throws {
        let model = try await model()
        let blocks = ReportLayout.blocks(model.makeReport(period: .day))
        let mac = try #require(blocks.first { $0.title == "This Mac" })
        #expect(mac.rows.first?.first?.hasPrefix("Not read yet") == true)
        #expect(blocks.first { $0.title == "Security audit" }?.rows.first?.first == "Not computed yet")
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
