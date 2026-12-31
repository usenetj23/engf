import SwiftUI
import AppKit
import ENGFCore

struct ReportPageView: View {
    var report: ReportModel
    var blocks: [ReportBlock]
    var paper: ReportPaper
    var number: Int
    var count: Int

    private var title: String {
        switch report.period {
        case .day: tr("eNGF report, last 24 hours")
        case .week: tr("eNGF report, last 7 days")
        case .month: tr("eNGF report, last 30 days")
        }
    }
    private var range: String {
        let last = report.interval.end.addingTimeInterval(-1)
        return tr("\(report.interval.start.formatted(date: .abbreviated, time: .shortened)) to \(last.formatted(date: .abbreviated, time: .shortened))")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if number == 1 {
                Text(title).font(.system(size: 20, weight: .semibold))
                Text(range).font(.system(size: 10)).foregroundStyle(.secondary).padding(.top, Theme.Spacing.xxs)
                Text(tr("Made \(report.generatedAt.formatted(date: .abbreviated, time: .shortened)) on this Mac"))
                    .font(.system(size: 9)).foregroundStyle(.secondary)
                Spacer().frame(height: ReportLayout.headerHeight - 52)
            }
            ForEach(blocks) { block in table(block) }
            Spacer(minLength: 0)
            Text(tr("Page \(number) of \(count)")).font(.system(size: 8)).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .trailing)
        }
        .padding(ReportLayout.margin)
        .frame(width: paper.size.width, height: paper.size.height, alignment: .topLeading)
        .background(Color.white)
        .foregroundStyle(Color.black)
        .environment(\.colorScheme, .light)
    }

    private func table(_ block: ReportBlock) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(block.title).font(.system(size: 11, weight: .semibold)).frame(height: ReportLayout.lineHeight, alignment: .leading)
            row(block.headers, bold: true)
            if block.rows.isEmpty { Text(tr("None recorded")).font(.system(size: 9)).foregroundStyle(.secondary).frame(height: ReportLayout.lineHeight) }
            ForEach(Array(block.rows.enumerated()), id: \.offset) { _, cells in row(cells, bold: false) }
            Spacer().frame(height: ReportLayout.lineHeight)
        }
    }

    private func row(_ cells: [String], bold: Bool) -> some View {
        HStack(spacing: Theme.Spacing.row) {
            ForEach(Array(cells.enumerated()), id: \.offset) { index, cell in
                Text(cell).lineLimit(1).truncationMode(.middle)
                    .frame(maxWidth: index == 0 ? .infinity : 90, alignment: index == 0 ? .leading : .trailing)
            }
        }
        .font(.system(size: 9, weight: bold ? .semibold : .regular))
        .foregroundStyle(bold ? Color.gray : Color.black)
        .frame(height: ReportLayout.lineHeight)
    }
}

enum ReportPDF {
    @MainActor
    static func data(for report: ReportModel, paper: ReportPaper = .forLocale()) -> Data? {
        let pages = ReportLayout.pages(ReportLayout.blocks(report), paper: paper)
        let data = NSMutableData()
        guard let consumer = CGDataConsumer(data: data as CFMutableData) else { return nil }
        var box = CGRect(origin: .zero, size: paper.size)
        guard let context = CGContext(consumer: consumer, mediaBox: &box, [kCGPDFContextCreator: "eNGF"] as CFDictionary) else { return nil }
        for (index, blocks) in pages.enumerated() {
            let renderer = ImageRenderer(content: ReportPageView(report: report, blocks: blocks, paper: paper, number: index + 1, count: pages.count))
            renderer.proposedSize = ProposedViewSize(paper.size)
            renderer.render { _, draw in
                context.beginPDFPage(nil)
                draw(context)
                context.endPDFPage()
            }
        }
        context.closePDF()
        return data.length > 0 ? data as Data : nil
    }
}
