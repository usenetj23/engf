import SwiftUI
import AppKit
import ENGFCore

struct UrlscanCard: View {
    @Environment(AppModel.self) private var model
    let target: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.urlscanBusy.contains(target) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text(tr("Asking urlscan.io…")).font(.caption).foregroundStyle(.secondary)
                }
            } else if let report = model.urlscanReports[target] {
                reportBody(report)
            } else {
                Button(tr("Look Up \(target) at urlscan.io…"), systemImage: "doc.text.magnifyingglass") { model.lookUpAtUrlscan(target) }
            }
            if let problem = model.urlscanProblems[target] { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
        }
    }

    @ViewBuilder private func reportBody(_ report: UrlscanReport) -> some View {
        if report.total == 0 {
            Text(report.historyDays.map { tr("urlscan.io has no scan of \(target) in the last \($0) days. That does not mean it is safe.") }
                 ?? tr("urlscan.io has no scan of \(target). That does not mean it is safe.")).font(.callout)
        } else {
            HStack {
                Text("urlscan.io").font(.callout.weight(.semibold))
                Spacer()
                if let page = report.pageURL {
                    Button(tr("Open at urlscan.io"), systemImage: "safari") { NSWorkspace.shared.open(page) }
                        .labelStyle(.iconOnly)
                        .buttonStyle(.borderless).help(tr("Open the latest scan at urlscan.io"))
                }
            }
            LabeledContent(tr("Scans"), value: Formatting.count(report.total))
            if let date = report.date { LabeledContent(tr("Latest"), value: date) }
            if let title = report.title { LabeledContent(tr("Title"), value: title) }
            if let url = report.url {
                LabeledContent(tr("Page")) { Text(url).font(.caption).lineLimit(2).textSelection(.enabled) }
            }
            if let address = report.address { LabeledContent(tr("Address"), value: [address, report.country].compactMap { $0 }.joined(separator: ", ")) }
            if let network = report.network { LabeledContent(tr("Network"), value: network) }
            if let server = report.server { LabeledContent(tr("Server"), value: server) }
            if !report.tags.isEmpty { LabeledContent(tr("Tags"), value: report.tags.joined(separator: ", ")) }
        }
        Button(tr("Look up again")) { model.lookUpAtUrlscan(target) }.controlSize(.small)
    }
}
