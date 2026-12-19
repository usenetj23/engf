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
                    Text("Asking urlscan.io…").font(.caption).foregroundStyle(.secondary)
                }
            } else if let report = model.urlscanReports[target] {
                reportBody(report)
            } else {
                Button("Look Up \(target) at urlscan.io…", systemImage: "doc.text.magnifyingglass") { model.lookUpAtUrlscan(target) }
            }
            if let problem = model.urlscanProblems[target] { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
        }
    }

    @ViewBuilder private func reportBody(_ report: UrlscanReport) -> some View {
        if report.total == 0 {
            Text(report.historyDays.map { "urlscan.io has no scan of \(target) in the last \($0) days. That does not mean it is safe." }
                 ?? "urlscan.io has no scan of \(target). That does not mean it is safe.").font(.callout)
        } else {
            HStack {
                Text("urlscan.io").font(.callout.weight(.semibold))
                Spacer()
                if let page = report.pageURL {
                    Button("Open at urlscan.io", systemImage: "safari") { NSWorkspace.shared.open(page) }
                        .labelStyle(.iconOnly)
                        .buttonStyle(.borderless).help("Open the latest scan at urlscan.io")
                }
            }
            LabeledContent("Scans", value: Formatting.count(report.total))
            if let date = report.date { LabeledContent("Latest", value: date) }
            if let title = report.title { LabeledContent("Title", value: title) }
            if let url = report.url {
                LabeledContent("Page") { Text(url).font(.caption).lineLimit(2).textSelection(.enabled) }
            }
            if let address = report.address { LabeledContent("Address", value: [address, report.country].compactMap { $0 }.joined(separator: ", ")) }
            if let network = report.network { LabeledContent("Network", value: network) }
            if let server = report.server { LabeledContent("Server", value: server) }
            if !report.tags.isEmpty { LabeledContent("Tags", value: report.tags.joined(separator: ", ")) }
        }
        Button("Look up again") { model.lookUpAtUrlscan(target) }.controlSize(.small)
    }
}
