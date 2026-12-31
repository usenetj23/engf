import SwiftUI
import AppKit
import ENGFCore

struct ShodanCard: View {
    @Environment(AppModel.self) private var model
    let ip: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.shodanBusy.contains(ip) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text(tr("Asking Shodan…")).font(.caption).foregroundStyle(.secondary)
                }
            } else if let report = model.shodanReports[ip] {
                reportBody(report)
            } else {
                Button(tr("Look Up \(ip) at Shodan…"), systemImage: "network.badge.shield.half.filled") { model.lookUpAtShodan(ip) }
            }
            if let problem = model.shodanProblems[ip] { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
        }
    }

    @ViewBuilder private func reportBody(_ report: ShodanReport) -> some View {
        if !report.found {
            Text(tr("Shodan has no record of \(ip). That does not mean nothing is open.")).font(.callout)
        } else {
            HStack {
                Text(report.isInternetDB ? "Shodan InternetDB" : "Shodan").font(.callout.weight(.semibold))
                if !report.vulnerabilities.isEmpty { TagLabel(tr("\(report.vulnerabilities.count) known flaws"), tone: .danger) }
                Spacer()
                if let page = report.pageURL {
                    Button(tr("Open at Shodan"), systemImage: "safari") { NSWorkspace.shared.open(page) }
                        .labelStyle(.iconOnly)
                        .buttonStyle(.borderless).help(tr("Open at Shodan"))
                }
            }
            if !report.ports.isEmpty {
                LabeledContent(tr("Open ports")) {
                    Text(report.ports.map { PortServices.display(UInt16(clamping: $0)) }.joined(separator: ", "))
                        .font(.caption).multilineTextAlignment(.trailing).textSelection(.enabled)
                }
            }
            if let owner = report.organization ?? report.isp {
                LabeledContent(tr("Owner"), value: owner + (report.asn.map { ", \($0)" } ?? ""))
            }
            if !report.hostnames.isEmpty { LabeledContent(tr("Host names"), value: report.hostnames.joined(separator: ", ")) }
            if !report.products.isEmpty { LabeledContent(tr("Software"), value: report.products.joined(separator: ", ")) }
            if !report.tags.isEmpty { LabeledContent(tr("Tags"), value: report.tags.joined(separator: ", ")) }
            if !report.vulnerabilities.isEmpty {
                LabeledContent(tr("Flaws")) {
                    Text(report.vulnerabilities.prefix(8).joined(separator: ", ")).font(.caption.monospaced())
                        .foregroundStyle(Theme.attention).multilineTextAlignment(.trailing).textSelection(.enabled)
                }
            }
            if let updated = report.lastUpdate { LabeledContent(tr("Updated"), value: String(updated.prefix(10))) }
        }
        Button(tr("Look up again")) { model.lookUpAtShodan(ip) }.controlSize(.small)
    }
}
