import SwiftUI
import AppKit
import ENGFCore

struct CensysCard: View {
    @Environment(AppModel.self) private var model
    let ip: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.censysBusy.contains(ip) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text(tr("Asking Censys…")).font(.caption).foregroundStyle(.secondary)
                }
            } else if let report = model.censysReports[ip] {
                reportBody(report)
            } else {
                Button(tr("Look Up \(ip) at Censys…"), systemImage: "network") { model.lookUpAtCensys(ip) }
            }
            if let problem = model.censysProblems[ip] { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
        }
    }

    @ViewBuilder private func reportBody(_ report: CensysReport) -> some View {
        if !report.found {
            Text(tr("Censys has no record of \(ip). That does not mean nothing is open.")).font(.callout)
        } else {
            HStack {
                Text("Censys").font(.callout.weight(.semibold))
                if !report.threats.isEmpty { TagLabel(tr("\(report.threats.count) threats"), tone: .danger) }
                if !report.vulnerabilities.isEmpty { TagLabel(tr("\(report.vulnerabilities.count) known flaws"), tone: .danger) }
                Spacer()
                if let page = report.pageURL {
                    Button(tr("Open at Censys"), systemImage: "safari") { NSWorkspace.shared.open(page) }
                        .labelStyle(.iconOnly)
                        .buttonStyle(.borderless).help(tr("Open at Censys"))
                }
            }
            if !report.services.isEmpty {
                LabeledContent(tr("Services")) {
                    Text(report.services.map { "\(PortServices.display(UInt16(clamping: $0.port))) \($0.protocolName)" }.joined(separator: ", "))
                        .font(.caption).multilineTextAlignment(.trailing).textSelection(.enabled)
                }
            }
            if let name = report.asName { LabeledContent(tr("Network"), value: name + (report.asn.map { ", AS\($0)" } ?? "")) }
            if let country = report.country { LabeledContent(tr("Location"), value: [report.city, country].compactMap { $0 }.joined(separator: ", ")) }
            if !report.hostnames.isEmpty { LabeledContent(tr("Host names"), value: report.hostnames.joined(separator: ", ")) }
            if !report.labels.isEmpty { LabeledContent(tr("Labels"), value: report.labels.joined(separator: ", ")) }
            if !report.threats.isEmpty { LabeledContent(tr("Threats"), value: report.threats.joined(separator: ", ")) }
            if !report.vulnerabilities.isEmpty {
                LabeledContent(tr("Flaws")) {
                    Text(report.vulnerabilities.prefix(8).joined(separator: ", ")).font(.caption.monospaced())
                        .foregroundStyle(Theme.attention).multilineTextAlignment(.trailing).textSelection(.enabled)
                }
            }
        }
        Button(tr("Look up again")) { model.lookUpAtCensys(ip) }.controlSize(.small)
    }
}
