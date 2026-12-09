import SwiftUI
import AppKit
import ENGFCore

public struct ReportProblemMenu: View {
    let model: AppModel
    let destinations: ReportDestinations

    public init(model: AppModel, destinations: ReportDestinations = .main) {
        self.model = model
        self.destinations = destinations
    }

    public var body: some View {
        Menu("Report a Problem") {
            Button("Review and Report…") {
                model.isProblemReportShown = true
                model.windowOpener?()
            }
            if let address = destinations.supportEmail {
                Button("By Email…") { open(report.mailURL(to: address)) }
            }
            if let contact = destinations.contactURL {
                Divider()
                Button("Contact and Help…") { open(contact) }
            }
        }
    }

    private var report: ProblemReport { .current(status: model.status, mode: model.mode) }

    private func open(_ url: URL?) {
        guard let url else { return }
        NSWorkspace.shared.open(url)
    }

}
