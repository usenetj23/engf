import AppKit
import SwiftUI
import ENGFCore

public struct ReportProblemMenu: View {
    let model: AppModel
    let destinations: ReportDestinations

    public init(model: AppModel, destinations: ReportDestinations = .main) {
        (self.model, self.destinations) = (model, destinations)
    }

    public var body: some View {
        Menu(tr("Report a Problem")) {
            Button(tr("Review and Report…"), action: review)
            emailItem
            contactItems
        }
    }

    private func review() {
        model.isProblemReportShown = true
        model.windowOpener?()
    }

    @ViewBuilder private var emailItem: some View {
        if let address = destinations.supportEmail {
            Button(tr("By Email…")) {
                ProblemReport.current(status: model.status, mode: model.mode).mailURL(to: address).map(Self.openExternally)
            }
        }
    }

    @ViewBuilder private var contactItems: some View {
        if let contact = destinations.contactURL {
            Divider()
            Button(tr("Contact and Help…")) { Self.openExternally(contact) }
        }
    }

    private static func openExternally(_ url: URL) {
        NSWorkspace.shared.open(url)
    }
}
