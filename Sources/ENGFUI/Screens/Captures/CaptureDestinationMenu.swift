import SwiftUI
import AppKit
import ENGFCore

struct CaptureDestinationMenu: View {
    @Environment(AppModel.self) private var model
    let host: String?
    let address: String
    var port: UInt16?
    var app: AppIdentity?
    var added: (String) -> Void = { _ in }

    private var name: String { host ?? address }

    var body: some View {
        if model.canAddCaptureRule(host: host, address: address) {
            Button(tr("Block \(name) for All Apps")) { add(.deny, app: nil, port: nil) }
            if let app {
                Button(tr("Block \(name) for \(app.name)")) { add(.deny, app: app, port: nil) }
                if let port {
                    Button(tr("Allow \(app.name) to \(name) on Port \(String(port))")) { add(.allow, app: app, port: port) }
                }
            }
            if let port {
                Button(tr("Block Port \(String(port)) on \(name)")) { add(.deny, app: nil, port: port) }
            }
            Divider()
        }
        Button(tr("Capture This Host…")) { model.draftCapture(host: address) }
        NetworkObjectItems(entries: [address])
        Button(tr("Copy Address")) { copy(address) }
        if let host { Button(tr("Copy Name")) { copy(host) } }
    }

    private func add(_ action: RuleAction, app: AppIdentity?, port: UInt16?) {
        if model.addCaptureRule(action, host: host, address: address, port: port, app: app) {
            added(tr("Rule added for \(name)"))
        }
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}
