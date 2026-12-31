import AppKit

struct AIRequest: Equatable {
    var endpoint: String
    var model: String
    var instructions: String
    var facts: String

    var text: String { tr("To: \(endpoint)") + "\n" + tr("Model: \(model)") + "\n\n\(instructions)\n\n\(facts)" }
}

extension AppModel {
    func confirmSending(_ request: AIRequest) -> Bool {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = tr("Send this to the model?")
        let scroll = NSTextView.scrollableTextView()
        scroll.frame = NSRect(x: 0, y: 0, width: 460, height: 260)
        if let view = scroll.documentView as? NSTextView {
            view.string = request.text
            view.isEditable = false
            view.font = .monospacedSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
        }
        alert.accessoryView = scroll
        alert.addButton(withTitle: tr("Send"))
        alert.addButton(withTitle: tr("Cancel"))
        alert.showsSuppressionButton = true
        alert.suppressionButton?.title = tr("Don’t ask again")
        RunLoop.main.perform(inModes: [.modalPanel]) {
            MainActor.assumeIsolated {
                scroll.contentView.scroll(to: .zero)
                scroll.reflectScrolledClipView(scroll.contentView)
            }
        }
        guard alert.runVisibly() == .alertFirstButtonReturn else { return false }
        if alert.suppressionButton?.state == .on { updateSettings(by: .user) { $0.reviewsAIRequests = false } }
        return true
    }
}
