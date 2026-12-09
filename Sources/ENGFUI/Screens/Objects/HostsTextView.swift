import SwiftUI
import AppKit
import ENGFCore

struct HostsTextView: NSViewRepresentable {
    @Binding var text: String
    var isEditable = true

    private static let font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
    private static let tabColumns: CGFloat = 8
    private static let paragraph: NSParagraphStyle = {
        let style = NSMutableParagraphStyle()
        style.defaultTabInterval = ("0" as NSString).size(withAttributes: [.font: font]).width * tabColumns
        style.tabStops = []
        return style
    }()

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView()
        guard let view = scroll.documentView as? NSTextView else { return scroll }
        view.delegate = context.coordinator
        view.isRichText = false
        view.allowsUndo = true
        view.isAutomaticQuoteSubstitutionEnabled = false
        view.isAutomaticDashSubstitutionEnabled = false
        view.isAutomaticTextReplacementEnabled = false
        view.isAutomaticSpellingCorrectionEnabled = false
        view.isAutomaticLinkDetectionEnabled = false
        view.isContinuousSpellCheckingEnabled = false
        view.textContainerInset = NSSize(width: 8, height: 8)
        view.drawsBackground = false
        scroll.drawsBackground = false
        view.string = text
        Self.colour(view)
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let view = scroll.documentView as? NSTextView else { return }
        context.coordinator.parent = self
        view.isEditable = isEditable
        if view.string != text {
            view.string = text
            Self.colour(view)
        }
    }

    fileprivate static func colour(_ view: NSTextView) {
        let storage = view.textStorage
        guard let storage else { return }
        let whole = NSRange(location: 0, length: storage.length)
        storage.beginEditing()
        storage.setAttributes([.font: font, .foregroundColor: NSColor.labelColor, .paragraphStyle: paragraph], range: whole)
        for span in HostsFile.spans(in: storage.string) where span.location + span.length <= storage.length {
            let range = NSRange(location: span.location, length: span.length)
            storage.addAttribute(.foregroundColor, value: color(of: span.kind), range: range)
        }
        storage.endEditing()
        view.typingAttributes = [.font: font, .foregroundColor: NSColor.labelColor, .paragraphStyle: paragraph]
    }

    private static func color(of kind: HostsFile.Span.Kind) -> NSColor {
        switch kind {
        case .address: .systemOrange
        case .name: .systemGreen
        case .comment: .secondaryLabelColor
        case .invalid: .systemRed
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: HostsTextView

        init(_ parent: HostsTextView) { self.parent = parent }

        func textDidChange(_ notification: Notification) {
            guard let view = notification.object as? NSTextView else { return }
            parent.text = view.string
            HostsTextView.colour(view)
        }
    }
}
