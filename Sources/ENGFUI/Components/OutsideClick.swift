import AppKit
import SwiftUI

extension View {
    func onClickOutsideSheet(perform action: @escaping () -> Void) -> some View { background(OutsideClickReader(action: action)) }
}

private struct OutsideClickReader: NSViewRepresentable {
    let action: () -> Void

    func makeNSView(context: Context) -> OutsideClickView { OutsideClickView() }
    func updateNSView(_ view: OutsideClickView, context: Context) { view.action = action }
}

final class OutsideClickView: NSView {
    var action: () -> Void = {}
    private var monitor: Any?

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = window == nil ? nil : NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { [weak self] event in
            guard let self, isOutside(event.window) else { return event }
            action()
            return nil
        }
    }

    func isOutside(_ clicked: NSWindow?) -> Bool { clicked != nil && clicked === window?.sheetParent && window?.attachedSheet == nil }
}
