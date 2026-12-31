import AppKit
import ENGFCore

extension ControlPress.Event {
    private static let tabKey: UInt16 = 48

    init(_ event: NSEvent, on button: NSButton) {
        var kind = Kind.other, isOnButton = false
        switch event.type {
        case .leftMouseDown, .leftMouseUp:
            kind = event.type == .leftMouseDown ? .down : .up
            let point = event.window?.convertPoint(toScreen: event.locationInWindow) ?? event.locationInWindow
            isOnButton = button.window.map { $0.convertToScreen(button.convert(button.bounds, to: nil)).contains(point) } ?? false
        case .keyDown where event.keyCode == Self.tabKey || ["\t", "\u{19}"].contains(event.charactersIgnoringModifiers): kind = .tab
        case .keyDown where event.charactersIgnoringModifiers == " " && !event.isARepeat:
            kind = .space
            isOnButton = button.window?.firstResponder === button
        default: break
        }
        self.init(kind: kind, time: event.timestamp, isHardware: event.source == 0, isOnButton: isOnButton)
    }
}

extension NSEvent {
    var source: Int64? { cgEvent?.getIntegerValueField(.eventSourceUnixProcessID) }
}
