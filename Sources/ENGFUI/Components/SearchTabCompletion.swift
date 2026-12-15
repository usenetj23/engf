import SwiftUI
import AppKit

struct SearchTabCompletion: ViewModifier {
    let isActive: Bool
    let complete: () -> Bool
    @State private var monitor: Any?

    private nonisolated static let tabKeyCode: UInt16 = 48

    func body(content: Content) -> some View {
        content
            .onChange(of: isActive, initial: true) { install(isActive) }
            .onDisappear { install(false) }
    }

    private func install(_ active: Bool) {
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        guard active else { return }
        let complete = complete
        let window = NSApp.keyWindow?.windowNumber
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            guard Self.completes(event, inWindow: window) else { return event }
            return MainActor.assumeIsolated { complete() } ? nil : event
        }
    }

    nonisolated static func completes(_ event: NSEvent, inWindow window: Int?) -> Bool {
        let modifiers = event.modifierFlags.intersection([.shift, .control, .option, .command])
        return event.keyCode == tabKeyCode && modifiers.isEmpty && window != nil && event.windowNumber == window
    }
}
