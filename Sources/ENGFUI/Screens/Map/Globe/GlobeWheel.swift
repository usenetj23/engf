import AppKit
import SwiftUI

struct GlobeWheelEvent {
    let location: CGPoint
    let delta: CGSize
    let isPrecise: Bool
    let isCommandDown: Bool
}

struct GlobeWheel: NSViewRepresentable {
    let onWheel: (GlobeWheelEvent) -> Bool

    func makeCoordinator() -> Watcher { Watcher() }

    func makeNSView(context: Context) -> NSView {
        let frame = Transparent()
        context.coordinator.start(over: frame, onWheel: onWheel)
        return frame
    }

    func updateNSView(_ view: NSView, context: Context) { context.coordinator.onWheel = onWheel }

    static func dismantleNSView(_ view: NSView, coordinator: Watcher) { coordinator.stop() }

    private final class Transparent: NSView {
        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }

    final class Watcher {
        var onWheel: ((GlobeWheelEvent) -> Bool)?
        private weak var frame: NSView?
        private var monitor: Any?

        func start(over frame: NSView, onWheel: @escaping (GlobeWheelEvent) -> Bool) {
            self.frame = frame
            self.onWheel = onWheel
            monitor = NSEvent.addLocalMonitorForEvents(matching: .scrollWheel) { [weak self] incoming in
                nonisolated(unsafe) let wheel = incoming
                let isUsed = MainActor.assumeIsolated { self?.use(wheel) ?? false }
                return isUsed ? nil : wheel
            }
        }

        func stop() {
            monitor.map(NSEvent.removeMonitor)
            monitor = nil
        }

        private func use(_ event: NSEvent) -> Bool {
            guard let frame, let window = frame.window, event.window === window, !frame.isHiddenOrHasHiddenAncestor else { return false }
            let inside = frame.convert(event.locationInWindow, from: nil)
            guard frame.bounds.contains(inside), let onWheel else { return false }
            let fromTop = CGPoint(x: inside.x, y: frame.isFlipped ? inside.y : frame.bounds.height - inside.y)
            return onWheel(GlobeWheelEvent(location: fromTop, delta: CGSize(width: event.scrollingDeltaX, height: event.scrollingDeltaY),
                                           isPrecise: event.hasPreciseScrollingDeltas, isCommandDown: event.modifierFlags.contains(.command)))
        }
    }
}
