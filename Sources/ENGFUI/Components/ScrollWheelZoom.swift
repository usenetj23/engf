import SwiftUI
import AppKit

struct ScrollWheelZoomModifier: ViewModifier {
    let onZoom: (_ factor: CGFloat, _ location: CGPoint) -> Void
    @State private var tracker = PointerTracker()

    final class PointerTracker {
        var location: CGPoint?
        weak var window: NSWindow?
        var monitor: Any?
        var onZoom: ((CGFloat, CGPoint) -> Void)?
    }

    func body(content: Content) -> some View {
        tracker.onZoom = onZoom
        return content
            .onContinuousHover(coordinateSpace: .local) { phase in
                if case .active(let location) = phase {
                    tracker.location = location
                    if let window = NSApp.currentEvent?.window { tracker.window = window }
                } else {
                    tracker.location = nil
                }
            }
            .onAppear(perform: install)
            .onDisappear {
                if let monitor = tracker.monitor { NSEvent.removeMonitor(monitor) }
                tracker.monitor = nil
            }
    }

    private func install() {
        guard tracker.monitor == nil else { return }
        let tracker = tracker
        tracker.monitor = NSEvent.addLocalMonitorForEvents(matching: [.scrollWheel]) { event in
            guard let location = tracker.location, let window = event.window, window === tracker.window else { return event }
            let delta = event.hasPreciseScrollingDeltas ? event.scrollingDeltaY : event.scrollingDeltaY * 18
            tracker.onZoom?(exp(delta * 0.006), location)
            return nil
        }
    }
}

extension View {
    func scrollWheelZoom(_ onZoom: @escaping (_ factor: CGFloat, _ location: CGPoint) -> Void) -> some View {
        modifier(ScrollWheelZoomModifier(onZoom: onZoom))
    }
}
