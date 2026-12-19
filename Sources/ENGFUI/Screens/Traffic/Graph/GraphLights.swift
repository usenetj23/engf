import ENGFCore
import SwiftUI

struct GraphLights {
    static let tail = 4
    var halos = Path()
    var haloOpacity = 0.0
    var outgoing = [Path](repeating: Path(), count: tail)
    var incoming = [Path](repeating: Path(), count: tail)

    static func opacity(step: Int) -> Double { 1 - Double(step) * 0.26 }

    init(_ geometry: GraphGeometry, viewport: GraphViewport, lit: [Bool], offset: CGPoint, time: TimeInterval) {
        let center = geometry.center
        func screen(_ p: CGPoint) -> CGPoint {
            let s = viewport.screenPoint(for: p, center: center)
            return CGPoint(x: s.x + offset.x, y: s.y + offset.y)
        }
        let breath = CGFloat((sin(time * 2.6) + 1) / 2)
        haloOpacity = 0.55 - 0.4 * breath
        for (placed, isLit) in zip(geometry.nodes, lit) where isLit {
            let node = placed.node, end = screen(placed.at)
            if node.isAlert {
                let halo = placed.radius * viewport.zoom + 3 + 6 * breath
                halos.addEllipse(in: CGRect(x: end.x - halo, y: end.y - halo, width: halo * 2, height: halo * 2))
            }
            guard node.isActive else { continue }
            let start = screen(geometry.groups[placed.group].hub ?? center), bend = screen(placed.bend)
            func point(_ t: CGFloat) -> CGPoint {
                let u = 1 - t
                return CGPoint(x: u * u * start.x + 2 * u * t * bend.x + t * t * end.x, y: u * u * start.y + 2 * u * t * bend.y + t * t * end.y)
            }
            for (bytes, isInwards) in [(node.share.sent, false), (node.share.received, true)] {
                for t in GraphMotion.pulsePositions(count: GraphMotion.pulseCount(bytes: bytes), at: time, id: node.id + (isInwards ? "<" : ">")) {
                    for step in 0..<Self.tail {
                        let at = t - CGFloat(step) * 0.025
                        guard at >= 0 else { break }
                        let p = point(isInwards ? 1 - at : at), r = 2.4 - CGFloat(step) * 0.45
                        let dot = CGRect(x: p.x - r, y: p.y - r, width: r * 2, height: r * 2)
                        if isInwards { incoming[step].addEllipse(in: dot) } else { outgoing[step].addEllipse(in: dot) }
                    }
                }
            }
        }
    }

    static func moves(_ geometry: GraphGeometry) -> Bool {
        geometry.nodes.contains { $0.node.isActive || $0.node.isAlert }
    }
}

struct GraphLightsLayer: View {
    let frame: (TimeInterval) -> GraphLights
    let framesPerSecond: Double

    var body: some View {
        TimelineView(.animation(minimumInterval: 1 / framesPerSecond)) { context in
            let lights = frame(context.date.timeIntervalSinceReferenceDate)
            ZStack {
                lights.halos.stroke(Theme.denied.opacity(lights.haloOpacity), lineWidth: 2)
                ForEach(0..<GraphLights.tail, id: \.self) { step in
                    lights.outgoing[step].fill(Theme.outgoing.opacity(GraphLights.opacity(step: step)))
                    lights.incoming[step].fill(Theme.incoming.opacity(GraphLights.opacity(step: step)))
                }
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

struct WindowVisibilityProbe: NSViewRepresentable {
    @Binding var isVisible: Bool

    final class Probe: NSView {
        var onChange: (Bool) -> Void = { _ in }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            // swiftlint:disable:next notification_center_detachment
            NotificationCenter.default.removeObserver(self)
            guard let window else { return }
            for name in [NSWindow.didChangeOcclusionStateNotification, NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification] {
                NotificationCenter.default.addObserver(self, selector: #selector(update), name: name, object: window)
            }
            update()
        }

        @objc private func update() {
            guard let window else { return }
            onChange(window.isVisible && !window.isMiniaturized && window.occlusionState.contains(.visible))
        }
    }

    func makeNSView(context: Context) -> Probe { Probe() }

    func updateNSView(_ probe: Probe, context: Context) {
        let isVisible = $isVisible
        probe.onChange = { seen in DispatchQueue.main.async { if isVisible.wrappedValue != seen { isVisible.wrappedValue = seen } } }
    }
}
