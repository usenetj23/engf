import ENGFCore
import MetalKit
import SwiftUI

struct GlobeSurface: NSViewRepresentable {
    let renderer: GlobeRenderer
    let stage: GlobeStage
    let scene: GlobeScene
    let palette: GlobePalette

    func makeNSView(context: Context) -> GlobeSurfaceView { GlobeSurfaceView(renderer: renderer, stage: stage) }

    func updateNSView(_ view: GlobeSurfaceView, context: Context) {
        view.renderer = renderer
        view.show(scene, palette: palette)
    }

    static func dismantleNSView(_ view: GlobeSurfaceView, coordinator: ()) { view.stop() }
}

final class GlobeSurfaceView: MTKView, MTKViewDelegate {
    var renderer: GlobeRenderer
    private let stage: GlobeStage
    private var hasTraffic = false
    private static let start = CACurrentMediaTime()

    init(renderer: GlobeRenderer, stage: GlobeStage) {
        self.renderer = renderer
        self.stage = stage
        super.init(frame: .zero, device: renderer.device)
        colorPixelFormat = GlobeRenderer.pixelFormat
        colorspace = CGColorSpace(name: CGColorSpace.sRGB)
        clearColor = MTLClearColor(red: 0, green: 0, blue: 0, alpha: 0)
        layer?.isOpaque = false
        (layer as? CAMetalLayer)?.maximumDrawableCount = 2
        isPaused = true
        enableSetNeedsDisplay = true
        delegate = self
        stage.cameraChanged = { [weak self] in self?.update() }
    }

    @available(*, unavailable) required init(coder: NSCoder) { fatalError("not from a nib") }

    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        let center = NotificationCenter.default
        center.removeObserver(self, name: NSWindow.didChangeOcclusionStateNotification, object: nil)
        if let window { center.addObserver(self, selector: #selector(update), name: NSWindow.didChangeOcclusionStateNotification, object: window) }
        update()
    }

    func show(_ scene: GlobeScene, palette: GlobePalette) {
        renderer.load(scene, palette: palette)
        hasTraffic = scene.isMoving
        update()
    }

    func stop() {
        stage.cameraChanged = {}
        isPaused = true
        delegate = nil
    }

    @objc private func update() {
        let isSeen = window?.occlusionState.contains(.visible) ?? false
        if !isSeen, stage.isOnTheWay { return stage.set(stage.target) }
        let runs = isSeen && (stage.isOnTheWay || hasTraffic)
        preferredFramesPerSecond = stage.isOnTheWay ? 60 : 30
        if isPaused == runs {
            isPaused = !runs
            enableSetNeedsDisplay = !runs
        }
        if !runs { needsDisplay = true }
    }

    func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) { needsDisplay = true }

    func draw(in view: MTKView) {
        let now = CACurrentMediaTime()
        let wasOnTheWay = stage.isOnTheWay
        stage.step(at: now)
        if wasOnTheWay, !stage.isOnTheWay { update() }
        guard let drawable = currentDrawable else { return }
        renderer.draw(into: drawable.texture, showing: drawable, camera: stage.camera, size: bounds.size,
                      time: (now - Self.start).truncatingRemainder(dividingBy: 2000))
    }
}

extension EnvironmentValues {
    @Entry var mapAsPicture = false
}
