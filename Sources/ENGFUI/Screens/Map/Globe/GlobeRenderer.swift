import AppKit
import ENGFCore
import Metal
import simd

nonisolated struct GlobeArc: Equatable, Sendable {
    var from: GeoPoint
    var to: GeoPoint
    var color: SIMD4<Float>
    var width: Float
    var traffic: Float?
    var isDashed = false
}

nonisolated struct GlobeSpot: Equatable, Sendable {
    var at: GeoPoint
    var radius: Float
    var color: SIMD4<Float>
    var pulses = false
}

nonisolated struct GlobeFill: Equatable, Sendable {
    var color: SIMD4<Float>
    var outline: SIMD3<Float>?
}

nonisolated struct GlobeScene: Equatable, Sendable {
    var fills: [String: GlobeFill] = [:]
    var arcs: [GlobeArc] = []
    var spots: [GlobeSpot] = []

    var isMoving: Bool { arcs.contains { $0.traffic != nil } }
}

nonisolated struct GlobePalette: Equatable, Sendable {
    var ocean: SIMD4<Float>
    var deep: SIMD4<Float>
    var glow: SIMD4<Float>
    var grid: SIMD4<Float>
    var line: SIMD4<Float>
    var land: SIMD4<Float>
    var ring: SIMD4<Float>
    var casing: Float

    static let dark = GlobePalette(ocean: [0.085, 0.130, 0.215, 1], deep: [0.030, 0.045, 0.085, 1], glow: [0.36, 0.60, 1.00, 0.55],
                                   grid: [0.45, 0.62, 0.90, 0.16], line: [0.62, 0.74, 0.92, 0.45], land: [0.185, 0.235, 0.325, 1],
                                   ring: [0.95, 0.97, 1.00, 1], casing: 0)
    static let light = GlobePalette(ocean: [0.865, 0.890, 0.920, 1], deep: [0.690, 0.735, 0.800, 1], glow: [0.50, 0.66, 0.90, 0.40],
                                    grid: [0.35, 0.45, 0.60, 0.20], line: [0.40, 0.47, 0.58, 0.60], land: [0.985, 0.985, 0.980, 1],
                                    ring: [1, 1, 1, 1], casing: 1)
}

private struct GlobeUniforms {
    var right, up, forward: SIMD4<Float>
    var view, shape, middle: SIMD4<Float>
    var ocean, deep, glow, grid, line: SIMD4<Float>
}

private struct ArcInstance { var ends, color, style: SIMD4<Float> }
private struct SpotInstance { var at, color, ring: SIMD4<Float> }

final class GlobeRenderer {
    static let samples = 4
    static let pixelFormat = MTLPixelFormat.bgra8Unorm

    let device: MTLDevice
    private let queue: MTLCommandQueue
    private let ocean, land, sides, arcs, spots: MTLRenderPipelineState
    private let codes: [String]
    private let corners, outlines: MTLBuffer
    private let cornerCount, outlineCount: Int
    let mesh: GlobeMesh
    private var scene = GlobeScene()
    private var palette = GlobePalette.dark
    private var landColors, outlineColors, beams, dots: MTLBuffer?
    private var drawn: MTLTexture?

    init?(mesh: GlobeMesh) async {
        guard let device = MTLCreateSystemDefaultDevice(), let queue = device.makeCommandQueue(),
              let library = try? await device.makeLibrary(source: GlobeShader.source, options: nil) else { return nil }
        func pipeline(_ vertex: String, _ fragment: String) -> MTLRenderPipelineState? {
            let d = MTLRenderPipelineDescriptor()
            d.vertexFunction = library.makeFunction(name: vertex)
            d.fragmentFunction = library.makeFunction(name: fragment)
            d.rasterSampleCount = Self.samples
            let color = d.colorAttachments[0]!
            color.pixelFormat = Self.pixelFormat
            color.isBlendingEnabled = true
            color.sourceRGBBlendFactor = .one
            color.sourceAlphaBlendFactor = .one
            color.destinationRGBBlendFactor = .oneMinusSourceAlpha
            color.destinationAlphaBlendFactor = .oneMinusSourceAlpha
            return try? device.makeRenderPipelineState(descriptor: d)
        }
        func buffer(_ bytes: UnsafeRawBufferPointer) -> MTLBuffer? {
            bytes.baseAddress.flatMap { device.makeBuffer(bytes: $0, length: bytes.count, options: .storageModeShared) }
        }
        guard let ocean = pipeline("oceanVertex", "oceanFragment"), let land = pipeline("landVertex", "landFragment"),
              let sides = pipeline("sideVertex", "landFragment"), let arcs = pipeline("arcVertex", "arcFragment"),
              let spots = pipeline("spotVertex", "spotFragment") else { return nil }
        let (corners, cornerCount) = mesh.withCorners { (buffer($0), $1) }
        let (outlines, outlineCount) = mesh.withSides { (buffer($0), $1) }
        guard let corners, let outlines else { return nil }
        self.device = device; self.queue = queue
        self.ocean = ocean; self.land = land; self.sides = sides; self.arcs = arcs; self.spots = spots
        self.corners = corners; self.cornerCount = cornerCount
        self.outlines = outlines; self.outlineCount = outlineCount
        codes = mesh.codes
        self.mesh = mesh
        load(scene, palette: palette)
    }

    private func uniforms(_ camera: GlobeCamera, size: CGSize, scale: Double, time: Double, palette: GlobePalette) -> GlobeUniforms {
        let lon = camera.longitude * .pi / 180, lat = camera.latitude * .pi / 180
        func axis(_ x: Double, _ y: Double, _ z: Double) -> SIMD4<Float> { SIMD4(Float(x), Float(y), Float(z), 0) }
        return GlobeUniforms(
            right: axis(-sin(lon), cos(lon), 0), up: axis(-sin(lat) * cos(lon), -sin(lat) * sin(lon), cos(lat)),
            forward: axis(cos(lat) * cos(lon), cos(lat) * sin(lon), sin(lat)),
            view: SIMD4(Float(size.width * scale), Float(size.height * scale), Float(size.width * scale / 2), Float(size.height * scale / 2)),
            shape: SIMD4(Float(camera.radius(in: size) * scale), Float(camera.flatness), Float(camera.flatScale(in: size) * scale), Float(scale)),
            middle: SIMD4(Float(camera.longitude), Float(camera.latitude), Float(time), palette.casing),
            ocean: palette.ocean, deep: palette.deep, glow: palette.glow, grid: palette.grid, line: palette.line)
    }

    private func buffer<T>(_ values: [T]) -> MTLBuffer? {
        values.isEmpty ? nil : values.withUnsafeBytes { device.makeBuffer(bytes: $0.baseAddress!, length: $0.count, options: .storageModeShared) }
    }

    func load(_ new: GlobeScene, palette newPalette: GlobePalette) {
        guard landColors == nil || new != scene || newPalette != palette else { return }
        scene = new
        palette = newPalette
        landColors = buffer(codes.map { new.fills[$0]?.color ?? newPalette.land })
        outlineColors = buffer(codes.map { code in new.fills[code]?.outline.map { SIMD4<Float>($0, 1.8) } ?? SIMD4<Float>(0, 0, 0, 0) })
        beams = buffer(new.arcs.map {
            ArcInstance(ends: SIMD4(Float($0.from.longitude), Float($0.from.latitude), Float($0.to.longitude), Float($0.to.latitude)),
                        color: $0.color, style: SIMD4($0.width, $0.traffic ?? 0, $0.isDashed ? 1 : 0, 1))
        })
        dots = buffer(new.spots.enumerated().map { number, spot in
            SpotInstance(at: SIMD4(Float(spot.at.longitude), Float(spot.at.latitude), spot.radius, spot.pulses ? Float(number % 7) / 7 + 0.01 : 0),
                         color: spot.color, ring: newPalette.ring)
        })
    }

    private func encode(camera: GlobeCamera, size: CGSize, scale: Double, time: Double, into encoder: MTLRenderCommandEncoder) {
        var u = uniforms(camera, size: size, scale: scale, time: time, palette: palette)
        let length = MemoryLayout<GlobeUniforms>.stride
        encoder.setRenderPipelineState(ocean)
        encoder.setFragmentBytes(&u, length: length, index: 0)
        encoder.drawPrimitives(type: .triangle, vertexStart: 0, vertexCount: 3)
        encoder.setVertexBytes(&u, length: length, index: 1)

        encoder.setRenderPipelineState(land)
        encoder.setVertexBuffer(corners, offset: 0, index: 0)
        encoder.setVertexBuffer(landColors, offset: 0, index: 2)
        encoder.drawPrimitives(type: .triangle, vertexStart: 0, vertexCount: cornerCount)

        encoder.setRenderPipelineState(sides)
        encoder.setVertexBuffer(outlines, offset: 0, index: 0)
        encoder.setVertexBuffer(outlineColors, offset: 0, index: 2)
        encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4, instanceCount: outlineCount)

        if let beams {
            encoder.setRenderPipelineState(arcs)
            encoder.setVertexBuffer(beams, offset: 0, index: 0)
            encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 130, instanceCount: scene.arcs.count)
        }
        if let dots {
            encoder.setRenderPipelineState(spots)
            encoder.setVertexBuffer(dots, offset: 0, index: 0)
            encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4, instanceCount: scene.spots.count)
        }
    }

    private func fineTexture(width: Int, height: Int) -> MTLTexture? {
        if let drawn, drawn.width == width, drawn.height == height { return drawn }
        let fine = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: Self.pixelFormat, width: width, height: height, mipmapped: false)
        fine.textureType = .type2DMultisample
        fine.sampleCount = Self.samples
        fine.usage = .renderTarget
        fine.storageMode = device.supportsFamily(.apple1) ? .memoryless : .private
        drawn = device.makeTexture(descriptor: fine)
        return drawn
    }

    @discardableResult
    func draw(into target: MTLTexture, showing drawable: MTLDrawable? = nil, camera: GlobeCamera, size: CGSize, time: Double) -> MTLCommandBuffer? {
        guard size.width > 0, let fine = fineTexture(width: target.width, height: target.height), let commands = queue.makeCommandBuffer() else { return nil }
        let pass = MTLRenderPassDescriptor()
        pass.colorAttachments[0].texture = fine
        pass.colorAttachments[0].resolveTexture = target
        pass.colorAttachments[0].loadAction = .clear
        pass.colorAttachments[0].storeAction = .multisampleResolve
        pass.colorAttachments[0].clearColor = MTLClearColor(red: 0, green: 0, blue: 0, alpha: 0)
        guard let encoder = commands.makeRenderCommandEncoder(descriptor: pass) else { return nil }
        encode(camera: camera, size: size, scale: Double(target.width) / size.width, time: time, into: encoder)
        encoder.endEncoding()
        if let drawable { commands.present(drawable) }
        commands.commit()
        return commands
    }

    func image(camera: GlobeCamera, size: CGSize, scale: Double = 2, time: Double = 0) -> CGImage? {
        let width = Int(size.width * scale), height = Int(size.height * scale)
        guard width > 0, height > 0 else { return nil }
        let plain = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: Self.pixelFormat, width: width, height: height, mipmapped: false)
        plain.usage = [.renderTarget, .shaderRead]
        plain.storageMode = .shared
        guard let target = device.makeTexture(descriptor: plain),
              let commands = draw(into: target, camera: camera, size: size, time: time) else { return nil }
        commands.waitUntilCompleted()
        var bytes = [UInt8](repeating: 0, count: width * height * 4)
        target.getBytes(&bytes, bytesPerRow: width * 4, from: MTLRegionMake2D(0, 0, width, height), mipmapLevel: 0)
        guard let provider = CGDataProvider(data: Data(bytes) as CFData), let space = CGColorSpace(name: CGColorSpace.sRGB) else { return nil }
        let info = CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue)
        return CGImage(width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: width * 4, space: space,
                       bitmapInfo: info, provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent)
    }
}
