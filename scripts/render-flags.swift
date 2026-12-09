import AppKit
import WebKit

let args = CommandLine.arguments
guard args.count == 4 else {
    FileHandle.standardError.write(Data("usage: render-flags.swift <svg folder> <out.json> <flag-icons version>\n".utf8))
    exit(2)
}
let svgFolder = URL(fileURLWithPath: args[1], isDirectory: true)
let output = URL(fileURLWithPath: args[2])
let version = args[3]

let width = 120, height = 90
let drawScale = 2

@MainActor
final class Renderer: NSObject, WKNavigationDelegate {
    let web: WKWebView
    let window: NSWindow
    private var loaded: CheckedContinuation<Void, Error>?

    override init() {
        let frame = NSRect(x: 0, y: 0, width: width * drawScale, height: height * drawScale)
        web = WKWebView(frame: frame)
        web.setValue(false, forKey: "drawsBackground")
        window = NSWindow(contentRect: frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentView = web
        super.init()
        web.navigationDelegate = self
    }

    func render(svg: Data) async throws -> Data {
        let w = width * drawScale, h = height * drawScale
        let html = """
        <html><head><style>html,body{margin:0;background:transparent}img{display:block;width:\(w)px;height:\(h)px}</style></head>
        <body><img src="data:image/svg+xml;base64,\(svg.base64EncodedString())"></body></html>
        """
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            loaded = c
            web.loadHTMLString(html, baseURL: nil)
        }
        let config = WKSnapshotConfiguration()
        config.rect = CGRect(x: 0, y: 0, width: w, height: h)
        config.afterScreenUpdates = true
        let snapshot = try await web.takeSnapshot(configuration: config)
        return try png(of: snapshot)
    }

    private func png(of image: NSImage) throws -> Data {
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: width, pixelsHigh: height, bitsPerSample: 8,
                                         samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                         bytesPerRow: 0, bitsPerPixel: 0) else { throw RenderError.bitmap }
        rep.size = NSSize(width: width, height: height)
        NSGraphicsContext.saveGraphicsState()
        defer { NSGraphicsContext.restoreGraphicsState() }
        guard let context = NSGraphicsContext(bitmapImageRep: rep) else { throw RenderError.bitmap }
        NSGraphicsContext.current = context
        context.imageInterpolation = .high
        image.draw(in: NSRect(x: 0, y: 0, width: width, height: height))
        context.flushGraphics()
        guard let data = rep.representation(using: .png, properties: [:]) else { throw RenderError.bitmap }
        return data
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        loaded?.resume(); loaded = nil
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        loaded?.resume(throwing: error); loaded = nil
    }

    enum RenderError: Error { case bitmap }
}

struct FlagFile: Encodable {
    var source: String
    var width: Int
    var height: Int
    var flags: [String: String]
}

let app = NSApplication.shared
app.setActivationPolicy(.prohibited)

Task { @MainActor in
    do {
        let svgs = try FileManager.default.contentsOfDirectory(at: svgFolder, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "svg" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        let renderer = Renderer()
        var flags: [String: String] = [:]
        for url in svgs {
            flags[url.deletingPathExtension().lastPathComponent] = try await renderer.render(svg: Data(contentsOf: url)).base64EncodedString()
        }
        let file = FlagFile(source: "flag-icons \(version) (MIT), https://github.com/lipis/flag-icons",
                            width: width, height: height, flags: flags)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try FileManager.default.createDirectory(at: output.deletingLastPathComponent(), withIntermediateDirectories: true)
        try encoder.encode(file).write(to: output, options: .atomic)
        print("Rendered \(flags.count) flags to \(output.path)")
        exit(0)
    } catch {
        FileHandle.standardError.write(Data("render-flags: \(error)\n".utf8))
        exit(1)
    }
}
app.run()
