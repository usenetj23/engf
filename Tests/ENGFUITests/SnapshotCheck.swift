import AppKit
import Testing
import Vision

enum SnapshotCheck {
    static let drawnDifference = 40
    static let leastDrawnShare = 0.001

    static func expectDrawn(_ picture: NSBitmapImageRep, size: CGSize, name: String, titleBar: CGFloat = 0) {
        #expect(picture.size == CGSize(width: size.width, height: size.height + titleBar),
                "\(name): drawn at \(picture.size), asked for \(size) and a title bar of \(titleBar)")
        let share = drawnShare(picture)
        #expect(share > leastDrawnShare, "\(name): blank, \(share) of the pixels differ from the background")
    }

    static func drawnShare(_ picture: NSBitmapImageRep) -> Double {
        guard picture.bitsPerSample == 8, picture.samplesPerPixel == 4, !picture.isPlanar, let data = picture.bitmapData else { return 0 }
        let step = 2, perRow = picture.bytesPerRow
        var pixels: [UInt32] = []
        pixels.reserveCapacity(picture.pixelsWide * picture.pixelsHigh / (step * step) + 1)
        for y in stride(from: 0, to: picture.pixelsHigh, by: step) {
            for x in stride(from: 0, to: picture.pixelsWide, by: step) {
                let at = y * perRow + x * 4
                pixels.append(UInt32(data[at]) << 16 | UInt32(data[at + 1]) << 8 | UInt32(data[at + 2]))
            }
        }
        var counts: [UInt32: Int] = [:]
        for pixel in pixels { counts[pixel, default: 0] += 1 }
        guard let background = counts.max(by: { $0.value < $1.value })?.key, !pixels.isEmpty else { return 0 }
        func channels(_ p: UInt32) -> (Int, Int, Int) { (Int(p >> 16 & 0xFF), Int(p >> 8 & 0xFF), Int(p & 0xFF)) }
        let (br, bg, bb) = channels(background)
        let drawn = pixels.count { pixel in
            let (r, g, b) = channels(pixel)
            return max(abs(r - br), abs(g - bg), abs(b - bb)) > drawnDifference
        }
        return Double(drawn) / Double(pixels.count)
    }

    static func recognizedText(_ picture: NSBitmapImageRep) -> [String] {
        guard let image = picture.cgImage else { return [] }
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.usesLanguageCorrection = false
        request.recognitionLanguages = ["en-US"]
        do {
            try VNImageRequestHandler(cgImage: image).perform([request])
        } catch {
            Issue.record("text recognition failed: \(error)")
            return []
        }
        return (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }
    }
}
