import SwiftUI
import AppKit

public final class CountryFlagLibrary {
    public static let empty = CountryFlagLibrary(url: nil)

    struct Flag {
        let image: NSImage
        let isRectangular: Bool
    }

    private let source: URL?
    private lazy var pngByCode: [String: String] = Self.readTable(at: source)
    private var decoded: [String: Flag] = [:]

    public init(url: URL?) { source = url }

    public func image(for code: String) -> NSImage? { flag(for: code)?.image }

    func flag(for code: String) -> Flag? {
        guard let key = Self.key(for: code) else { return nil }
        if let known = decoded[key] { return known }
        guard let flag = pngByCode[key].flatMap(Self.decode) else { return nil }
        decoded[key] = flag
        return flag
    }

    nonisolated static func key(for code: String) -> String? {
        let letters = code.unicodeScalars
        let isTwoLetters = letters.count == 2 && letters.allSatisfy { $0.isASCII && $0.properties.isAlphabetic }
        return isTwoLetters ? code.lowercased() : nil
    }

    private static func decode(_ base64: String) -> Flag? {
        guard let png = Data(base64Encoded: base64), let bitmap = NSBitmapImageRep(data: png) else { return nil }
        let image = NSImage(size: NSSize(width: bitmap.pixelsWide, height: bitmap.pixelsHigh))
        image.addRepresentation(bitmap)
        let cornerAlpha = bitmap.colorAt(x: bitmap.pixelsWide - 1, y: bitmap.pixelsHigh - 1)?.alphaComponent ?? 1
        return Flag(image: image, isRectangular: cornerAlpha > 0.5)
    }

    private static func readTable(at url: URL?) -> [String: String] {
        struct Bundled: Decodable { let flags: [String: String] }
        guard let url, let json = try? Data(contentsOf: url), let file = try? JSONDecoder().decode(Bundled.self, from: json) else { return [:] }
        return file.flags
    }
}

struct CountryFlagImage: View {
    @Environment(AppModel.self) private var model
    let code: String
    var width: CGFloat = 20

    var body: some View {
        if let flag = model.countryFlags.flag(for: code) {
            let edge = RoundedRectangle(cornerRadius: flag.isRectangular ? max(2, 0.12 * width) : 0, style: .continuous)
            Image(nsImage: flag.image)
                .resizable()
                .interpolation(.high)
                .frame(width: width, height: 0.75 * width)
                .clipShape(edge)
                .overlay { edge.strokeBorder(.primary.opacity(flag.isRectangular ? 0.12 : 0), lineWidth: 0.5) }
                .accessibilityHidden(true)
        }
    }

    static func exists(_ code: String, in model: AppModel) -> Bool { model.countryFlags.flag(for: code) != nil }
}
