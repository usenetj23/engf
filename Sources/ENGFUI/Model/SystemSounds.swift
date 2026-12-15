import AppKit

enum SystemSounds {
    static let names: [String] = ((try? FileManager.default.contentsOfDirectory(atPath: "/System/Library/Sounds")) ?? [])
        .filter { $0.hasSuffix(".aiff") }.map { String($0.dropLast(".aiff".count)) }.sorted()

    static func play(_ name: String) { NSSound(named: name)?.play() }
}
