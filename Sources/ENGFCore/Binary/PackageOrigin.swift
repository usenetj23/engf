import ENGFRust
import Foundation

public struct PackageOrigin: Sendable, Hashable {
    public enum Manager: String, Sendable, Hashable { case homebrew = "Homebrew", macPorts = "MacPorts" }

    public var manager: Manager
    public var name: String
    public var version: String
    public var summary: String?
    public var homepage: URL?
    public var tap: String?
    public var installedAt: Date?

    public init(manager: Manager, name: String, version: String, summary: String? = nil, homepage: URL? = nil, tap: String? = nil,
                installedAt: Date? = nil) {
        (self.manager, self.name, self.version, self.summary, self.homepage, self.tap, self.installedAt) =
            (manager, name, version, summary, homepage, tap, installedAt)
    }

    public var title: String {
        switch manager {
        case .homebrew: tr("\(name) \(version), in Homebrew's folder")
        case .macPorts: tr("\(name) \(version), in MacPorts' registry")
        }
    }

    static let maximumReceiptBytes = 1 << 20
    static let maximumFormulaBytes = 512 << 10

    public static func read(path: String) -> PackageOrigin? {
        if let keg = Keg(path: path) { return homebrew(keg) }
        return MacPortsRegistry.package(forPath: path)
    }

    public static func earlierVersions(of path: String, among paths: [String]) -> [String] {
        let program = Array(path.utf8)
        let others: [UInt8] = paths.filter { !$0.utf8.contains(0) }.flatMap { path -> [UInt8] in Array(path.utf8) + [0] }
        return WireReader.texts(program.withUnsafeBufferPointer { path in
            others.withUnsafeBufferPointer { others in
                WireReader.filled { engf_homebrew_earlier(path.baseAddress, path.count, others.baseAddress, others.count, $0, $1) }
            }
        })
    }

    struct Keg: Equatable {
        var cellar, name, version, inner: String
        var folder: String { cellar + name + "/" + version }

        init(cellar: String, name: String, version: String, inner: String) {
            (self.cellar, self.name, self.version, self.inner) = (cellar, name, version, inner)
        }

        init?(path: String) {
            let bytes = Array(path.utf8)
            var reader = WireReader(bytes.withUnsafeBufferPointer { path in
                WireReader.filled { engf_homebrew_keg(path.baseAddress, path.count, $0, $1) }
            })
            guard let cellar = reader.text(), let name = reader.text(), let version = reader.text(), let inner = reader.text() else { return nil }
            (self.cellar, self.name, self.version, self.inner) = (cellar, name, version, inner)
        }
    }

    static func homebrew(_ keg: Keg) -> PackageOrigin {
        var origin = PackageOrigin(manager: .homebrew, name: keg.name, version: keg.version)
        if let receipt = contents(keg.folder + "/INSTALL_RECEIPT.json", limit: maximumReceiptBytes) {
            var reader = WireReader(filled(receipt, engf_homebrew_receipt))
            if let tap = reader.optionalText(), let isDated = reader.flag(), let seconds = reader.number(Int64.self) {
                origin.tap = tap
                origin.installedAt = isDated ? Date(timeIntervalSince1970: TimeInterval(seconds)) : nil
            }
        }
        if let formula = contents(keg.folder + "/.brew/" + keg.name + ".rb", limit: maximumFormulaBytes) {
            var reader = WireReader(filled(formula, engf_homebrew_formula))
            if let summary = reader.optionalText(), let homepage = reader.optionalText() {
                origin.summary = summary
                origin.homepage = homepage.flatMap(URL.init(string:))
            }
        }
        return origin
    }

    private static func filled(_ input: [UInt8], _ read: (UnsafePointer<UInt8>?, Int, UnsafeMutablePointer<UInt8>?, Int) -> Int) -> [UInt8] {
        input.withUnsafeBufferPointer { bytes in WireReader.filled { read(bytes.baseAddress, bytes.count, $0, $1) } }
    }

    static func contents(_ path: String, limit: Int) -> [UInt8]? {
        let descriptor = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else { return nil }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var status = stat()
        guard fstat(descriptor, &status) == 0, status.st_mode & S_IFMT == S_IFREG, status.st_size <= limit,
              let data = try? file.read(upToCount: limit) else { return nil }
        return Array(data)
    }
}
