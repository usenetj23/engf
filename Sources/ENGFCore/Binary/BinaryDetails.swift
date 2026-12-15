import Foundation
import CryptoKit

public struct BinaryDetails: Sendable, Hashable {
    public var sha256: String
    public var size: Int
    public var architectures: [String]
    public var entropy: Double
    public var entropyOfWholeFile: Bool
    public var libraries: [String]

    public static let packedThreshold = 7.2
    public static let maximumSize = 256 * 1024 * 1024
    static let minimumEntropySample = 4096

    public var looksPackedOrEncrypted: Bool { entropy >= Self.packedThreshold }

    public enum Failure: Error, Sendable, Equatable { case unreadable, notAFile, tooLarge }

    public static func inspect(path: String) throws(Failure) -> BinaryDetails {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory) else { throw .unreadable }
        let file = isDirectory.boolValue ? Bundle(path: path)?.executablePath : path
        guard let file, let attributes = try? FileManager.default.attributesOfItem(atPath: file),
              attributes[.type] as? FileAttributeType == .typeRegular, let size = (attributes[.size] as? NSNumber)?.intValue
        else { throw .notAFile }
        guard size <= maximumSize else { throw .tooLarge }
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: file), options: []) else { throw .unreadable }
        return details(of: data)
    }

    public static func details(of data: Data) -> BinaryDetails {
        let slices = MachO.slices(in: data)
        let hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        var libraries: [String] = []
        for library in slices.flatMap(\.libraries) where !libraries.contains(library) { libraries.append(library) }
        let text = slices.lazy.compactMap(\.text).first { $0.count >= minimumEntropySample }
        let sample = text ?? 0..<data.count
        return BinaryDetails(sha256: hash, size: data.count, architectures: slices.map(\.architecture),
                             entropy: entropy(of: data, in: sample), entropyOfWholeFile: text == nil, libraries: libraries)
    }

    public static func entropy(of data: Data, in range: Range<Int>) -> Double {
        guard range.lowerBound >= 0, range.upperBound <= data.count, !range.isEmpty else { return 0 }
        var counts = [Int](repeating: 0, count: 256)
        let from = data.startIndex + range.lowerBound, to = data.startIndex + range.upperBound
        data[from..<to].withUnsafeBytes { buffer in for byte in buffer { counts[Int(byte)] += 1 } }
        let total = Double(range.count)
        return counts.reduce(0.0) { sum, count in
            count == 0 ? sum : sum - (Double(count) / total) * log2(Double(count) / total)
        }
    }
}
