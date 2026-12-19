import CryptoKit
import Darwin
import Foundation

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

    static let chunkBytes = 1 << 20

    public static func inspect(path: String) throws(Failure) -> BinaryDetails {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory) else { throw .unreadable }
        guard let file = isDirectory.boolValue ? Bundle(path: path)?.executablePath : path else { throw .notAFile }
        let descriptor = open(file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else { throw errno == ELOOP ? .notAFile : .unreadable }
        defer { close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw .notAFile }
        guard info.st_size <= maximumSize else { throw .tooLarge }
        return try details(descriptor: descriptor, size: Int(info.st_size))
    }

    static func details(descriptor: Int32, size: Int) throws(Failure) -> BinaryDetails {
        let slices = MachO.slices(size: size) { offset, count in read(descriptor, at: offset, count: count) }
        var libraries: [String] = []
        for library in slices.flatMap(\.libraries) where !libraries.contains(library) { libraries.append(library) }
        let text = slices.lazy.compactMap(\.text).first { $0.count >= minimumEntropySample }
        var hasher = SHA256(), counts = [Int](repeating: 0, count: 256), total = 0
        while true {
            guard let chunk = read(descriptor, at: total, count: chunkBytes) else { throw .unreadable }
            if chunk.isEmpty { break }
            guard total + chunk.count <= maximumSize else { throw .tooLarge }
            hasher.update(data: chunk)
            let sample = text ?? 0..<Int.max
            let from = max(sample.lowerBound, total), to = min(sample.upperBound, total + chunk.count)
            if from < to {
                chunk[(chunk.startIndex + from - total)..<(chunk.startIndex + to - total)].withUnsafeBytes { buffer in
                    for byte in buffer { counts[Int(byte)] += 1 }
                }
            }
            total += chunk.count
        }
        let sample = text ?? 0..<total
        let entropy = sample.upperBound <= total ? entropy(counts: counts, total: sample.count) : 0
        return BinaryDetails(sha256: hasher.finalize().map { String(format: "%02x", $0) }.joined(), size: total,
                             architectures: slices.map(\.architecture), entropy: entropy,
                             entropyOfWholeFile: text == nil, libraries: libraries)
    }

    private static func read(_ descriptor: Int32, at offset: Int, count: Int) -> Data? {
        guard offset >= 0, count > 0 else { return Data() }
        var buffer = Data(count: count)
        let got = buffer.withUnsafeMutableBytes { pread(descriptor, $0.baseAddress, count, off_t(offset)) }
        guard got >= 0 else { return nil }
        return buffer.prefix(got)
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
        return entropy(counts: counts, total: range.count)
    }

    static func entropy(counts: [Int], total count: Int) -> Double {
        guard count > 0 else { return 0 }
        let total = Double(count)
        return counts.reduce(0.0) { sum, count in
            count == 0 ? sum : sum - (Double(count) / total) * log2(Double(count) / total)
        }
    }
}
