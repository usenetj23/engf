import Foundation

public struct BinaryFuseFilter: Sendable {
    public static let maximumAttempts = 100
    private static let arity = 3

    public let seed: UInt64
    let segmentLength: Int
    let segmentLengthMask: Int
    let segmentCountLength: Int
    let fingerprints: [UInt8]

    public var byteCount: Int { fingerprints.count }
    public var keyCount: Int { _keyCount }
    private let _keyCount: Int

    public init?(keys: [UInt64], seed: UInt64 = 0x9E37_79B9_7F4A_7C15, attemptLimit: Int = BinaryFuseFilter.maximumAttempts) {
        let unique = Array(Set(keys)).sorted()
        guard !unique.isEmpty, attemptLimit > 0 else { return nil }
        let size = unique.count
        let geometry = Self.geometry(size: size)
        let capacity = geometry.arrayLength
        let length = geometry.segmentLength, countLength = geometry.segmentCount * geometry.segmentLength

        var attemptSeed = seed
        for _ in 0..<attemptLimit {
            attemptSeed = Self.mix(attemptSeed &+ 0x9E37_79B9_7F4A_7C15)
            if let built = Self.attempt(keys: unique, seed: attemptSeed, capacity: capacity, segmentLength: length, countLength: countLength) {
                self.seed = attemptSeed
                self.segmentLength = length
                self.segmentLengthMask = length - 1
                self.segmentCountLength = countLength
                self.fingerprints = built
                self._keyCount = size
                return
            }
        }
        return nil
    }

    public func mayContain(_ key: UInt64) -> Bool {
        let hash = Self.mix(key &+ seed)
        let (h0, h1, h2) = positions(hash)
        return UInt8(truncatingIfNeeded: hash ^ (hash >> 32)) == fingerprints[h0] ^ fingerprints[h1] ^ fingerprints[h2]
    }


    private static func attempt(keys: [UInt64], seed: UInt64, capacity: Int, segmentLength: Int, countLength: Int) -> [UInt8]? {
        let size = keys.count
        let mask = segmentLength - 1
        func position(_ hash: UInt64, _ index: Int) -> Int {
            var h = Int(truncatingIfNeeded: hash.multipliedFullWidth(by: UInt64(countLength)).high)
            if index >= 1 { h += segmentLength }
            if index == 1 { h ^= Int(truncatingIfNeeded: hash >> 18) & mask }
            if index == 2 { h += segmentLength; h ^= Int(truncatingIfNeeded: hash) & mask }
            return h
        }
        var counts = [UInt8](repeating: 0, count: capacity)
        var hashes = [UInt64](repeating: 0, count: capacity)
        let hashed = keys.map { mix($0 &+ seed) }
        for hash in hashed {
            for index in 0..<3 {
                let slot = position(hash, index)
                counts[slot] = counts[slot] &+ 4
                counts[slot] ^= UInt8(index)
                hashes[slot] ^= hash
                if counts[slot] >= 0x80 { return nil }
            }
        }
        var alone = [Int](repeating: 0, count: capacity)
        var aloneCount = 0
        for slot in 0..<capacity where counts[slot] >> 2 == 1 { alone[aloneCount] = slot; aloneCount += 1 }
        var order = [UInt64](repeating: 0, count: size), found = [UInt8](repeating: 0, count: size)
        var stack = 0
        while aloneCount > 0 {
            aloneCount -= 1
            let slot = alone[aloneCount]
            guard counts[slot] >> 2 == 1 else { continue }
            let hash = hashes[slot], which = Int(counts[slot] & 3)
            found[stack] = UInt8(which); order[stack] = hash; stack += 1
            for step in 1...2 {
                let other = (which + step) % 3
                let slot2 = position(hash, other)
                alone[aloneCount] = slot2
                if counts[slot2] >> 2 == 2 { aloneCount += 1 }
                counts[slot2] = counts[slot2] &- 4
                counts[slot2] ^= UInt8(other)
                hashes[slot2] ^= hash
            }
        }
        guard stack == size else { return nil }
        var table = [UInt8](repeating: 0, count: capacity)
        for i in stride(from: size - 1, through: 0, by: -1) {
            let hash = order[i]
            let slots = [position(hash, 0), position(hash, 1), position(hash, 2)]
            let which = Int(found[i])
            let fingerprint = UInt8(truncatingIfNeeded: hash ^ (hash >> 32))
            table[slots[which]] = fingerprint ^ table[slots[(which + 1) % 3]] ^ table[slots[(which + 2) % 3]]
        }
        return table
    }

    static func geometry(size: Int) -> (segmentLength: Int, segmentCount: Int, arrayLength: Int) {
        let n = Double(max(size, 2))
        var shift = Int((log(n) / log(2.91) - 0.5).rounded(.down))
        shift = min(max(shift, 1), 18)
        let length = 1 << shift
        let factor = max(1.125, 0.875 + 0.25 * log(1_000_000.0) / log(n))
        let wanted = Int((n * factor).rounded())
        let initial = max((wanted + length - 1) / length - (arity - 1), 1)
        var count = ((initial + arity - 1) * length + length - 1) / length
        count = count <= arity - 1 ? 1 : count - (arity - 1)
        return (length, count, (count + arity - 1) * length)
    }

    @inline(__always) private func positions(_ hash: UInt64) -> (Int, Int, Int) {
        let h0 = Int(truncatingIfNeeded: hash.multipliedFullWidth(by: UInt64(segmentCountLength)).high)
        let h1 = (h0 + segmentLength) ^ (Int(truncatingIfNeeded: hash >> 18) & segmentLengthMask)
        let h2 = (h0 + 2 * segmentLength) ^ (Int(truncatingIfNeeded: hash) & segmentLengthMask)
        return (h0, h1, h2)
    }

    @inline(__always) static func mix(_ value: UInt64) -> UInt64 {
        var h = value
        h ^= h >> 33; h = h &* 0xFF51_AFD7_ED55_8CCD
        h ^= h >> 33; h = h &* 0xC4CE_B9FE_1A85_EC53
        h ^= h >> 33
        return h
    }


    public enum NameKind: UInt64, Sendable { case host = 0x686F_7374, domain = 0x646F_6D61 }

    @inline(__always) public static func key(_ kind: NameKind, _ bytes: UnsafeBufferPointer<UInt8>.SubSequence) -> UInt64 {
        var h: UInt64 = 0xCBF2_9CE4_8422_2325 ^ kind.rawValue
        for b in bytes { h = (h ^ UInt64(b)) &* 0x0000_0100_0000_01B3 }
        return h
    }

    public static func key(_ kind: NameKind, _ name: String) -> UInt64 {
        var copy = name
        return copy.withUTF8 { key(kind, $0[...]) }
    }
}
