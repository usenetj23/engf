import Foundation


extension String {
    var canonical: String { utf8.allSatisfy { $0 < 0x80 } ? self : precomposedStringWithCanonicalMapping }

    func withCanonicalUTF8<R>(_ body: (UnsafeBufferPointer<UInt8>) -> R) -> R {
        var text = canonical
        return text.withUTF8(body)
    }

    init(copying capacity: Int, _ read: (UnsafeMutableBufferPointer<UInt8>) -> Int) {
        var length = 0
        let bytes = [UInt8](unsafeUninitializedCapacity: capacity) { buffer, count in
            buffer.initialize(repeating: 0)
            length = read(buffer)
            count = Swift.min(length, capacity)
        }
        if length > capacity { self.init(copying: length, read) } else { self.init(decoding: bytes, as: UTF8.self) }
    }
}
