import Foundation

public enum MachO {
    public struct Slice: Sendable, Hashable {
        public var architecture: String
        public var libraries: [String]
        public var text: Range<Int>?
    }

    static let maxCommands = 4096
    static let maxLibraries = 1024
    static let maxSlices = 16

    private enum Magic {
        static let fat: UInt32 = 0xCAFE_BABE
        static let fat64: UInt32 = 0xCAFE_BABF
        static let thin32: UInt32 = 0xFEED_FACE
        static let thin64: UInt32 = 0xFEED_FACF
    }

    private static let dylibCommands: Set<UInt32> = [0xC, 0x20, 0x8000_0018, 0x8000_001F, 0x8000_0023]
    private static let segment: UInt32 = 0x1
    private static let segment64: UInt32 = 0x19

    public static func slices(in data: Data) -> [Slice] {
        guard let magic = data.u32(at: 0, swapped: false) else { return [] }
        let fatMagic = data.u32(at: 0, swapped: true)
        if fatMagic == Magic.fat || fatMagic == Magic.fat64 { return fatSlices(in: data, is64: fatMagic == Magic.fat64) }
        guard let slice = thinSlice(in: data, at: 0, size: data.count, magic: magic, extent: data.count, base: 0) else { return [] }
        return [slice]
    }

    static let maxCommandBytes = 16 << 20

    public static func slices(size: Int, read: (Int, Int) -> Data?) -> [Slice] {
        guard size >= 4, let head = read(0, min(size, 8 + maxSlices * 32)), head.count >= 4 else { return [] }
        let fatMagic = head.u32(at: 0, swapped: true)
        guard fatMagic == Magic.fat || fatMagic == Magic.fat64 else {
            return slice(at: 0, size: size, read: read).map { [$0] } ?? []
        }
        let is64 = fatMagic == Magic.fat64
        guard let count = head.u32(at: 4, swapped: true) else { return [] }
        let entry = is64 ? 32 : 20
        var result: [Slice] = []
        for i in 0..<Int(min(count, UInt32(maxSlices))) {
            let base = 8 + i * entry
            guard let offset = is64 ? head.u64(at: base + 8, swapped: true) : head.u32(at: base + 8, swapped: true).map(UInt64.init),
                  let length = is64 ? head.u64(at: base + 16, swapped: true) : head.u32(at: base + 12, swapped: true).map(UInt64.init),
                  offset <= UInt64(size), length <= UInt64(size) - offset,
                  let found = slice(at: Int(offset), size: Int(length), read: read) else { continue }
            result.append(found)
        }
        return result
    }

    private static func slice(at offset: Int, size: Int, read: (Int, Int) -> Data?) -> Slice? {
        guard let header = read(offset, min(size, 32)), let magic = header.u32(at: 0, swapped: false) else { return nil }
        let swapped = magic == Magic.thin64.byteSwapped || magic == Magic.thin32.byteSwapped
        let headerSize = magic == Magic.thin64 || magic == Magic.thin64.byteSwapped ? 32 : 28
        guard let commandsSize = header.u32(at: 20, swapped: swapped) else { return nil }
        let wanted = min(size, headerSize + min(Int(commandsSize), maxCommandBytes))
        guard let commands = read(offset, wanted) else { return nil }
        return thinSlice(in: commands, at: 0, size: commands.count, magic: magic, extent: size, base: offset)
    }

    private static func fatSlices(in data: Data, is64: Bool) -> [Slice] {
        guard let count = data.u32(at: 4, swapped: true) else { return [] }
        let entry = is64 ? 32 : 20
        var result: [Slice] = []
        for i in 0..<Int(min(count, UInt32(maxSlices))) {
            let base = 8 + i * entry
            guard let offset = is64 ? data.u64(at: base + 8, swapped: true) : data.u32(at: base + 8, swapped: true).map(UInt64.init),
                  let size = is64 ? data.u64(at: base + 16, swapped: true) : data.u32(at: base + 12, swapped: true).map(UInt64.init),
                  offset <= UInt64(data.count), size <= UInt64(data.count) - offset,
                  let magic = data.u32(at: Int(offset), swapped: false),
                  let slice = thinSlice(in: data, at: Int(offset), size: Int(size), magic: magic,
                                        extent: Int(size), base: Int(offset)) else { continue }
            result.append(slice)
        }
        return result
    }

    private static func thinSlice(in data: Data, at start: Int, size: Int, magic: UInt32, extent: Int, base: Int) -> Slice? {
        let is64: Bool
        let swapped: Bool
        switch magic {
        case Magic.thin64: (is64, swapped) = (true, false)
        case Magic.thin32: (is64, swapped) = (false, false)
        case Magic.thin64.byteSwapped: (is64, swapped) = (true, true)
        case Magic.thin32.byteSwapped: (is64, swapped) = (false, true)
        default: return nil
        }
        guard let cpu = data.u32(at: start + 4, swapped: swapped), let sub = data.u32(at: start + 8, swapped: swapped),
              let commandCount = data.u32(at: start + 16, swapped: swapped),
              let commandsSize = data.u32(at: start + 20, swapped: swapped) else { return nil }
        let headerSize = is64 ? 32 : 28
        let end = start + size
        var cursor = start + headerSize
        guard cursor <= end else { return nil }
        let commandsEnd = min(end, cursor + Int(min(commandsSize, UInt32(Int32.max))))
        var libraries: [String] = []
        var text: Range<Int>?
        for _ in 0..<Int(min(commandCount, UInt32(maxCommands))) {
            guard let cmd = data.u32(at: cursor, swapped: swapped), let length = data.u32(at: cursor + 4, swapped: swapped),
                  length >= 8, cursor + Int(length) <= commandsEnd else { break }
            let next = cursor + Int(length)
            if dylibCommands.contains(cmd), libraries.count < maxLibraries,
               let name = data.cString(at: cursor, commandLength: Int(length), offsetField: cursor + 8, swapped: swapped) {
                libraries.append(name)
            } else if cmd == (is64 ? segment64 : segment), text == nil,
                      let found = textRange(in: data, command: cursor, length: Int(length), is64: is64, swapped: swapped,
                                            sliceStart: base, sliceEnd: base + extent) {
                text = found
            }
            cursor = next
        }
        return Slice(architecture: architectureName(cpu: cpu, subtype: sub), libraries: libraries, text: text)
    }

    private static func textRange(in data: Data, command: Int, length: Int, is64: Bool, swapped: Bool, sliceStart: Int, sliceEnd: Int) -> Range<Int>? {
        let minimum = is64 ? 72 : 56
        guard length >= minimum, let name = data.bytes(at: command + 8, count: 16), name.prefix(7).elementsEqual("__TEXT".utf8.map { $0 } + [0]) else { return nil }
        let offset: UInt64?, size: UInt64?
        if is64 {
            offset = data.u64(at: command + 40, swapped: swapped); size = data.u64(at: command + 48, swapped: swapped)
        } else {
            offset = data.u32(at: command + 32, swapped: swapped).map(UInt64.init); size = data.u32(at: command + 36, swapped: swapped).map(UInt64.init)
        }
        guard let offset, let size, size > 0, offset <= UInt64(sliceEnd - sliceStart), size <= UInt64(sliceEnd - sliceStart) - offset else { return nil }
        return (sliceStart + Int(offset))..<(sliceStart + Int(offset + size))
    }

    static func architectureName(cpu: UInt32, subtype: UInt32) -> String {
        switch cpu {
        case 0x0100_0007: "x86_64"
        case 7: "i386"
        case 0x0100_000C: subtype & 0xFF == 2 ? "arm64e" : "arm64"
        case 0x0200_000C: "arm64_32"
        case 12: "arm"
        case 18, 0x0100_0012: "ppc"
        default: "cpu \(cpu)"
        }
    }
}

extension Data {
    fileprivate func bytes(at offset: Int, count: Int) -> [UInt8]? {
        guard offset >= 0, count >= 0, offset <= self.count, count <= self.count - offset else { return nil }
        let from = startIndex + offset
        return Array(self[from..<(from + count)])
    }

    fileprivate func u32(at offset: Int, swapped: Bool) -> UInt32? {
        guard let b = bytes(at: offset, count: 4) else { return nil }
        let value = UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24
        return swapped ? value.byteSwapped : value
    }

    fileprivate func u64(at offset: Int, swapped: Bool) -> UInt64? {
        guard let low = u32(at: offset, swapped: false), let high = u32(at: offset + 4, swapped: false) else { return nil }
        let value = UInt64(low) | UInt64(high) << 32
        return swapped ? value.byteSwapped : value
    }

    fileprivate func cString(at command: Int, commandLength: Int, offsetField: Int, swapped: Bool) -> String? {
        guard let nameOffset = u32(at: offsetField, swapped: swapped), nameOffset >= 8, Int(nameOffset) < commandLength,
              let raw = bytes(at: command + Int(nameOffset), count: commandLength - Int(nameOffset)),
              let end = raw.firstIndex(of: 0), end > 0 else { return nil }
        return String(decoding: raw[..<end], as: UTF8.self)
    }
}
