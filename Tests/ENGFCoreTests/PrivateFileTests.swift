import Darwin
import Foundation
import Testing
@testable import ENGFCore

@Suite("Large files read from a clone")
struct PrivateFileTests {
    private func folder() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-clone-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    private func footprint() -> UInt64 {
        var info = task_vm_info_data_t(), count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
        }
        return result == KERN_SUCCESS ? info.phys_footprint : 0
    }

    @Test func aFileThatIsShortenedMeanwhileIsStillReadWhole() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("large"), size = PrivateFile.smallest + 12_345
        let written = Data((0..<size).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        try written.write(to: file)
        let data = try #require(PrivateFile.mappedClone(file, in: folder))
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == ["large"], "the clone has no name")
        #expect(truncate(file.path, 0) == 0)
        #expect(data == written)
        try FileManager.default.removeItem(at: file)
        #expect(data.suffix(100) == written.suffix(100))
    }

    @Test func whatCannotBeClonedIsReadIntoMemory() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let small = folder.appendingPathComponent("small"), large = folder.appendingPathComponent("large")
        try Data([1, 2, 3]).write(to: small)
        #expect(PrivateFile.mappedClone(small, in: folder) == nil)
        #expect(try PrivateFile.data(small) == Data([1, 2, 3]))
        let written = Data(repeating: 7, count: PrivateFile.smallest)
        try written.write(to: large)
        let nowhere = folder.appendingPathComponent("missing")
        #expect(PrivateFile.mappedClone(large, in: nowhere) == nil)
        #expect(try PrivateFile.data(large, in: nowhere) == written)
        #expect(PrivateFile.mappedClone(folder, in: folder) == nil, "a folder")
        #expect(throws: (any Error).self) { try PrivateFile.data(nowhere) }
    }

    @Test func aLockedFileLeavesNoCloneBehind() throws {
        let folder = try folder()
        let file = folder.appendingPathComponent("locked")
        defer { chflags(file.path, 0); try? FileManager.default.removeItem(at: folder) }
        try Data(repeating: 5, count: PrivateFile.smallest).write(to: file)
        #expect(chflags(file.path, UInt32(UF_IMMUTABLE)) == 0)
        #expect(try PrivateFile.data(file, in: folder).count == PrivateFile.smallest)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == ["locked"])
    }

    @Test func clonesLeftByACrashAreRemoved() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        for name in ["engf-A.clone", "engf-B.txt", "other.clone"] { try Data([1]).write(to: folder.appendingPathComponent(name)) }
        PrivateFile.removeLeftovers(in: folder)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).count == 3, "too new: another start may be using it")
        PrivateFile.removeLeftovers(in: folder, before: Date(timeIntervalSinceNow: 60))
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted() == ["engf-B.txt", "other.clone"])
    }

    @Test func theFileIsNotCountedAsMemory() async {
        await #expect(processExitsWith: .success) {
            let tests = PrivateFileTests(), folder = try tests.folder()
            defer { try? FileManager.default.removeItem(at: folder) }
            let file = folder.appendingPathComponent("huge"), size = 300 << 20
            try Data(repeating: 9, count: size).write(to: file)
            let before = tests.footprint()
            let data = try PrivateFile.data(file)
            var sum = 0
            for place in stride(from: 0, to: size, by: 4096) { sum &+= Int(data[place]) }
            let after = tests.footprint()
            #expect(before > 0 && sum == 9 * (size / 4096))
            #expect(after < before + UInt64(16 << 20), "\(before) \(after)")
        }
    }
}
