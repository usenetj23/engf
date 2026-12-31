import Darwin
import Foundation
import os
import Testing
@testable import ENGFCore

@Suite("A pipe in place of a program") struct PipeInPlaceOfProgramTests {
    private func folder() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-programpipe-\(UUID().uuidString)").resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    static let waiting = Result { () throws -> Data in
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-waiting-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let source = folder.appendingPathComponent("waiting.c"), program = folder.appendingPathComponent("waiting")
        try Data("#include <unistd.h>\nint main(void) { sleep(50); return 0; }\n".utf8).write(to: source)
        let build = try Process.run(URL(fileURLWithPath: "/usr/bin/xcrun"), arguments: ["clang", "-o", program.path, source.path])
        build.waitUntilExit()
        try #require(build.terminationStatus == 0)
        return try Data(contentsOf: program)
    }

    private func putWaitingProgram(at url: URL) throws {
        try Self.waiting.get().write(to: url)
        try #require(chmod(url.path, 0o755) == 0)
    }

    @Test(.timeLimit(.minutes(5))) func aFileThatIsAPipeHasNoSignatureAndNoSlices() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let pipe = folder.appendingPathComponent("tool").path
        try #require(mkfifo(pipe, 0o600) == 0)
        #expect(CodeSignature.slices(of: pipe).offsets.isEmpty)
        #expect(CodeSignature.fileHash(pipe, slice: nil) == nil)
        #expect(AppIdentityResolver().identity(executablePath: pipe).signing.kind == .unsigned)
    }

    @Test(.timeLimit(.minutes(5))) func aRunningProgramWhoseFileBecameAPipeHoldsNothingUp() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let program = folder.appendingPathComponent("sleeper")
        try putWaitingProgram(at: program)
        let process = try Process.run(program, arguments: [])
        defer { process.terminate() }
        let token = try #require(RunningProcess.auditToken(pid: process.processIdentifier))
        #expect(AppIdentityResolver().identity(auditToken: token, fallbackName: "gone").name == "sleeper")
        try FileManager.default.removeItem(at: program)
        try #require(mkfifo(program.path, 0o600) == 0)
        let resolver = AppIdentityResolver()
        let path = AppIdentityResolver.executablePath(pid: process.processIdentifier)
        for found in [resolver.identity(auditToken: token, fallbackName: "gone"), resolver.runningIdentity(pid: process.processIdentifier)].compactMap(\.self) where !found.path.isEmpty {
            #expect(path == nil || found.path == path)
            #expect(found.name == "sleeper" && found.signing.kind == .unsigned)
            #expect(found.signing.cdhash == CodeSignature.kernelHash(pid: process.processIdentifier) && found.signing.cdhash != nil)
        }
    }

    @Test(.timeLimit(.minutes(5))) func anotherProgramsSignatureIsNotBorrowed() throws {
        let folder = try folder()
        defer { remove(folder) }
        let bundle = try bundle(in: folder, planted: nil, signs: true), program = bundle.appendingPathComponent("Contents/MacOS/x")
        let process = try Process.run(program, arguments: []), pid = process.processIdentifier
        defer { process.terminate() }
        let token = try #require(RunningProcess.auditToken(pid: pid))
        try FileManager.default.removeItem(at: program)
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: program)
        try #require(AppIdentityResolver().identity(executablePath: program.path).signing.kind == .appleSystem)
        for found in [AppIdentityResolver().identity(auditToken: token, fallbackName: "gone"), AppIdentityResolver().identity(pid: pid, fallbackName: "gone"),
                      AppIdentityResolver().runningIdentity(pid: pid)].compactMap(\.self) {
            #expect(!found.signing.isVerified && (found.path.isEmpty || found.signing.cdhash == CodeSignature.kernelHash(pid: pid)), "\(found.signing)")
        }
    }

    @Test(.timeLimit(.minutes(5))) func swappingFilesBorrowsNothing() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let program = folder.appendingPathComponent("sleeper"), own = try Self.waiting.get()
        let apples = try Data(contentsOf: URL(fileURLWithPath: "/bin/sleep")), hashes = AppIdentityResolver.codeHashes(executablePath: "/bin/sleep")
        try putWaitingProgram(at: program)
        let process = try Process.run(program, arguments: []), pid = process.processIdentifier
        defer { process.terminate() }
        let token = try #require(RunningProcess.auditToken(pid: pid)), next = folder.appendingPathComponent("next").path
        let isDone = OSAllocatedUnfairLock(initialState: false), hasEnded = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            var isApples = true
            while !isDone.withLock({ $0 }) {
                try? (isApples ? apples : own).write(to: URL(fileURLWithPath: next))
                rename(next, program.path)
                isApples.toggle()
            }
            hasEnded.signal()
        }
        let end = Date(timeIntervalSinceNow: 3)
        var rounds = 0, borrowed: [AppIdentity] = []
        while Date() < end {
            let resolver = AppIdentityResolver(capacity: 16)
            let found = [resolver.identity(auditToken: token, fallbackName: "gone"), resolver.identity(pid: pid, fallbackName: "gone"), resolver.runningIdentity(pid: pid)]
            borrowed += found.compactMap(\.self).filter(\.signing.isVerified)
            let file = resolver.identity(executablePath: program.path).signing
            if file.isVerified, !hashes.contains(file.cdhash ?? "") { borrowed.append(AppIdentity(name: "file", path: "", signing: file)) }
            rounds += 1
        }
        isDone.withLock { $0 = true }
        hasEnded.wait()
        #expect(rounds > 10 && borrowed.isEmpty, "\(borrowed.count) of \(rounds): \(borrowed.first.map { ($0.name, $0.signing) } as Any)")
    }

    @Test func theKernelSaysWhoSignedWhatRuns() throws {
        let process = try Process.run(URL(fileURLWithPath: "/bin/sleep"), arguments: ["50"]), pid = process.processIdentifier
        defer { process.terminate() }
        let token = try #require(RunningProcess.auditToken(pid: pid))
        for claimed in [CodeSignature.claimedSigner(pid: pid, token: nil), CodeSignature.claimedSigner(pid: pid, token: token)] {
            #expect(claimed?.identifier == "com.apple.sleep" && claimed?.teamID == nil && CodeSigningFlags.isPlatformBinary(claimed?.status ?? 0))
        }
        #expect(AppIdentityResolver().identity(auditToken: token, fallbackName: "").signing.claimed == nil)
    }

    private enum Planted: String, CaseIterable {
        case program = "Contents/MacOS/x", signature = "Contents/_CodeSignature/CodeSignature", entitlements = "Contents/_CodeSignature/CodeEntitlements"
        case entitlementsDER = "Contents/_CodeSignature/CodeEntitlementDER", requirements = "Contents/_CodeSignature/CodeRequirements-1"
        case directory = "Contents/_CodeSignature/CodeDirectory", topDirectory = "Contents/_CodeSignature/CodeTopDirectory", ticket = "Contents/CodeResources"

        var isForFiles: Bool { [.directory, .topDirectory, .ticket].contains(self) }
    }

    private func bundle(in folder: URL, planted: Planted?, signs: Bool = false) throws -> URL {
        let bundle = folder.appendingPathComponent("x-\(planted.map { "\($0)" } ?? "clean")"), binaries = bundle.appendingPathComponent("Contents/MacOS")
        try FileManager.default.createDirectory(at: binaries, withIntermediateDirectories: true)
        try putWaitingProgram(at: binaries.appendingPathComponent("x"))
        let info = ["CFBundleIdentifier": "com.example.pipe", "CFBundleExecutable": "x", "CFBundlePackageType": "APPL"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: bundle.appendingPathComponent("Contents/Info.plist"))
        if signs {
            let sign = try Process.run(URL(fileURLWithPath: "/usr/bin/codesign"), arguments: ["-f", "-s", "-", bundle.path])
            sign.waitUntilExit()
            try #require(sign.terminationStatus == 0)
        }
        if let planted { try plant(planted.rawValue, in: bundle) }
        return bundle
    }

    private func plant(_ name: String, in bundle: URL) throws {
        let pipe = bundle.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: pipe.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? FileManager.default.removeItem(at: pipe)
        try #require(mkfifo(pipe.path, 0o755) == 0)
    }

    private func remove(_ folder: URL) {
        let files = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: nil)?.compactMap { $0 as? URL } ?? []
        var info = stat()
        let pipes = files.filter { lstat($0.path, &info) == 0 && info.st_mode & S_IFMT == S_IFIFO }.map { open($0.path, O_RDWR | O_NONBLOCK) }
        try? FileManager.default.removeItem(at: folder)
        pipes.filter { $0 >= 0 }.forEach { close($0) }
    }

    private func within<T: Sendable>(_ seconds: Double = 10, _ work: @escaping @Sendable () -> T) async -> T? {
        await withCheckedContinuation { continuation in
            let once = Once(continuation)
            Thread.detachNewThread { once.give(work()) }
            DispatchQueue.global().asyncAfter(deadline: .now() + seconds) { once.give(nil) }
        }
    }

    private final class Once<T: Sendable>: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<T?, Never>?
        init(_ continuation: CheckedContinuation<T?, Never>) { self.continuation = continuation }
        func give(_ value: T?) { lock.withLock { () -> CheckedContinuation<T?, Never>? in defer { continuation = nil }; return continuation }?.resume(returning: value) }
    }

    @Test func aBundleThatHoldsAPipeHoldsNothingUp() async throws {
        let folder = try folder()
        defer { remove(folder) }
        for planted in Planted.allCases {
            let bundle = try bundle(in: folder, planted: planted), program = bundle.appendingPathComponent("Contents/MacOS/x").path
            #expect(await within { CodeSignature.canBeOpened(bundle.path) } == false, "\(planted)")
            let kind = await within { AppIdentityResolver().identity(executablePath: program).signing.kind }
            #expect(kind == .unsigned, "\(planted): \(String(describing: kind))")
            #expect(await within { AppIdentityResolver.codeHash(executablePath: program) } == .some(nil), "\(planted)")
        }
        let clean = try bundle(in: folder, planted: nil)
        for name in ["_CodeSignature/CodeResources", "_CodeSignature/CodeRequirements", "_CodeSignature/x", "MacOS/_CodeSignature/CodeSignature", "MacOS/CodeResources"] {
            try plant("Contents/" + name, in: clean)
        }
        #expect(await within { AppIdentityResolver.codeHash(executablePath: clean.path + "/Contents/MacOS/x") }??.isEmpty == false)
        #expect(CodeSignature.canBeOpened(clean.path) && CodeSignature.canBeOpened(clean.path + "/Contents/MacOS/x"))
        _ = Bundle(url: clean)?.executableURL
        try plant("Contents/MacOS/y", in: clean)
        let info = ["CFBundleIdentifier": "com.example.pipe", "CFBundleExecutable": "y"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: clean.appendingPathComponent("Contents/Info.plist"))
        #expect(await within { CodeSignature.canBeOpened(clean.path) } == false)
    }

    @Test func aFolderThatCannotBeListedHidesNothing() throws {
        let folder = try folder()
        defer { remove(folder) }
        let bundle = try bundle(in: folder, planted: .signature), signature = bundle.path + "/Contents/_CodeSignature"
        try #require(chmod(signature, 0o300) == 0)
        defer { chmod(signature, 0o700) }
        #expect(!CodeSignature.canBeOpened(bundle.path) && !CodeSignature.canBeOpened(bundle.path + "/Contents/MacOS/x"))
    }

    @Test func realProgramsAreStillRead() {
        for path in ["/usr/bin/true", "/bin/zsh", "/System/Applications/Calculator.app", "/no/such/program"] {
            #expect(CodeSignature.canBeOpened(path), "\(path)")
        }
        #expect(AppIdentityResolver().identity(executablePath: "/System/Applications/Calculator.app/Contents/MacOS/Calculator").signing.kind == .appleSystem)
    }

    @Test func aRunningProgramThatPlantsAPipeKeepsItsPath() async throws {
        let folder = try folder()
        defer { remove(folder) }
        for planted in Planted.allCases where planted != .program {
            let bundle = try bundle(in: folder, planted: nil, signs: true)
            defer { remove(bundle) }
            let program = bundle.appendingPathComponent("Contents/MacOS/x")
            let process = try Process.run(program, arguments: []), pid = process.processIdentifier
            defer { process.terminate() }
            let token = try #require(RunningProcess.auditToken(pid: pid))
            try plant(planted.rawValue, in: bundle)
            let found = await within { AppIdentityResolver().identity(auditToken: token, fallbackName: "gone") }
            #expect(found?.path == AppIdentityResolver.executablePath(pid: pid) && found?.signing.isVerified == false && found?.signing.cdhash != nil && found?.signing.cdhash == CodeSignature.kernelHash(pid: pid), "\(planted): \(String(describing: found))")
            #expect(CodeSignature.canBeOpened(program.path, isRunning: true) == planted.isForFiles)
            #expect(await within { AppIdentityResolver().runningIdentity(pid: pid) } == found)
        }
    }
}
