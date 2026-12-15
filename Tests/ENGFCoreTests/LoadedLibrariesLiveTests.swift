import AppKit
import Foundation
import Testing
@testable import ENGFCore

@Suite("Loaded libraries, live") struct LoadedLibrariesLiveTests {
    @Test func aRealApplicationOfTheUserIsReadableAndItsLibrariesAreSigned() throws {
        guard let finder = NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.finder").first else { return }
        let pid = finder.processIdentifier
        let identity = AppIdentityResolver().identity(pid: pid, fallbackName: "Finder")
        let start = Date()
        let found = try #require(LoadedLibraries.unsigned(inProcess: pid, running: identity))
        let seconds = Date().timeIntervalSince(start)
        #expect(found.isEmpty)
        #expect(seconds < 5)
    }

    @Test func aDylibWithoutADeveloperIsFound() throws {
        let folder = NSTemporaryDirectory() + "dylib-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try "public func probe() {}".write(toFile: folder + "/probe.swift", atomically: true, encoding: .utf8)
        let build = Process()
        build.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        build.arguments = ["swiftc", "-emit-library", "-o", folder + "/libprobe.dylib", folder + "/probe.swift"]
        build.standardError = FileHandle.nullDevice
        guard (try? build.run()) != nil else { return }
        build.waitUntilExit()
        guard build.terminationStatus == 0 else { return }
        let path = folder + "/libprobe.dylib"
        #expect(LoadedLibraries.isLibraryFile(at: path))
        let kind = AppIdentityResolver.codeSigning(for: URL(fileURLWithPath: path), fallback: URL(fileURLWithPath: path)).kind
        #expect(kind == .adHoc || kind == .unsigned)
        #expect(LoadedLibraries.unsignedLibraries(among: [path], kind: { _ in kind }) == [path])
    }
}
