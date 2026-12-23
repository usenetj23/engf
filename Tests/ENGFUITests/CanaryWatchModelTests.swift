import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Canary watch model", .serialized) struct CanaryWatchModelTests {
    private func makeModel() throws -> (AppModel, URL) {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("engf-canary-watch-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        let model = AppModel(store: try Store(location: .memory))
        model.canaryHome = home
        return (model, home)
    }

    private func event(_ path: String, _ action: FileAction = .write) -> CanaryEvent {
        CanaryEvent(process: CaptureProcess(path: "/tmp/locker"), action: action, path: path, at: Date())
    }

    @Test func thePolicyCarriesTheCanariesOnlyWhileBothSwitchesAreOn() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        var sent: [CaptureAccessConfig?] = []
        model.onCaptureAccessChanged = { sent.append($0) }
        model.updateSettings(by: .user) { $0.canaryWatchEnabled = true }
        #expect(sent.allSatisfy { $0 == nil })
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true }
        let config = try #require(sent.last ?? nil)
        #expect(config.watchesCanaries && config.canaryPaths == model.canaryPaths && !config.canaryPaths.isEmpty)
        model.resetCanaries()
        #expect((sent.last ?? nil)?.canaryPaths == model.canaryPaths)
        model.updateSettings(by: .user) { $0.canaryWatchEnabled = false }
        #expect(sent.last! == nil)
    }

    @Test func aChangeSeenLiveIsOneCriticalFindingWithTheProgram() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true; $0.canaryWatchEnabled = true }
        let target = try #require(model.canaryPaths.first)
        model.receiveEndpointReports(EndpointReports(canaryChanges: [event(target, .rename), event(home.path + "/other.txt")]))
        let found = model.securityAlerts.filter { $0.kind == .canaryTampered }
        #expect(found.count == 1 && found.first?.severity == .critical && found.first?.appNames == ["locker"])
        #expect(found.first?.message.contains("locker renamed or moved canary file") == true)
        #expect(!model.canaryPaths.contains(target))
        try? FileManager.default.removeItem(atPath: target)
        model.pollTripwires(now: Date())
        model.refreshSecurityIntelligence(now: Date())
        #expect(model.securityAlerts.filter { $0.kind == .canaryTampered }.count == 1)
    }

    @Test func theKernelsNameForACanaryIsMatched() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true; $0.canaryWatchEnabled = true }
        let target = try #require(model.canaryPaths.first)
        let kernel = AppModel.kernelPath(target)
        #expect(kernel != target)
        model.receiveEndpointReports(EndpointReports(canaryChanges: [event(kernel, .link), event(kernel)]))
        let found = model.securityAlerts.filter { $0.kind == .canaryTampered }
        #expect(found.count == 1 && found.first?.entity == target && found.first?.message.contains("made a hard link to") == true)
    }

    @Test(arguments: [false, true]) func aDeleteEventOfACanaryStillInPlaceIsNoFinding(replaced: Bool) throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true; $0.canaryWatchEnabled = true }
        let target = try #require(model.canaryPaths.first)
        model.receiveEndpointReports(EndpointReports(canaryChanges: [event(target, .delete)]))
        #expect(model.securityAlerts.isEmpty && model.canaryPaths.contains(target))
        try FileManager.default.removeItem(atPath: target)
        if replaced { try Data("locked".utf8).write(to: URL(fileURLWithPath: target)) }
        model.receiveEndpointReports(EndpointReports(canaryChanges: [event(target, .delete)]))
        let found = model.securityAlerts.filter { $0.kind == .canaryTampered }
        #expect(found.count == 1 && found.first?.message.contains("locker deleted canary file") == true)
    }

    @Test func aDownloadByICloudIsNoFindingButAChangeIs() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true; $0.canaryWatchEnabled = true }
        let (first, second) = (try #require(model.canaryPaths.first), try #require(model.canaryPaths.last))
        let daemon = CaptureProcess(path: "/System/fileproviderd", signingID: "com.apple.fileproviderd", isPlatformBinary: true)
        let copycat = CaptureProcess(path: "/tmp/fileproviderd", signingID: "com.apple.fileproviderd")
        func write(_ path: String, _ process: CaptureProcess) -> CanaryEvent { CanaryEvent(process: process, action: .write, path: path, at: Date()) }
        model.receiveEndpointReports(EndpointReports(canaryChanges: [write(first, daemon), write(second, daemon)]))
        #expect(model.securityAlerts.isEmpty && model.canaryPaths.contains(first))
        model.receiveEndpointReports(EndpointReports(canaryChanges: [write(first, copycat)]))
        try Data("from another Mac".utf8).write(to: URL(fileURLWithPath: second))
        model.receiveEndpointReports(EndpointReports(canaryChanges: [write(second, daemon)]))
        #expect(Set(model.securityAlerts.filter { $0.kind == .canaryTampered }.map(\.entity)) == [first, second])
    }

    @Test func nothingIsReportedWithTheWatchOff() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true }
        let target = try #require(model.canaryPaths.first)
        model.receiveEndpointReports(EndpointReports(canaryChanges: [event(target)]))
        #expect(model.securityAlerts.isEmpty && model.canaryPaths.contains(target))
    }
}
