import Testing
import Foundation
@testable import ENGFCore

struct EndpointIPCTests {
    private let wireshark = CaptureProcess(path: "/Applications/Wireshark.app/Contents/MacOS/Wireshark",
                                           signingID: "org.wireshark.Wireshark", teamID: "7Q6X8D6Q3Y", pid: 42, isNameProven: true)

    private func event(_ process: CaptureProcess) -> CaptureAccessEvent {
        CaptureAccessEvent(process: process, decision: .deny, reason: .unknownProgram, enforced: true,
                           at: Date(timeIntervalSince1970: 1_000))
    }

    @Test(arguments: [(UInt32(0), EndpointClientState.running), (1, .failed), (2, .failed), (3, .notEntitled),
                      (4, .needsFullDiskAccess), (5, .notPrivileged), (6, .tooManyClients), (99, .failed)])
    func newClientResultMapsToItsState(raw: UInt32, state: EndpointClientState) {
        #expect(EndpointClientState(newClientResult: raw) == state)
    }

    @Test func onlyStatesThatCanChangeWhileRunningAreRetried() {
        #expect(EndpointClientState.needsFullDiskAccess.isRetryable)
        #expect(EndpointClientState.tooManyClients.isRetryable)
        #expect(!EndpointClientState.notEntitled.isRetryable)
        #expect(!EndpointClientState.notPrivileged.isRetryable)
    }

    @Test func statusRoundTripsAndRejectsGarbage() throws {
        let data = try #require(EndpointIPC.encode(EndpointStatus(client: .needsFullDiskAccess)))
        #expect(EndpointIPC.decodeStatus(data)?.client == .needsFullDiskAccess)
        #expect(EndpointIPC.decodeStatus(Data()) == nil)
        #expect(EndpointIPC.decodeStatus(Data(#"{"client":"root"}"#.utf8)) == nil)
        var huge = Data(#"{"client":"running","pad":""#.utf8)
        huge.append(Data(repeating: 0x61, count: EndpointIPC.maximumMessageSize))
        huge.append(Data(#""}"#.utf8))
        #expect(EndpointIPC.decodeStatus(huge) == nil)
    }

    @Test func eventsRoundTrip() throws {
        let sent = [event(wireshark)]
        #expect(EndpointIPC.decodeEvents(try #require(EndpointIPC.encode(sent))) == sent)
    }

    @Test func eventBatchesThatDoNotValidateAreDropped() throws {
        let tooMany = (0...CaptureAccessEngine.queueCapacity).map { _ in event(wireshark) }
        #expect(EndpointIPC.decodeEvents(try #require(EndpointIPC.encode(tooMany))) == nil)
        var noPath = wireshark
        noPath.path = ""
        #expect(EndpointIPC.decodeEvents(try #require(EndpointIPC.encode([event(noPath)]))) == nil)
        var longPath = wireshark
        longPath.path = "/" + String(repeating: "a", count: EndpointIPC.maximumPathLength)
        #expect(EndpointIPC.decodeEvents(try #require(EndpointIPC.encode([event(longPath)]))) == nil)
        var longID = wireshark
        longID.signingID = String(repeating: "a", count: EndpointIPC.maximumIdentifierLength + 1)
        #expect(EndpointIPC.decodeEvents(try #require(EndpointIPC.encode([event(longID)]))) == nil)
        var negative = wireshark
        negative.pid = -1
        #expect(EndpointIPC.decodeEvents(try #require(EndpointIPC.encode([event(negative)]))) == nil)
        #expect(EndpointIPC.decodeEvents(Data("[{}]".utf8)) == nil)
    }

    @Test func largeBatchesAreSplitUnderTheMessageLimit() throws {
        let many = (0..<64).map { _ in event(wireshark) }
        let whole = try #require(EndpointIPC.encode(many))
        let limit = whole.count / 5
        let batches = EndpointIPC.batches(many, limit: limit)
        #expect(batches.count > 1 && batches.allSatisfy { $0.count <= limit })
        #expect(batches.compactMap(EndpointIPC.decodeEvents).flatMap { $0 } == many)
        #expect(EndpointIPC.batches([], limit: limit).isEmpty)
        #expect(EndpointIPC.batches([event(wireshark)], limit: 10).isEmpty)
    }

    @Test func applyResultsRoundTripAndSayWhyThePolicyStayed() throws {
        let policy = CaptureAccessConfig(mode: .enforce, ownBundleID: "io.example.app")
        for result in [EndpointApplyResult.accepted, .malformed, .notAuthorized, .notSaved] {
            let answer = EndpointApplyAnswer(result: result, policy: policy)
            #expect(EndpointIPC.decodeApplyAnswer(try #require(EndpointIPC.encode(answer))) == answer)
            #expect((result.reason == nil) == (result == .accepted))
        }
        #expect(EndpointIPC.decodeApplyAnswer(Data("true".utf8)) == nil)
        #expect(EndpointIPC.decodeApplyAnswer(Data(#""accepted""#.utf8)) == nil)
    }

    @Test func statusCarriesTheDropCountAndWhoHoldsTheConnection() throws {
        let status = EndpointStatus(client: .running, droppedEvents: 12, lostEvents: 4, connectedElsewhere: true)
        #expect(EndpointIPC.decodeStatus(try #require(EndpointIPC.encode(status))) == status)
        #expect(EndpointIPC.decodeStatus(Data(#"{"client":"running","droppedEvents":0}"#.utf8))?.lostEvents == 0)
        #expect(EndpointIPC.decodeStatus(Data(#"{"client":"running","droppedEvents":0,"lostEvents":-3}"#.utf8))?.lostEvents == 0)
        #expect(EndpointIPC.decodeStatus(Data(#"{"client":"running","droppedEvents":0}"#.utf8))?.connectedElsewhere == false)
    }

    @Test func aProgramIsKnownByTheIdentifierTheKernelHolds() throws {
        let program = Process()
        program.executableURL = URL(filePath: "/bin/sleep")
        program.arguments = ["30"]
        try program.run()
        defer { program.terminate() }
        #expect(EndpointIPC.isProgram("com.apple.sleep", pid: program.processIdentifier))
        #expect(!EndpointIPC.isProgram("com.apple.sleep.other", pid: program.processIdentifier))
        #expect(!EndpointIPC.isFilter(pid: program.processIdentifier) && !EndpointIPC.isFilter(pid: getpid()) && !EndpointIPC.isFilter(pid: -1))
    }

    @Test func peerRequirementNamesIdentifierAndTeam() {
        let requirement = EndpointIPC.peerRequirement(identifier: "io.example.app", teamID: "ABCDE12345")
        #expect(requirement.hasPrefix("anchor apple generic"))
        #expect(requirement.contains(#"identifier "io.example.app""#))
        #expect(requirement.contains(#"certificate leaf[subject.OU] = "ABCDE12345""#))
        #expect(EndpointIPC.authorizationFormLength == 32)
        #if !DEBUG
        #expect(requirement.contains("certificate leaf[field.1.2.840.113635.100.6.1.13] exists"))
        #endif
    }

    @Test func theEngineCutsReportedPathsAndCountsDrops() {
        let engine = CaptureAccessEngine(config: CaptureAccessConfig(mode: .monitor, ownBundleID: "io.example.app"))
        var long = wireshark
        long.path = "/" + String(repeating: "a", count: 5_000)
        _ = engine.decide(long)
        let drained = engine.drainEvents()
        #expect(drained.count == 1 && drained.first?.process.pathIsExact == false)
        #expect(EndpointIPC.decodeEvents(EndpointIPC.batches(drained).first ?? Data()) != nil)
        for index in 0...(CaptureAccessEngine.queueCapacity + 1) {
            var other = wireshark
            other.path = "/p\(index)"
            _ = engine.decide(other)
        }
        #expect(engine.droppedEvents > 0)
    }

    @Test func onlyAnExtensionBuiltWithTheSwitchOnIsOffered() {
        #expect(EndpointIPC.isEnabled(extensionInfo: ["ENGFEndpointEnabled": "YES"]))
        #expect(!EndpointIPC.isEnabled(extensionInfo: ["ENGFEndpointEnabled": "NO"]))
        #expect(!EndpointIPC.isEnabled(extensionInfo: ["ENGFEndpointEnabled": ""]))
        #expect(!EndpointIPC.isEnabled(extensionInfo: [:]))
        #expect(!EndpointIPC.isEnabled(extensionInfo: nil))
    }

    @Test func machServiceNameComesFromItsOwnKey() {
        #expect(EndpointIPC.machServiceName(extensionInfo: ["NSEndpointSecurityMachServiceName": "T.io.example.app.endpoint.v1"])
            == "T.io.example.app.endpoint.v1")
        #expect(EndpointIPC.machServiceName(extensionInfo: ["NSEndpointSecurityMachServiceName": ""]) == nil)
        #expect(EndpointIPC.machServiceName(extensionInfo: ["NetworkExtension": ["NEMachServiceName": "x"]]) == nil)
        #expect(EndpointIPC.machServiceName(extensionInfo: nil) == nil)
    }
}

struct CaptureAccessStateTests {
    @Test func clientStatesMapToWhatSettingsShows() {
        #expect(CaptureAccessState(client: .running) == .active)
        #expect(CaptureAccessState(client: .starting) == .connecting)
        #expect(!EndpointClientState.starting.isRetryable)
        #expect(CaptureAccessState(client: .needsFullDiskAccess) == .needsFullDiskAccess)
        for client in [EndpointClientState.notEntitled, .notPrivileged, .tooManyClients, .failed] {
            guard case .failed = CaptureAccessState(client: client) else { Issue.record("\(client) is not a failure"); continue }
        }
    }

    @Test func onlyActiveClaimsToBeActive() {
        let all: [CaptureAccessState] = [.off, .unavailable("x"), .installing, .needsApproval, .needsRestart, .connecting,
                                         .needsFullDiskAccess, .active, .removing, .policyRejected("x"), .failed("x")]
        #expect(all.filter(\.isActive) == [.active])
    }

    @Test func textsUseNoDashesOrBullets() {
        let all: [CaptureAccessState] = [.off, .installing, .needsApproval, .needsRestart, .connecting, .needsFullDiskAccess,
                                         .active, .removing, .policyRejected("the change was not approved by an administrator"),
                                         .leftInstalled(applying: true), .leftInstalled(applying: false), .connectedElsewhere] + [EndpointClientState.notEntitled, .notPrivileged, .tooManyClients, .failed].map(CaptureAccessState.init(client:))
        for state in all {
            #expect(!state.text.isEmpty)
            #expect(!state.text.contains(where: { "\u{2014}\u{2013}\u{00B7}\u{2022}".contains($0) }), "\(state.text)")
        }
    }

    @Test func changingTheModeOrRulesReachesTheExtension() {
        let base = AppSettings()
        var mode = base
        mode.captureAccessMode = .monitor
        #expect(SettingsEffects(from: base, to: mode).changesCaptureAccess)
        var rules = base
        rules.captureAccessRules = [CaptureAccessRule(path: "/x", allow: true)]
        #expect(SettingsEffects(from: base, to: rules).changesCaptureAccess)
        var other = base
        other.showLocations.toggle()
        #expect(!SettingsEffects(from: base, to: other).changesCaptureAccess)
    }
}
