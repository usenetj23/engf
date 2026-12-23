import Foundation
import Testing
@testable import ENGFCore

@Suite("Which program started which") struct ProcessLineageTests {
    private let tree = ProcessTree(), book = ProcessBook()
    private let agent = StartedProgram(path: "/opt/agent", signingID: "agent", teamID: "ABCDE12345", codeHash: "aa")
    private let shell = StartedProgram(path: "/bin/zsh", signingID: "com.apple.zsh", isPlatformBinary: true, codeHash: "bb")
    private let curl = StartedProgram(path: "/usr/bin/curl", signingID: "com.apple.curl", isPlatformBinary: true, codeHash: "cc")

    private func key(_ pid: Int32, _ start: Int64 = 1) -> ProcessKey { ProcessKey(pid: pid, seconds: start, microseconds: 0) }
    private func start(_ pid: Int32, _ program: StartedProgram, from parent: Int32, running: StartedProgram) -> ProcessNews {
        tree.forked(key(pid), from: key(parent), running: running)
        return tree.executed(key(pid), program)
    }

    @Test func nothingIsSaidWhileTheParentsLive() {
        #expect(start(11, shell, from: 10, running: agent).isEmpty)
        #expect(start(12, curl, from: 11, running: shell).isEmpty)
        #expect(tree.snapshot().isEmpty && tree.exited(key(12)).isEmpty)
    }

    @Test func anOrphanKeepsEverythingItCameFrom() {
        _ = start(11, shell, from: 10, running: agent)
        _ = start(12, curl, from: 11, running: shell)
        let news = tree.exited(key(11))
        #expect(news.origins == [.init(process: key(12), programs: [shell, agent])])
        #expect(tree.exited(key(10)).isEmpty)
        #expect(tree.snapshot() == news.origins)
        #expect(tree.exited(key(12)).ended == [key(12)])
        #expect(tree.count == 0)
    }

    @Test func aProgramReplacedByAnotherIsRemembered() {
        _ = start(11, shell, from: 10, running: agent)
        #expect(tree.executed(key(11), curl).origins == [.init(process: key(11), programs: [shell])])
        let helper = StartedProgram(path: "/usr/libexec/xpcproxy", isPlatformBinary: true)
        tree.forked(key(20), from: key(1), running: helper)
        #expect(tree.executed(key(20), helper).isEmpty && tree.executed(key(20), agent).isEmpty)
    }

    @Test func whatRanBeforeIsLinkedInAnyOrder() {
        tree.forked(key(13), from: key(12), running: curl)
        tree.learned([.init(process: key(12), parent: key(11), program: curl), .init(process: key(11), parent: key(10), program: shell),
                      .init(process: key(10), parent: nil, program: agent)])
        #expect(tree.count == 4)
        #expect(tree.exited(key(12)).origins == [.init(process: key(13), programs: [curl, shell, agent])])
    }

    @Test func itStaysBoundedWhenExitsAreMissed() {
        for pid in 0..<Int32(ProcessTree.capacity + 500) { tree.forked(key(pid + 100), from: key(1), running: shell) }
        #expect(tree.count <= ProcessTree.capacity)
        var program = agent
        for step in 0..<40 { program.path = "/opt/\(step)"; _ = tree.executed(key(5000), program) }
        #expect(tree.snapshot().first?.programs.count == ProcessTree.maximumDepth)
    }

    @Test func theBookForgetsWhatEndedAndAnotherStartIsAnotherProcess() {
        let check: (StartedProgram) -> ResponsibleApp = \.unchecked
        book.apply(ProcessNews(origins: [.init(process: key(12), programs: [shell, agent])], follows: true))
        #expect(book.isFollowing && book.programs(before: key(12), check: check).map(\.path) == ["/bin/zsh", "/opt/agent"])
        #expect(book.programs(before: key(12, 2), check: check).isEmpty)
        book.apply(ProcessNews(ended: [key(12)]))
        book.linkEnded()
        #expect(book.programs(before: key(12), check: check).isEmpty && !book.isFollowing)
    }

    @Test func aTeamFromAnEventIsNotBelievedWithoutTheFile() {
        #expect(agent.unchecked.signing.kind == .adHoc && agent.unchecked.signing.teamID == nil)
        #expect(shell.unchecked.signing.kind == .appleSystem)
    }

    @Test func aChangedSignatureConcernsTheProcessAndASecretAllItStarts() {
        let now = Date()
        let changed = SuspectProcess(process: key(10), reason: .signatureInvalid, at: now, program: "/opt/agent")
        book.apply(ProcessNews(suspects: [changed]))
        #expect(book.suspicion(of: [key(10)], host: "a.com", at: now) == changed)
        #expect(book.suspicion(of: [key(11), key(10)], host: "a.com", at: now) == nil)
        book.acknowledge(changed.id, host: "a.com")
        #expect(book.suspicion(of: [key(10)], host: "b.com", at: now) == nil)
        book.apply(ProcessNews(suspects: [changed]))
        #expect(!book.hasSuspects)

        let read = SuspectProcess(process: key(10), reason: .readSecret, at: now, program: "/bin/cat", subject: "SSH keys")
        book.apply(ProcessNews(suspects: [read]))
        #expect(book.suspicion(of: [key(11), key(10)], host: "a.com", at: now) == read)
        book.acknowledge(read.id, host: "a.com")
        #expect(book.suspicion(of: [key(11), key(10)], host: "a.com", at: now) == nil)
        #expect(book.suspicion(of: [key(11), key(10)], host: "b.com", at: now) == read)
        book.apply(ProcessNews(suspects: [SuspectProcess(process: key(10), reason: .readSecret, at: now, program: "/bin/cat", subject: "SSH keys")]))
        #expect(book.suspicion(of: [key(11), key(10)], host: "a.com", at: now) == nil)
        let other = SuspectProcess(process: key(10), reason: .readSecret, at: now, program: "/bin/cat", subject: "Cookies")
        book.apply(ProcessNews(suspects: [other]))
        #expect(book.suspicion(of: [key(11), key(10)], host: "a.com", at: now) == other)
    }

    @Test func anAllowForWhatOneReaderReadDoesNotCoverTheShellsNextReader() {
        let now = Date()
        func read(by reader: Int32) -> SuspectProcess {
            SuspectProcess(process: key(10), reason: .readSecret, at: now, program: "/bin/cat", subject: "SSH keys", reader: key(reader))
        }
        let first = read(by: 20), again = read(by: 21)
        book.apply(ProcessNews(suspects: [first]))
        book.acknowledge(first.id, host: "a.com")
        #expect(book.suspicion(of: [key(10)], host: "a.com", at: now) == nil)
        book.apply(ProcessNews(suspects: [again]))
        #expect(book.suspicion(of: [key(10)], host: "a.com", at: now) == again)
        #expect(book.suspicion(of: [key(10)], host: "b.com", at: now.addingTimeInterval(SuspectProcess.secretWindow + 1)) == nil)
    }

    @Test func newsTravelsInPartsAndIsChecked() throws {
        let origins = (0..<450).map { ProcessNews.Origin(process: key($0 + 100), programs: [shell]) }
        let suspect = SuspectProcess(process: key(9), reason: .readSecret, at: Date(timeIntervalSince1970: 5), program: "/bin/cat")
        let parts = EndpointIPC.batches(ProcessNews(origins: origins, ended: [key(1)], suspects: [suspect], follows: true))
        let read = try parts.map { try #require(EndpointIPC.decodeProcesses($0)) }
        #expect(read.flatMap(\.origins) == origins && read.flatMap(\.ended) == [key(1)] && read.flatMap(\.suspects) == [suspect])
        #expect(read.first?.follows == true)
        let long = StartedProgram(path: "/" + String(repeating: "a", count: 5000))
        let bad = ProcessNews(origins: [.init(process: key(1), programs: [long])])
        #expect(EndpointIPC.decodeProcesses(try #require(EndpointIPC.encode(bad))) == nil && EndpointIPC.decodeProcesses(Data("{".utf8)) == nil)
    }

    @Test func theChainOfThisProcessIsReadFromTheKernel() throws {
        let line = AppIdentityResolver().line(of: getpid(), book: book, readsPrograms: true)
        #expect(line.processes.first == ProcessKey.read(pid: getpid())?.key)
        if line.processes.count > 1 { #expect(!line.programs.isEmpty) }
        #expect(AppIdentityResolver().line(of: -1, book: book, readsPrograms: true).processes.isEmpty)
    }

    @Test func theFilterFindsTheServiceOfTheSameBuild() {
        let filter = "TEAM." + FilterIPC.extensionBundleID + ".v212"
        #expect(EndpointIPC.machServiceName(besideFilter: filter) == "TEAM." + EndpointIPC.extensionBundleID + ".v212")
        #expect(EndpointIPC.machServiceName(besideFilter: "TEAM.other.v1") == nil)
        let both = EndpointIPC.peerRequirement(identifiers: ["a", "b"], teamID: "T")
        #expect(both.contains("and (identifier \"a\" or identifier \"b\") and certificate"))
        var requirement: SecRequirement?
        #expect(SecRequirementCreateWithString(both as CFString, [], &requirement) == errSecSuccess)
    }
}
