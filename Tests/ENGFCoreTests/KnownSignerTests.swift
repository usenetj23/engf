import Darwin
import Foundation
import os
import Testing
@testable import ENGFCore

@Suite("Who signed code that is known by its hash") struct KnownSignerTests {
    private static let valid: UInt32 = 0x1

    @Test func aFileCountsOnlyForTheCodeItHolds() throws {
        let path = "/bin/sleep", hashes = AppIdentityResolver.codeHashes(executablePath: path)
        #expect(hashes.count == CodeSignature.slices(of: path).offsets.count && hashes.count > 1)
        for hash in hashes {
            let found = try #require(CodeSignature.onDisk(path, holding: hash))
            #expect(found.kind == .appleSystem && found.cdhash == hash && found.identifier == "com.apple.sleep")
        }
        let other = try #require(AppIdentityResolver.codeHash(executablePath: "/bin/ls"))
        #expect(CodeSignature.onDisk(path, holding: other) == nil && CodeSignature.onDisk("/no/such/file", holding: other) == nil)
        #expect(AppIdentityResolver(capacity: 16).unchecked(at: path, hash: other, status: Self.valid, claim: nil, category: nil).signing == CodeSigning(kind: .unsigned))
        #expect(AppIdentityResolver(capacity: 16).unchecked(at: path, hash: nil, status: Self.valid, claim: nil, category: nil).signing == CodeSigning(kind: .unsigned))
    }

    private static func app(_ hash: String, path: String = "/x/tool", bundle: String = "com.example.first", kind: CodeSigning.Kind = .developerID) -> AppIdentity {
        AppIdentity(name: "First", bundleID: bundle, path: path, signing: CodeSigning(kind: kind, signerName: "Acme", teamID: kind == .appleSystem ? nil : "TEAM", cdhash: hash, identifier: bundle))
    }

    private static func file(_ seen: [KnownCode.Seen]) throws -> Data { try JSONEncoder().encode(seen) }

    @Test func codeSeenBeforeIsTheSameProgram() throws {
        let process = try Process.run(URL(fileURLWithPath: "/bin/sleep"), arguments: ["50"]), pid = process.processIdentifier
        defer { process.terminate() }
        let token = try #require(RunningProcess.auditToken(pid: pid)), hash = try #require(CodeSignature.kernelHash(pid: pid))
        for see in [{ $0.identity(auditToken: token, fallbackName: "") }, { $0.identity(pid: pid, fallbackName: "") }, { $0.runningIdentity(pid: pid) }] as [(AppIdentityResolver) -> AppIdentity?] {
            let resolver = AppIdentityResolver(capacity: 16), isNew = OSAllocatedUnfairLock(initialState: 0)
            resolver.whenProgramIsNew { isNew.withLock { $0 += 1 } }
            let seen = try #require(see(resolver))
            _ = see(resolver)
            resolver.settle()
            #expect(seen.signing.kind == .appleSystem && seen.signing.cdhash == hash && isNew.withLock { $0 } == 1)
            #expect(try JSONDecoder().decode([KnownCode.Seen].self, from: #require(resolver.knownPrograms())) == [KnownCode.Seen(hash: hash, app: seen)])
            #expect(resolver.unchecked(at: "/bin/ls", hash: hash, status: Self.valid, claim: nil, category: nil).signing.kind == .unsigned)
            for status in [nil, 0] as [UInt32?] {
                let spoiled = resolver.unchecked(at: "/bin/sleep", hash: hash, status: status, claim: nil, category: nil).signing
                #expect(spoiled.kind == .unsigned && spoiled.cdhash == hash && spoiled.claimed?.identifier == "com.apple.sleep")
                #expect(CodeSigningFlags.isPlatformBinary(spoiled.claimed?.status ?? 0))
            }
            #expect(resolver.unchecked(at: "/bin/sleep", hash: hash, status: Self.valid, claim: nil, category: nil).signing.kind == .appleSystem)
        }
    }

    @Test(.timeLimit(.minutes(5))) func aProgramUpdatedWhileItRunsStaysTheSame() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-updated-\(UUID().uuidString)").resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let program = folder.appendingPathComponent("tool"), next = folder.appendingPathComponent("next")
        try PipeInPlaceOfProgramTests.waiting.get().write(to: program)
        try #require(chmod(program.path, 0o755) == 0)
        let process = try Process.run(program, arguments: []), pid = process.processIdentifier
        defer { process.terminate() }
        let token = try #require(RunningProcess.auditToken(pid: pid)), hash = try #require(CodeSignature.kernelHash(pid: pid))
        let path = try #require(AppIdentityResolver.executablePath(pid: pid)), first = Self.app(hash, path: path)
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: next)
        try #require(rename(next.path, program.path) == 0)
        func found(_ resolver: AppIdentityResolver) -> [AppIdentity] {
            [resolver.identity(auditToken: token, fallbackName: ""), resolver.identity(pid: pid, fallbackName: ""), resolver.runningIdentity(pid: pid)].compactMap(\.self).filter { !$0.path.isEmpty }
        }
        let resolver = AppIdentityResolver(capacity: 16)
        for app in found(resolver) {
            #expect(!app.signing.isVerified && app.signing.kind == .unsigned && app.signing.cdhash == hash)
            #expect(app.signing.isReplaced == nil)
        }
        resolver.restorePrograms(try Self.file([.init(hash: hash, app: first)]))
        for app in found(resolver) { #expect(app == first) }
        for wrong in [KnownCode.Seen(hash: hash, app: Self.app(hash, path: "/elsewhere")), .init(hash: "00", app: Self.app("00", path: path)),
                      .init(hash: hash, app: Self.app("00", path: path)), .init(hash: hash, app: Self.app(hash, path: path, kind: .adHoc))] {
            let resolver = AppIdentityResolver(capacity: 16)
            resolver.restorePrograms(try Self.file([wrong]))
            for app in found(resolver) { #expect(!app.signing.isVerified) }
        }
    }

    @Test func whatChangedMeanwhileIsNotRemembered() throws {
        let hash = try #require(CodeSignature.kernelHash(pid: getpid())), resolver = AppIdentityResolver(capacity: 16)
        let isNew = OSAllocatedUnfairLock(initialState: false)
        resolver.whenProgramIsNew { isNew.withLock { $0 = true } }
        #expect(resolver.settled(Self.app(hash, path: "/bin/ls"), pid: getpid(), token: nil, hash: hash).signing.isVerified)
        resolver.settle()
        #expect(resolver.unchecked(at: "/bin/ls", hash: hash, status: Self.valid, claim: nil, category: nil).signing.kind == .unsigned && !isNew.withLock { $0 })
    }

    @Test(.timeLimit(.minutes(5))) func savedProgramsReplaceEarlierAnswers() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-restored-\(UUID().uuidString)").resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let program = folder.appendingPathComponent("tool"), next = folder.appendingPathComponent("next")
        try PipeInPlaceOfProgramTests.waiting.get().write(to: program)
        try #require(chmod(program.path, 0o755) == 0)
        let process = try Process.run(program, arguments: []), pid = process.processIdentifier
        defer { process.terminate() }
        let token = try #require(RunningProcess.auditToken(pid: pid)), hash = try #require(CodeSignature.kernelHash(pid: pid))
        let path = try #require(AppIdentityResolver.executablePath(pid: pid)), first = Self.app(hash, path: path), resolver = AppIdentityResolver(capacity: 16)
        #expect(resolver.identity(auditToken: token, fallbackName: "").signing.kind == .adHoc)
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: next)
        try #require(rename(next.path, program.path) == 0)
        #expect(resolver.identity(auditToken: token, fallbackName: "").signing.kind == .adHoc)
        resolver.restorePrograms(try Self.file([.init(hash: hash, app: first)]))
        #expect(resolver.identity(auditToken: token, fallbackName: "") == first)
    }

    @Test func anUpdateNeedsACertificateBehindWhatRuns() {
        let file = Self.app("01").signing
        func isUpdate(_ category: UInt32?, team: String? = "TEAM", status: UInt32 = Self.valid) -> Bool {
            AppIdentityResolver.isUpdate(of: ClaimedSigner(identifier: "x", teamID: team, status: status), category: category, to: file)
        }
        #expect(isUpdate(6) && isUpdate(4) && !isUpdate(6, team: "OTHER") && !isUpdate(6, team: nil))
        for category in [nil, 0, 1, 7, 10] as [UInt32?] { #expect(!isUpdate(category)) }
    }

    @Test func copiesOfOneProgramAreKeptApart() {
        var known = KnownCode(limit: 64)
        for path in ["/a", "/b", "/a", "/b"] { known.keep(Self.app("00", path: path), for: "00") }
        #expect(["/a", "/b"].allSatisfy { known.app("00", at: $0)?.path == $0 } && known.counts.verified == 2)
        #expect(known.saved(running: ["00": ["/a", "/b"]]).flatMap { try? JSONDecoder().decode([KnownCode.Seen].self, from: $0) }?.map(\.app.path) == ["/a", "/b"])
        known.keep(Self.app("01"), for: "01")
        for number in 0..<200 { known.keep(Self.app("00", path: "/copy\(number)"), for: "00") }
        #expect(known.counts.verified == KnownCode.mostPlaces + 1 && known.app("01", at: "/x/tool") != nil && known.app("00", at: "/copy199") != nil && known.app("00", at: "/a") == nil)
        #expect(known.signer(of: "00")?.teamID == "TEAM")
    }

    @Test func thereItCountsForItsOwnRulesOnly() {
        var known = KnownCode(limit: 16)
        known.keep(Self.app("00"), for: "00")
        #expect(known.app("00", at: "/x/tool")?.bundleID == "com.example.first" && known.app("00", at: "/y/tool") == nil && known.app("01", at: "/x/tool") == nil)
        known.keep(Self.app("02", kind: .unsigned), for: "02")
        known.keep(Self.app("02"), for: "03")
        #expect(known.counts == (1, 0))
    }

    @Test func onlyRunningCodeIsKeptForTheNextStart() throws {
        var known = KnownCode(limit: 16)
        for hash in ["00", "01", "02"] { known.keep(Self.app(hash), for: hash) }
        let running: [String: Set<String>] = ["00": ["/x/tool", "/y/tool"], "01": ["/y/tool"]]
        let saved = try #require(known.saved(running: running))
        #expect(try JSONDecoder().decode([KnownCode.Seen].self, from: saved) == [.init(hash: "00", app: Self.app("00"))])
        let all = try Self.file(["00", "01", "02"].map { .init(hash: $0, app: Self.app($0)) })
        var next = KnownCode(limit: 16)
        next.restore(all, running: running)
        #expect(next.counts.verified == 1 && next.app("00", at: "/x/tool") == Self.app("00"))
        var since = KnownCode(limit: 16)
        since.keep(Self.app("00", bundle: "com.example.now"), for: "00")
        since.restore(all, running: running)
        #expect(since.app("00", at: "/x/tool")?.bundleID == "com.example.now")
        var empty = KnownCode(limit: 16)
        empty.restore(Data("[{}]".utf8), running: running)
        empty.restore(all + Data(repeating: 0x20, count: KnownCode.largestFile), running: running)
        #expect(empty.counts.verified == 0)
    }

    @Test func theSignerOfKnownCodeIsKept() {
        var known = KnownCode(limit: 16)
        known.keep(Self.app("00"), for: "00")
        known.keep(Self.app("02", kind: .appleSystem), for: "02")
        #expect(known.signer(of: "00") == ClaimedSigner(identifier: "com.example.first", teamID: "TEAM", status: Self.valid))
        #expect(CodeSigningFlags.isPlatformBinary(known.signer(of: "02")?.status ?? 0) && known.signer(of: "01") == nil)
        let claim = ClaimedSigner(identifier: "com.b", teamID: "OTHER", status: Self.valid), adHoc = ClaimedSigner(identifier: "x", teamID: nil, status: 0x2)
        known.keep(claim: claim, isSpoiled: false, for: "03")
        known.keep(claim: adHoc, isSpoiled: false, for: "04")
        known.keep(claim: claim, isSpoiled: true, for: "00")
        known.keep(claim: nil, isSpoiled: false, for: "00")
        #expect(known.signer(of: "03") == claim && known.signer(of: "04") == nil && known.signer(of: "00")?.teamID == "TEAM")
        #expect(known.isSpoiled("00") && !known.isSpoiled("03") && known.app("00", at: "/x/tool") != nil)
    }

    @Test func claimsPushOutNoProgramAndTheOldestGoFirst() {
        var known = KnownCode(limit: 16)
        for number in 0..<16 { known.keep(Self.app("v\(number)"), for: "v\(number)") }
        for number in 0..<100 { known.keep(claim: ClaimedSigner(identifier: "x", teamID: "T", status: Self.valid), isSpoiled: false, for: "c\(number)") }
        #expect(known.counts.verified == 16 && known.counts.claims <= 16 && known.signer(of: "c99") != nil && known.signer(of: "c0") == nil)
        known.keep(Self.app("v0"), for: "v0")
        known.keep(Self.app("v16"), for: "v16")
        #expect(known.signer(of: "v0") != nil && known.signer(of: "v1") == nil && known.signer(of: "v15") != nil && known.signer(of: "v16") != nil)
        #expect(known.counts.verified <= 16)
    }

    @Test func anUpdateIsToldFromASpoiledSignature() throws {
        let platform = ClaimedSigner(identifier: "x", teamID: nil, status: 0x4000001), team = ClaimedSigner(identifier: "x", teamID: "TEAM", status: Self.valid)
        let resolver = AppIdentityResolver(capacity: 16)
        func isReplaced(_ claim: ClaimedSigner?, of hash: String = "00", at path: String = "/bin/ls", status: UInt32? = Self.valid, category: UInt32? = 6) -> Bool {
            let app = resolver.unchecked(at: path, hash: hash, status: status, claim: claim, category: category)
            #expect(!app.signing.isVerified)
            return app.signing.isReplaced == true
        }
        #expect(isReplaced(platform))
        #expect(!isReplaced(team) && !isReplaced(nil) && !isReplaced(ClaimedSigner(identifier: "x", teamID: nil, status: Self.valid)))
        #expect(!isReplaced(platform, at: "/no/such/file"))
        #expect(!isReplaced(platform, status: 0) && !isReplaced(platform, status: nil))
        let own = try #require(CodeSignature.kernelHash(pid: getpid()))
        #expect(isReplaced(platform, of: own))
        var spoiled = AppIdentity(name: "x", path: "/bin/ls", signing: CodeSigning(kind: .unsigned, cdhash: own))
        spoiled.signing.claimed = platform
        _ = resolver.settled(spoiled, pid: getpid(), token: nil, hash: own)
        #expect(!isReplaced(platform, of: own))

        var signing = CodeSigning(kind: .unsigned, cdhash: "00")
        #expect(ProgramWarning.of(AppIdentity(name: "x", path: "/x", signing: signing), host: nil) == [.brokenSignature])
        signing.isReplaced = true
        #expect(ProgramWarning.of(AppIdentity(name: "x", path: "/x", signing: signing), host: nil) == [.replacedWhileRunning])
    }
}
