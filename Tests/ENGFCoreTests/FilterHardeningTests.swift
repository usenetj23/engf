import Foundation
import Testing
@testable import ENGFCore

@Suite("Host attribution") struct HostAttributionTests {
    static let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    @Test func aNameTheSystemResolvedToThisAddressIsUsedAlone() {
        var names = HostNameCache()
        names.record(name: "api.example.com", addresses: ["203.0.113.5", "203.0.113.6"], at: Self.t0)
        let a = HostAttribution.resolve(claimed: "API.example.com.", address: "203.0.113.6", names: names, scope: "app", at: Self.t0)
        #expect(a == HostAttribution(primary: "api.example.com"))
    }

    @Test func aClaimTheSystemContradictsIsAlsoJudgedByTheAddress() {
        var names = HostNameCache()
        names.record(name: "api.example.com", addresses: ["198.51.100.1"], at: Self.t0)
        let a = HostAttribution.resolve(claimed: "api.example.com", address: "203.0.113.9", names: names, scope: "app", at: Self.t0)
        #expect(a.primary == "api.example.com")
        #expect(a.alternative == .some(nil))
    }

    @Test func aMadeUpNameIsAlsoJudgedByTheSystemsNameForTheAddress() {
        var names = HostNameCache()
        names.record(name: "tracker.example", addresses: ["203.0.113.7"], at: Self.t0)
        let a = HostAttribution.resolve(claimed: "innocent.example", address: "203.0.113.7", names: names, scope: "app", at: Self.t0)
        #expect(a.primary == "innocent.example" && a.alternative == .some("tracker.example"))

        let deny = Fx.rule(.deny, server: .host("tracker.example"))
        let engine = Fx.engine([deny], mode: .silentAllow)
        let claimed = engine.evaluate(Fx.req(host: a.primary, ip: "203.0.113.7"))
        let evidence = engine.evaluate(Fx.req(host: a.alternative ?? nil, ip: "203.0.113.7"))
        #expect(claimed.action == .allow && evidence.action == .deny)
        #expect(max(claimed.action.strictness, evidence.action.strictness) == RuleAction.deny.strictness)
    }

    @Test func aClaimNothingContradictsIsUsedAsIs() {
        let a = HostAttribution.resolve(claimed: "api.example.com", address: "203.0.113.9", names: HostNameCache(), scope: "app", at: Self.t0)
        #expect(a == HostAttribution(primary: "api.example.com"))
    }

    @Test func anAppsOwnAnswersYieldToTheSystemsButAreNotJudgedByRotation() {
        var names = HostNameCache()
        names.record(name: "cdn.example", addresses: ["198.51.100.1"], at: Self.t0)
        names.record(name: "cdn.example", addresses: ["198.51.100.2"], at: Self.t0, scope: "browser")
        #expect(HostAttribution.resolve(claimed: nil, address: "198.51.100.2", names: names, scope: "browser", at: Self.t0)
                == HostAttribution(primary: "cdn.example"))
        names.record(name: "bank.example", addresses: ["203.0.113.50"], at: Self.t0)
        names.record(name: "allowed.example", addresses: ["203.0.113.50"], at: Self.t0.addingTimeInterval(1), scope: "tool")
        let a = HostAttribution.resolve(claimed: nil, address: "203.0.113.50", names: names, scope: "tool", at: Self.t0.addingTimeInterval(2))
        #expect(a.primary == "allowed.example" && a.alternative == .some("bank.example"))
        #expect(HostAttribution.resolve(claimed: nil, address: "192.0.2.1", names: names, scope: "tool", at: Self.t0) == HostAttribution(primary: nil))
    }

    @Test func addressesOfANameAccumulateAndExpire() {
        var names = HostNameCache(capacity: 16, lifetime: 100)
        names.record(name: "rr.example", addresses: ["203.0.113.1"], at: Self.t0)
        names.record(name: "rr.example", addresses: ["203.0.113.2"], at: Self.t0.addingTimeInterval(50))
        #expect(names.addresses(of: "rr.example", at: Self.t0.addingTimeInterval(60)) == ["203.0.113.1", "203.0.113.2"])
        #expect(names.addresses(of: "rr.example", at: Self.t0.addingTimeInterval(120)) == ["203.0.113.2"])
        #expect(names.addresses(of: "rr.example", at: Self.t0, scope: "app").isEmpty)
        for i in 0..<100 { names.record(name: "h\(i).example", addresses: ["198.51.100.\(i)"], at: Self.t0.addingTimeInterval(200 + Double(i))) }
        #expect(names.addresses(of: "h99.example", at: Self.t0.addingTimeInterval(300)) == ["198.51.100.99"])
    }
}

@Suite("Compiled engine cache") struct CompiledEngineCacheTests {
    @Test func theLocalNetworkSettingIsPartOfTheFingerprint() {
        var config = FilterConfiguration(rules: [], groups: [Fx.group], allowIncomingFromLocalNetwork: true)
        let before = config.fingerprint
        config.allowIncomingFromLocalNetwork = false
        #expect(config.fingerprint != before)

        let evaluator = CachedRuleEvaluator()
        let incoming = ConnectionRequest(app: Fx.node, host: nil, ip: "192.168.1.20", port: 8080, direction: .incoming)
        var profile = Fx.profileAll
        profile.incomingDefault = .deny
        var on = FilterConfiguration(groups: [Fx.group], profile: profile, allowIncomingFromLocalNetwork: true)
        #expect(evaluator.evaluate(incoming, configuration: on, now: Fx.t0).action == .allow)
        on.allowIncomingFromLocalNetwork = false
        #expect(evaluator.evaluate(incoming, configuration: on, now: Fx.t0).action == .deny)
    }

    @Test func matchStatisticsDoNotChangeTheFingerprint() {
        var rule = Fx.rule(.allow, server: .domain("example.com"))
        let config = FilterConfiguration(rules: [rule], groups: [Fx.group])
        rule.matchCount = 40; rule.lastMatchedAt = Fx.t0
        #expect(FilterConfiguration(rules: [rule], groups: [Fx.group]).fingerprint == config.fingerprint)
        rule.action = .deny
        #expect(FilterConfiguration(rules: [rule], groups: [Fx.group]).fingerprint != config.fingerprint)
    }

    @Test func aReusedBlocklistIndexFollowsNewVersionsOfAList() {
        var list = Fx.blocklist(["ads.example"])
        let first = RuleEngine(FilterConfiguration(groups: [Fx.group], blocklists: [list], mode: .silentAllow))
        let rulesOnly = RuleEngine(FilterConfiguration(rules: [Fx.rule(.allow, server: .host("ok.example"))], groups: [Fx.group],
                                                       blocklists: [list], mode: .silentAllow), reusing: first)
        #expect(rulesOnly.evaluate(Fx.req(host: "ads.example", ip: nil)).action == .deny)
        list.entries = BlocklistEntries(["track.example"].compactMap(BlocklistEntry.init))
        list.updatedAt = list.updatedAt.addingTimeInterval(1)
        let reimported = RuleEngine(FilterConfiguration(groups: [Fx.group], blocklists: [list], mode: .silentAllow), reusing: rulesOnly)
        #expect(reimported.evaluate(Fx.req(host: "ads.example", ip: nil)).action == .allow)
        #expect(reimported.evaluate(Fx.req(host: "track.example", ip: nil)).action == .deny)
    }
}

@Suite("Blocklist shipping") struct BlocklistShippingTests {
    @Test func entriesTravelOnlyWhenTheExtensionLacksThem() throws {
        var shipping = BlocklistShipping()
        var list = Fx.blocklist(["ads.example", "*.track.example"])
        var config = FilterConfiguration(groups: [Fx.group], blocklists: [list])
        let first = shipping.update(for: config)
        #expect(first.contents.map(\.version) == [list.version] && first.configuration.blocklists[0].entries.isEmpty)

        config.rules = [Fx.rule(.deny, server: .host("x.example"))]
        #expect(shipping.update(for: config).contents.isEmpty)

        list.entries.append(BlocklistEntry("more.example")!)
        list.updatedAt = list.updatedAt.addingTimeInterval(5)
        config.blocklists = [list]
        #expect(shipping.update(for: config).contents.map(\.version.id) == [list.id])

        shipping.reset()
        #expect(shipping.update(for: config).contents.count == 1)
    }

    @Test func theExtensionStoreFillsListsAndAsksForMissingOnes() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-lists-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        var shipping = BlocklistShipping()
        let list = Fx.blocklist(["ads.example"])
        let config = FilterConfiguration(groups: [Fx.group], blocklists: [list])
        let full = BlocklistContentStore(directory: dir).merge(shipping.update(for: config))
        #expect(full?.blocklists.first?.entries == list.entries)

        let restarted = BlocklistContentStore(directory: dir)
        let filled = restarted.merge(shipping.update(for: config))
        #expect(filled?.blocklists.first?.entries == list.entries)
        var slim = config
        slim.blocklists[0].entries = []
        #expect(restarted.fill(slim).blocklists.first?.entries == list.entries)

        #expect(BlocklistContentStore(directory: nil).merge(shipping.update(for: config)) == nil)

        _ = restarted.merge(shipping.update(for: FilterConfiguration(groups: [Fx.group])))
        #expect(!FileManager.default.fileExists(atPath: dir.appendingPathComponent("\(list.id.uuidString).json").path))
    }

    @Test func anUninstallStopsWritingListsUntilTheAppSendsThemAgain() {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-lists-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let list = Fx.blocklist(["ads.example"])
        let config = FilterConfiguration(groups: [Fx.group], blocklists: [list])
        let listFile = dir.appendingPathComponent("\(list.id.uuidString).json")

        let store = BlocklistContentStore(directory: dir)
        #expect(!FileManager.default.fileExists(atPath: dir.path))
        var shipping = BlocklistShipping()
        _ = store.merge(shipping.update(for: config))
        #expect(FileManager.default.fileExists(atPath: listFile.path))
        let mode = (try? FileManager.default.attributesOfItem(atPath: listFile.path)[.posixPermissions] as? Int) ?? 0
        #expect(mode == 0o600)
        #expect((try? FileManager.default.contentsOfDirectory(atPath: dir.path))?.count == 1)

        store.forgetAll()
        try? FileManager.default.removeItem(at: dir)
        #expect(store.fill(config).blocklists.first?.entries == list.entries)
        #expect(!FileManager.default.fileExists(atPath: dir.path))
        #expect(store.merge(shipping.update(for: config))?.blocklists.first?.entries == list.entries)
        #expect(FileManager.default.fileExists(atPath: listFile.path))

        store.forgetAll()
        #expect(store.merge(shipping.update(for: config)) == nil)
        shipping.reset()
        #expect(store.merge(shipping.update(for: config))?.blocklists.first?.entries == list.entries)
    }

    @Test func aListWithoutStoredEntriesIsReportedOnce() {
        let list = Fx.blocklist(["ads.example"])
        var slim = FilterConfiguration(groups: [Fx.group], blocklists: [list])
        slim.blocklists[0].entries = []
        let store = BlocklistContentStore(directory: nil)
        #expect(store.fill(slim).blocklists.first?.entries.isEmpty == true)
        let fault = store.storageFault(in: slim, now: Fx.t0)
        #expect(fault?.kind == .blocklistsMissing)
        #expect(fault?.reason.contains(list.name) == true)
        #expect(store.storageFault(in: slim, now: Fx.t0) == nil)
    }

    @Test func aListFileThatCannotBeWrittenIsReportedOnceAndWrittenLater() throws {
        let parent = FileManager.default.temporaryDirectory.appendingPathComponent("engf-ro-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: parent.path)
            try? FileManager.default.removeItem(at: parent)
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: parent.path)
        let folder = parent.appendingPathComponent("blocklists", isDirectory: true)
        let store = BlocklistContentStore(directory: folder)
        let list = Fx.blocklist(["ads.example"])
        let config = FilterConfiguration(groups: [Fx.group], blocklists: [list])
        var shipping = BlocklistShipping()
        #expect(store.merge(shipping.update(for: config))?.blocklists.first?.entries == list.entries)
        let fault = store.storageFault(in: config, now: Fx.t0)
        #expect(fault?.kind == .blocklistsUnsaved)
        #expect(fault?.reason.contains("could not be saved") == true)
        #expect(store.merge(shipping.update(for: config)) != nil)
        #expect(store.storageFault(in: config, now: Fx.t0) == nil)

        var slim = config
        slim.blocklists[0].entries = []
        let restarted = BlocklistContentStore(directory: folder)
        #expect(restarted.fill(slim).blocklists.first?.entries.isEmpty == true)
        let missing = restarted.storageFault(in: slim, now: Fx.t0)
        #expect(missing?.kind == .blocklistsMissing && missing?.reason.contains("no stored entries") == true)

        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: parent.path)
        #expect(store.merge(shipping.update(for: config)) != nil)
        #expect(store.storageFault(in: config, now: Fx.t0) == nil)
        #expect(FileManager.default.fileExists(atPath: folder.appendingPathComponent("\(list.id.uuidString).json").path))
    }

    @Test func storedListsRaiseNoFault() {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-lists-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let list = Fx.blocklist(["ads.example"])
        let config = FilterConfiguration(groups: [Fx.group], blocklists: [list])
        var shipping = BlocklistShipping()
        let store = BlocklistContentStore(directory: dir)
        _ = store.merge(shipping.update(for: config))
        #expect(store.storageFault(in: config) == nil)
        var slim = config
        slim.blocklists[0].entries = []
        let restarted = BlocklistContentStore(directory: dir)
        _ = restarted.fill(slim)
        #expect(restarted.storageFault(in: slim) == nil)
    }

    @Test func aConfigurationSavedWithEntriesIsKept() {
        let list = Fx.blocklist(["ads.example"])
        let store = BlocklistContentStore(directory: nil)
        let filled = store.fill(FilterConfiguration(groups: [Fx.group], blocklists: [list]))
        #expect(filled.blocklists.first?.entries == list.entries)
        var shipping = BlocklistShipping()
        _ = shipping.update(for: FilterConfiguration(groups: [Fx.group], blocklists: [list]))
        #expect(store.merge(shipping.update(for: FilterConfiguration(groups: [Fx.group], blocklists: [list])))?.blocklists.first?.entries == list.entries)
    }
}

@Suite("Recent UDP peers at capacity") struct RecentUDPPeersCapacityTests {
    @Test func aRefreshedPeerOutlivesOlderOnesAndTheTableStaysBounded() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var peers = RecentUDPPeers(lifetime: 3600, capacity: 3)
        peers.recordSent(pid: 1, ip: "10.0.0.1", port: 443, at: t0)
        peers.recordSent(pid: 1, ip: "10.0.0.2", port: 443, at: t0.addingTimeInterval(1))
        peers.recordSent(pid: 1, ip: "10.0.0.1", port: 443, at: t0.addingTimeInterval(2))
        peers.recordSent(pid: 1, ip: "10.0.0.3", port: 443, at: t0.addingTimeInterval(3))
        peers.recordSent(pid: 1, ip: "10.0.0.4", port: 443, at: t0.addingTimeInterval(4))
        let now = t0.addingTimeInterval(5)
        #expect(!peers.isReply(pid: 1, from: "10.0.0.2", port: 443, at: now))
        #expect(peers.isReply(pid: 1, from: "10.0.0.1", port: 443, at: now) && peers.isReply(pid: 1, from: "10.0.0.4", port: 443, at: now))

        var many = RecentUDPPeers(lifetime: 300, capacity: 8192)
        for i in 0..<100_000 {
            many.recordSent(pid: Int32(i % 7), ip: "10.\(i >> 16 & 255).\(i >> 8 & 255).\(i & 255)", port: 443, at: t0.addingTimeInterval(Double(i) / 1000))
        }
        #expect(many.count == 8192)
    }
}

@Suite("Process exit watcher") struct ProcessExitWatcherTests {
    @Test func reportsTheAppOnceItsLastProcessExits() async throws {
        let started = ContinuousClock.now
        let first = Process(), second = Process()
        for (p, delay) in [(first, "0.1"), (second, "0.4")] {
            p.executableURL = URL(fileURLWithPath: "/bin/sleep")
            p.arguments = [delay]
            try p.run()
        }
        let exited = AsyncStream<String>.makeStream()
        let watcher = ProcessExitWatcher { exited.continuation.yield($0) }
        watcher.watch(pid: first.processIdentifier, key: "/bin/sleep")
        watcher.watch(pid: second.processIdentifier, key: "/bin/sleep")
        var iterator = exited.stream.makeAsyncIterator()
        let key = await iterator.next()
        #expect(key == "/bin/sleep")
        #expect(ContinuousClock.now - started >= .milliseconds(300))
        #expect(watcher.watchedCount == 0)
    }

    @Test func aLateExitLeavesANewerWatchOfThePidAlone() throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sleep")
        p.arguments = ["5"]
        try p.run()
        defer { p.terminate() }
        let watcher = ProcessExitWatcher { _ in }
        watcher.watch(pid: p.processIdentifier, key: "old")
        let old = try #require(watcher.currentWatch(of: p.processIdentifier))
        watcher.watch(pid: p.processIdentifier, key: "new")
        let new = try #require(watcher.currentWatch(of: p.processIdentifier))
        #expect(old != new)
        watcher.exited(p.processIdentifier, watch: old)
        #expect(watcher.currentWatch(of: p.processIdentifier) == new && watcher.watchedCount == 1)
        watcher.exited(p.processIdentifier, watch: new)
        #expect(watcher.watchedCount == 0)
    }

    @Test func aProcessThatAlreadyExitedCountsAtOnce() async throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        try p.run()
        p.waitUntilExit()
        let exited = AsyncStream<String>.makeStream()
        let watcher = ProcessExitWatcher { exited.continuation.yield($0) }
        watcher.watch(pid: p.processIdentifier, key: "gone")
        var iterator = exited.stream.makeAsyncIterator()
        #expect(await iterator.next() == "gone")
    }
}

@Suite("Running code identity") struct RunningCodeIdentityTests {
    private func ownToken() throws -> audit_token_t {
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let status = withUnsafeMutablePointer(to: &token) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count) }
        }
        try #require(status == KERN_SUCCESS)
        return token
    }

    @Test func aStaleTokenNeverTakesTheProgramNowAtItsPid() throws {
        var stale = try ownToken()
        stale.val.7 &+= 1
        #expect(AppIdentityResolver.isCurrent(try ownToken()))
        #expect(!AppIdentityResolver.isCurrent(stale))
        let current = try ownToken()
        #expect(CodeSignature.tokenState(stale) == .stale && CodeSignature.tokenState(current) == .current)
        let identity = AppIdentityResolver().identity(auditToken: stale, fallbackName: "pid \(getpid())")
        #expect(identity.name == "pid \(getpid())" && identity.path.isEmpty)
        #expect(identity.signing.kind == .unsigned && identity.signing.teamID == nil && identity.signing.cdhash == nil)
    }

    @Test func theAuditTokenPathNamesThisProcessByItsExecutable() throws {
        let token = try ownToken()
        let resolver = AppIdentityResolver()
        let running = resolver.identity(auditToken: token, fallbackName: "self")
        let onDisk = resolver.identity(executablePath: try #require(AppIdentityResolver.executablePath(pid: getpid())))
        #expect(running.path == onDisk.path && running.name == onDisk.name)
        #expect(resolver.identity(auditToken: token, fallbackName: "self") == running)
    }

    @Test func anAppleToolIsCheckedAsRunningAppleCode() throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sleep")
        p.arguments = ["2"]
        try p.run()
        defer { p.terminate() }
        let app = try #require(AppIdentityResolver().runningIdentity(pid: p.processIdentifier))
        #expect(app.path == "/bin/sleep" && app.signing.kind == .appleSystem)
    }

    @Test func aBundledAppIsNamedByItsExecutableNotItsBundle() throws {
        let pgrep = Process(), pipe = Pipe()
        pgrep.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
        pgrep.arguments = ["-x", "Finder"]
        pgrep.standardOutput = pipe
        try pgrep.run()
        pgrep.waitUntilExit()
        let found = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).split(separator: "\n").first
        guard let found, let pid = Int32(found) else { return }
        let app = try #require(AppIdentityResolver().runningIdentity(pid: pid))
        #expect(app.path.hasSuffix("Finder.app/Contents/MacOS/Finder") && app.bundleID == "com.apple.finder")
        #expect(app.helperName == nil && app.signing.kind == .appleSystem)
    }
}
