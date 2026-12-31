import Foundation
import Testing
@testable import ENGFCore

struct EndpointDifferentialTests {
    let ids: [String?] = [nil, "", "app.engf", "app.engf.filter", "app.engfx", "com.apple.finder", "com.apple.mdworker", "com.apple.mdworker_shared", "com.apple.XProtect.x", "com.apple.ssh", "com.apple.sshd", "com.google.Chrome", "com.google.Chrome.helper", "com.google.ChromeX", "Autoupdate", "Autoupdate-5", "Autoupdater", "org.sparkle-project.Sparkle", "org.mozilla.firefox", "com.tinyspeck.slackmacgap"]
    let teams: [String?] = [nil, "TEAM", "EQHXZ8M8AV", "43AQ936H96", "C67CF9S4VU", "BQR82RBBHL", "team"]
    let paths = ["/usr/sbin/cron", "/usr/libexec/airportd", "/usr/libexec/sshd-session", "/Applications/X.app/Contents/MacOS/X", "/tmp/a", "/tmp/caf\u{e9}", "/tmp/cafe\u{301}", "", "/a.app/"]

    func process(_ g: inout SystemRandomNumberGenerator) -> CaptureProcess {
        func b() -> Bool { Bool.random(using: &g) }
        let r: CaptureResponsibility = switch Int.random(in: 0..<4, using: &g) {
        case 0: .itself
        case 1: .unknown
        default: .other(CaptureResponsible(path: paths.randomElement(using: &g)!, signingID: ids.randomElement(using: &g)!, teamID: teams.randomElement(using: &g)!, isPlatformBinary: b(), launchedByLaunchd: b(), runsAsRoot: b()))
        }
        return CaptureProcess(path: paths.randomElement(using: &g)!, signingID: ids.randomElement(using: &g)!, teamID: teams.randomElement(using: &g)!, isPlatformBinary: b(), isHardenedRuntime: b(), launchedByLaunchd: b(), runsAsRoot: b(), responsibility: r, pathIsExact: Int.random(in: 0..<5, using: &g) > 0, isNameProven: true)
    }
    func rules(_ g: inout SystemRandomNumberGenerator, few: Bool = false) -> [CaptureAccessRule] {
        (0..<Int.random(in: 0..<5, using: &g)).map { _ in
            few ? CaptureAccessRule(path: ["/a", "/b"].randomElement(using: &g)!, allow: Bool.random(using: &g))
                : CaptureAccessRule(signingID: Bool.random(using: &g) ? nil : ids.randomElement(using: &g)!, teamID: Bool.random(using: &g) ? nil : teams.randomElement(using: &g)!, path: Bool.random(using: &g) ? nil : paths.randomElement(using: &g)!, allow: Bool.random(using: &g))
        }
    }
    func config(_ g: inout SystemRandomNumberGenerator, few: Bool = false) -> CaptureAccessConfig {
        func m() -> CaptureAccessMode { CaptureAccessMode.allCases.randomElement(using: &g)! }
        return CaptureAccessConfig(mode: m(), rules: rules(&g, few: few), ownTeamID: Bool.random(using: &g) ? "TEAM" : nil, ownBundleID: "app.engf", protectionMode: m(), secretsMode: m(), secretRules: rules(&g, few: few), asksAfterSecretRead: Bool.random(using: &g))
    }
    static let homes = ["/Users/ann", "/var/root", "/", "rel", "/Users/ann", "/Users/jos\u{e9}"]
    static func children(_ f: String) -> [String] {
        f.hasSuffix("Firefox/Profiles") ? ["b.x", "a.default"] : f.hasSuffix("Vivaldi") || f.hasSuffix("Google/Chrome") ? ["Profile 10", "Profile 2", "Guest Profile", "Crashpad", "Default"] : []
    }

    @Test func policies() {
        var g = SystemRandomNumberGenerator(), bad = 0, verdicts = Set<CaptureAccessVerdict>(), reads = [0, 0], changes = [0, 0], weak = [0, 0], app = [0, 0]
        let places = SecretPlaces(homes: Self.homes, children: Self.children), old = ReferenceSecretPlaces(homes: Self.homes, children: Self.children)
        #expect(places.prefixes.sorted() == old.stores.flatMap(\.prefixes).sorted() && places.folders.sorted() == old.folders.sorted())
        let titles = Dictionary(old.stores.map { ($0.title, $0) }, uniquingKeysWith: { a, _ in a })
        let stores = old.stores.flatMap(\.prefixes).compactMap { places.store(at: $0, takesFolder: false) }
        for _ in 0..<6_000 {
            let p = process(&g), c = config(&g), policy = AccessPolicy(c)
            let v = policy.capture(p); verdicts.insert(v)
            if v != ReferenceCaptureAccessPolicy.evaluate(p, config: c) { bad += 1 }
            for (a, b) in [(ProtectedPlaces.Place.data, ReferenceProtectedPlaces.Place.data), (.app, .app)] {
                let n = policy.allows(p, changing: a); changes[n ? 1 : 0] += 1
                if n != ReferenceFileProtectionPolicy.allows(p, changing: b, config: c) { bad += 1 }
            }
            let s = stores.randomElement(using: &g)!, r = policy.allows(p, reading: s, of: places); reads[r ? 1 : 0] += 1
            if r != ReferenceSecretPolicy.allows(p, reading: titles[s.title]!, config: c) { bad += 1 }
            let x = config(&g, few: true), y = config(&g, few: true), w = x.weakens(comparedTo: y); weak[w ? 1 : 0] += 1
            if w != x.referenceWeakens(comparedTo: y) { bad += 1 }
            if let rule = (x.rules + y.rules).randomElement(using: &g) {
                let a = x.applies(rule, asListedIn: y.rules); app[a ? 1 : 0] += 1
                if a != x.referenceApplies(rule, asListedIn: y.rules) { bad += 1 }
            }
        }
        #expect(verdicts.count >= 8 && (reads + changes + weak + app).allSatisfy { $0 > 0 })
        #expect(bad == 0)
    }

    @Test func places() {
        var g = SystemRandomNumberGenerator(), bad = 0, hits = 0
        let places = SecretPlaces(homes: Self.homes, children: Self.children), old = ReferenceSecretPlaces(homes: Self.homes, children: Self.children)
        let files = ProtectedPlaces(homes: Self.homes, extensionIDs: ["x.filter"]), oldFiles = ReferenceProtectedPlaces(homes: Self.homes, extensionIDs: ["x.filter"])
        #expect(files.dataFolders == oldFiles.dataFolders && files.apps == oldFiles.apps && files.movableParents == oldFiles.movableParents)
        let base = places.prefixes + places.folders + files.dataFolders + files.apps + files.movableParents + ["/Users/ann/.ssh/known_hosts", "/Users/ann/.ssh/config", "/Applications", "/", "/Users"]
        for _ in 0..<15_000 {
            var p = base.randomElement(using: &g)!
            switch Int.random(in: 0..<6, using: &g) {
            case 0: p = String(p.dropLast(Int.random(in: 0...min(6, p.count), using: &g)))
            case 1: p += ["/", "x", "/x", ".pub", "/.DS_Store", "/Captures/a", "/detonation/b", "/Captures"].randomElement(using: &g)!
            case 2: p = (p as NSString).deletingLastPathComponent
            case 3: p = p.decomposedStringWithCanonicalMapping
            default: break
            }
            for takes in [true, false] {
                let n = places.store(at: p, takesFolder: takes)?.title
                if n != nil { hits += 1 }
                if n != old.store(at: p, takesFolder: takes)?.title { bad += 1 }
            }
            let n = [FileAction.write, .rename, .mount].map { files.touched($0, [p], isExact: true).map { "\($0.place)" } }
            let o = [oldFiles.place(of: p), oldFiles.placeMoved(with: p), oldFiles.placeHidden(byMountAt: p)].map { $0.map { "\($0)" } }
            if n != o { bad += 1 }
        }
        #expect(hits > 0)
        #expect(bad == 0)
    }

    @Test func processes() {
        var g = SystemRandomNumberGenerator(), bad = 0, told = 0, orphans = 0, found = 0, suspicions = 0
        for _ in 0..<15 {
            let new = ProcessTree(), old = ReferenceProcessTree(), book = ProcessBook(), oldBook = ReferenceProcessBook(), table = CaptureProcessTable(), oldTable = ReferenceCaptureProcessTable()
            var now = 100.0, ids: [UUID] = []
            func k() -> ProcessKey { ProcessKey(pid: Int32.random(in: 1...25, using: &g), seconds: Int64.random(in: 0...1, using: &g), microseconds: 0) }
            func prog() -> StartedProgram { StartedProgram(path: ["/usr/libexec/xpcproxy", "/a", "/b", "/c", "/d", "/e"].randomElement(using: &g)!, codeHash: Bool.random(using: &g) ? "h" : nil) }
            func same(_ a: ProcessNews, _ b: ProcessNews) {
                let order: (ProcessNews.Origin, ProcessNews.Origin) -> Bool = { ($0.process.pid, $0.process.seconds) < ($1.process.pid, $1.process.seconds) }
                if a.origins.sorted(by: order) != b.origins.sorted(by: order) || a.ended != b.ended { bad += 1 }
                if !a.isEmpty { told += 1 }
                if a.origins.count > 1 { orphans += 1 }
                book.apply(a); oldBook.apply(a)
            }
            for _ in 0..<600 {
                now += Double.random(in: 0...1.5, using: &g)
                let a = k(), b = k(), p = prog(), v = Int32.random(in: 1...4, using: &g), u = Int32.random(in: 1...4, using: &g)
                let r = CaptureResponsible(path: p.path)
                switch Int.random(in: 0..<9, using: &g) {
                case 0, 1: if a != b { new.forked(a, from: b, running: p); old.forked(a, from: b, running: p) }
                    table.forked(child: a.pid, childVersion: v, parent: b.pid, parentVersion: u, at: now); oldTable.forked(child: a.pid, childVersion: v, parent: b.pid, parentVersion: u, at: now)
                case 2, 3: same(new.executed(a, p), old.executed(a, p)); table.executed(pid: a.pid, version: v, as: r, at: now); oldTable.executed(pid: a.pid, version: v, as: r, at: now)
                case 4, 5: same(new.exited(a), old.exited(a)); table.exited(pid: a.pid, version: v, at: now); oldTable.exited(pid: a.pid, version: v, at: now)
                case 6:
                    let q = prog(); new.learned([.init(process: a, parent: b, program: p), .init(process: b, parent: nil, program: q)]); old.learned([.init(process: a, parent: b, program: p), .init(process: b, parent: nil, program: q)])
                    let x = RunningProcess(pid: a.pid, version: v, program: r); table.learned(x, at: now); oldTable.learned(x, at: now)
                case 7: if Bool.random(using: &g) { table.vouch(pid: a.pid, version: v, as: r); oldTable.vouch(pid: a.pid, version: v, as: r) } else { table.forget(pid: a.pid); oldTable.forget(pid: a.pid) }
                default:
                    let s = SuspectProcess(process: a, reason: Bool.random(using: &g) ? .readSecret : .signatureInvalid, at: Date(timeIntervalSinceReferenceDate: now), program: p.path, subject: "x")
                    ids.append(s.id); let n = ProcessNews(suspects: [s], follows: Bool.random(using: &g)); book.apply(n); oldBook.apply(n)
                }
                if Int.random(in: 0..<4, using: &g) == 0, let id = ids.randomElement(using: &g) { let h = ["a", "b"].randomElement(using: &g)!; book.acknowledge(id, host: h); oldBook.acknowledge(id, host: h) }
                let l = table.lookup(pid: a.pid, version: v, at: now); if l != nil { found += 1 }
                if l != oldTable.lookup(pid: a.pid, version: v, at: now) || table.count != oldTable.count || table.storedCount != oldTable.storedCount { bad += 1 }
                let s = book.suspicion(of: [a, b], host: "a", at: Date(timeIntervalSinceReferenceDate: now)); if s != nil { suspicions += 1 }
                if s != oldBook.suspicion(of: [a, b], host: "a", at: Date(timeIntervalSinceReferenceDate: now)) { bad += 1 }
                if book.programs(before: a, check: \.unchecked) != oldBook.programs(before: a, check: \.unchecked) || book.hasSuspects != oldBook.hasSuspects || book.isFollowing != oldBook.isFollowing || new.count != old.count { bad += 1 }
            }
        }
        #expect(told > 0 && orphans > 0 && found > 0 && suspicions > 0)
        #expect(bad == 0)
    }
}
