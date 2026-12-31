import Foundation
import Testing
@testable import ENGFCore

@Suite("Secrets of other programs") struct SecretProtectionTests {
    private static let home = "/Users/ann", support = "/Users/ann/Library/Application Support"
    private let places = SecretPlaces(homes: [home, "/"]) { folder in
        switch folder {
        case support + "/Google/Chrome": ["Default", "Profile 2", "Crashpad"]
        case support + "/Firefox/Profiles": ["ab.default"]
        case support + "/zen/Profiles": ["cd.Default (release)"]
        default: []
        }
    }
    private let key = ProcessKey(pid: 50, seconds: 1, microseconds: 0)
    private let chrome = CaptureProcess(path: "/Applications/Google Chrome.app/x", signingID: "com.google.Chrome.helper", teamID: "EQHXZ8M8AV", isHardenedRuntime: true, isNameProven: true)
    private let thief = CaptureProcess(path: "/tmp/thief", signingID: "thief")
    private let cat = CaptureProcess(path: "/bin/cat", signingID: "com.apple.cat", isPlatformBinary: true)

    private func config(_ mode: CaptureAccessMode, rules: [CaptureAccessRule] = [], asks: Bool = false) -> CaptureAccessConfig {
        CaptureAccessConfig(ownTeamID: "ABCDE12345", ownBundleID: "io.example.engf.app", secretsMode: mode, secretRules: rules, asksAfterSecretRead: asks)
    }

    private func reads(_ process: CaptureProcess, _ path: String, rules: [CaptureAccessRule] = []) -> Bool {
        SecretEngine(config: config(.enforce, rules: rules), places: places)
            .answer(reading: path, isExact: true, takesFolder: false, process: key, by: { process }).isAllowed
    }

    @Test func everyProfileIsAPlaceAndTheRestOfTheFolderIsNot() {
        for profile in ["Default", "Profile 2"] {
            #expect(places.store(at: "\(Self.support)/Google/Chrome/\(profile)/Login Data-journal", takesFolder: false) != nil)
            #expect(places.store(at: "\(Self.support)/Google/Chrome/\(profile)/Network/Cookies", takesFolder: false) != nil)
        }
        #expect(places.store(at: Self.support + "/Google/Chrome/Default/History", takesFolder: false) == nil)
        #expect(places.store(at: Self.support + "/Firefox/Profiles/ab.default/key4.db", takesFolder: false)?.title.contains("Firefox") == true)
        #expect(places.store(at: Self.home + "/.ssh/id_ed25519", takesFolder: false) != nil)
        for open in ["id_ed25519.pub", "known_hosts", "known_hosts.old", "config"] {
            #expect(places.store(at: Self.home + "/.ssh/" + open, takesFolder: false) == nil)
        }
    }

    @Test func movingOrCopyingAFolderTakesWhatIsInIt() {
        let folder = Self.support + "/Google/Chrome"
        #expect(places.folders.contains(folder) && places.folders.contains(Self.home + "/.ssh") && !places.folders.contains(Self.home))
        #expect(places.store(at: folder, takesFolder: true) != nil && places.store(at: folder, takesFolder: false) == nil)
    }

    @Test func onlyTheOwnerReadsAndOnlyWithAnEnforcedSignature() {
        let cookies = Self.support + "/Google/Chrome/Default/Cookies"
        #expect(reads(chrome, cookies) && !reads(thief, cookies) && !reads(cat, cookies))
        var open = chrome; open.isHardenedRuntime = false
        var namesake = chrome; namesake.signingID = "com.google.Chromecast"
        #expect(!reads(open, cookies) && !reads(namesake, cookies) && !reads(chrome, Self.home + "/.ssh/id_rsa"))
        #expect(reads(CaptureProcess(path: "/usr/bin/ssh", signingID: "com.apple.ssh", isPlatformBinary: true), Self.home + "/.ssh/id_rsa"))
        #expect(!reads(CaptureProcess(path: "/opt/ssh", signingID: "com.apple.ssh"), Self.home + "/.ssh/id_rsa"))
    }

    @Test func zenReadsItsOwnProfileAndNotFirefoxs() {
        let zen = CaptureProcess(path: "/Applications/Zen.app/x", signingID: "app.zen-browser.zen", teamID: "9V5K9TP787", isHardenedRuntime: true, isNameProven: true)
        let logins = Self.support + "/zen/Profiles/cd.Default (release)/logins.json"
        #expect(places.store(at: logins, takesFolder: false)?.title == "the passwords and cookies of Zen")
        #expect(reads(zen, logins) && !reads(thief, logins) && !reads(cat, logins))
        #expect(!reads(zen, Self.support + "/Firefox/Profiles/ab.default/logins.json"))
    }

    @Test func macOSIndexesAndBacksUp() {
        let key = Self.home + "/.aws/credentials"
        #expect(reads(CaptureProcess(path: "/usr/libexec/backupd", signingID: "com.apple.backupd", isPlatformBinary: true, launchedByLaunchd: true, runsAsRoot: true), key))
        #expect(reads(CaptureProcess(path: "/x/mdworker_shared", signingID: "com.apple.mdworker_shared", isPlatformBinary: true, launchedByLaunchd: true), key))
        #expect(!reads(CaptureProcess(path: "/x/mdworker_shared", signingID: "com.apple.mdworker_shared", isPlatformBinary: true), key))
        #expect(!reads(CaptureProcess(path: "/x/Finder", signingID: "com.apple.finder", isPlatformBinary: true, launchedByLaunchd: true), key))
    }

    @Test(arguments: [
        ("/usr/bin/rsync", "/.aws/.credentials.x7Yq2L", "/.aws/credentials"), ("/opt/homebrew/bin/chezmoi", "/.cache/chezmoi/id", "/.ssh/id_ed25519"),
        ("/opt/homebrew/bin/stow", "/dotfiles/ssh", "/.ssh"), ("/usr/bin/vim", "/.tmpAbC123", "/.netrc"),
        ("/opt/sync", "/new", "/Library/Application Support/Google/Chrome/Default/Cookies"),
    ]) func replacingAFileIsNoRead(program: String, moved: String, replaced: String) {
        let process = CaptureProcess(path: program)
        for mode in [CaptureAccessMode.monitor, .enforce] {
            let engine = SecretEngine(config: config(mode, asks: true), places: places)
            let answer = engine.answer(to: FileEvent(.move, (Self.home + moved, true), replaced: (Self.home + replaced, true)), process: key, by: { process })
            #expect(answer.isAllowed && answer.watched == nil && engine.drain().isEmpty)
            let taken = engine.answer(to: FileEvent(.move, (Self.home + replaced, true)), process: key, by: { process })
            #expect(taken.isAllowed == (mode == .monitor) && engine.drain().count == 1)
        }
    }

    @Test func theUsersRulesComeFirst() {
        let aws = CaptureProcess(path: "/opt/aws", signingID: "aws"), credentials = Self.home + "/.aws/credentials"
        #expect(!reads(aws, credentials) && reads(aws, credentials, rules: [CaptureAccessRule(path: "/opt/aws", allow: true)]))
        let deny = CaptureAccessRule(signingID: "com.google.Chrome.helper", teamID: "EQHXZ8M8AV", allow: false)
        #expect(!reads(chrome, Self.support + "/Google/Chrome/Default/Cookies", rules: [deny]))
    }

    @Test func monitorOnlyReportsOnceAMinuteAndSaysWhoToWatch() {
        let engine = SecretEngine(config: config(.monitor, asks: true), places: places), now = Date()
        func answer(_ name: String, after seconds: TimeInterval = 0) -> SecretEngine.Answer {
            engine.answer(reading: Self.home + "/.ssh/" + name, isExact: true, takesFolder: false, process: key, by: { cat }, at: now.addingTimeInterval(seconds))
        }
        #expect(answer("id_rsa") == .init(isAllowed: true, watched: "SSH keys") && answer("id_2") == .init(isAllowed: true, watched: nil))
        #expect(answer("id_rsa", after: 61).watched == "SSH keys")
        let events = engine.drain()
        let cookies = engine.answer(reading: Self.support + "/Google/Chrome/Default/Cookies", isExact: true, takesFolder: false, process: key, by: { cat }, at: now.addingTimeInterval(62))
        #expect(cookies.watched != nil && cookies.watched != "SSH keys")
        #expect(events.count == 2 && events.allSatisfy { !$0.denied && $0.subject == "SSH keys" })
        engine.update(config: config(.enforce, asks: true))
        #expect(answer("id_rsa", after: 200) == .init(isAllowed: false, watched: nil))
        engine.update(config: config(.monitor))
        #expect(answer("id_rsa", after: 300).watched == nil)
        engine.update(config: config(.off))
        #expect(answer("id_rsa", after: 400) == .init(isAllowed: true, watched: nil))
    }

    @Test func aPathThatIsNotExactCounts() {
        let engine = SecretEngine(config: config(.enforce), places: places)
        #expect(!engine.answer(reading: Self.home + "/.ssh/config\u{FFFD}", isExact: false, takesFolder: false, process: key, by: { thief }).isAllowed)
    }

    @Test func lettingMoreThroughNeedsAnAdministrator() throws {
        let rule = CaptureAccessRule(path: "/opt/aws", allow: true), strict = config(.enforce, asks: true)
        #expect(config(.monitor, asks: true).weakens(comparedTo: strict) && config(.enforce).weakens(comparedTo: strict))
        #expect(config(.enforce, rules: [rule], asks: true).weakens(comparedTo: strict))
        #expect(!strict.weakens(comparedTo: config(.monitor, rules: [rule])) && !strict.isOff)
        let saved = config(.enforce, rules: [rule], asks: true)
        #expect(CaptureAccessConfig(data: try JSONEncoder().encode(saved)) == saved)
        #expect(saved.applies(rule, asListedIn: [rule], of: \.secretRules) && !saved.applies(rule, asListedIn: [rule]))
        #expect(!saved.appliesTheSamePolicy(as: strict))
    }

    @Test func reportsOfAllKindsTravelTogether() throws {
        let read = SecretReadEvent(process: thief, subject: "SSH keys", path: "/Users/ann/.ssh/id", denied: true, at: Date(timeIntervalSince1970: 9))
        let notice = SystemNotice(kind: .profile, at: Date(timeIntervalSince1970: 9), name: "DNS")
        let reports = EndpointReports(notices: [notice], secretReads: Array(repeating: read, count: 40))
        let batches = EndpointIPC.batches(reports, limit: 3000)
        #expect(batches.count > 2 && batches.allSatisfy { $0.count <= 3000 })
        let back = try batches.map { try #require(EndpointIPC.decodeReports($0)) }
        #expect(back.flatMap(\.secretReads) == reports.secretReads && back.flatMap(\.notices) == [notice])
    }
}
