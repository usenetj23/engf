import Foundation
import Testing
@testable import ENGFCore

@Suite("Account home") struct AccountHomeTests {
    @Test func theEnvironmentDoesNotMoveTheData() async {
        await #expect(processExitsWith: .success) {
            let home = getpwuid(getuid()).map { String(cString: $0.pointee.pw_dir) } ?? ""
            setenv("CFFIXED_USER_HOME", "/private/tmp/engf-other-home", 1)
            let data = home + "/Library/Application Support/eNGF"
            guard NSHomeDirectory() == "/private/tmp/engf-other-home" else { exit(2) }
            guard Store.defaultURL().path == data + "/engf.sqlite" else { exit(3) }
            guard ControlClient.defaultPath == data + "/engfctl.sock" else { exit(4) }
            guard TripwireMonitor.defaultDirectory.path == data + "/Tripwire" else { exit(5) }
            guard !AccountHome.isUsed(by: NSHomeDirectory()) else { exit(6) }
        }
    }

    @Test func aMissingAccountHomeDoesNotFollowTheEnvironment() async {
        await #expect(processExitsWith: .success) {
            setenv("CFFIXED_USER_HOME", "/private/tmp/engf-crafted-home", 1)
            guard NSHomeDirectory() == "/private/tmp/engf-crafted-home" else { exit(2) }
            let folder = AccountHome.dataFolder(accountHome: nil).path
            guard !folder.hasPrefix("/private/tmp/engf-crafted-home") else { exit(3) }
            guard !folder.hasPrefix(NSHomeDirectory()) else { exit(4) }
        }
    }

    @Test func theAccountRecordNamesTheHomeFolder() {
        #expect(AccountHome.path == String(cString: getpwuid(getuid()).pointee.pw_dir))
        #expect(AccountHome.isUsed(by: NSHomeDirectory()))
    }

    @Test func anotherFolderOrAnUnknownAccountIsRefused() {
        #expect(AccountHome.isUsed(by: "/Users/a/", account: "/Users/a"))
        #expect(!AccountHome.isUsed(by: "/Users/b", account: "/Users/a"))
        #expect(!AccountHome.isUsed(by: "/Users/a/b", account: "/Users/a"))
        #expect(!AccountHome.isUsed(by: "", account: "/Users/a"))
        #expect(!AccountHome.isUsed(by: "/Users/a", account: nil))
    }

    @Test func aHomeReachedThroughASymlinkIsTheSame() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-home-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let real = folder.appendingPathComponent("real"), link = folder.appendingPathComponent("link")
        try FileManager.default.createDirectory(at: real, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: real)
        #expect(AccountHome.isUsed(by: link.path, account: real.path))
        #expect(AccountHome.isUsed(by: real.path, account: link.path))
        #expect(!AccountHome.isUsed(by: folder.path, account: link.path))
    }
}
