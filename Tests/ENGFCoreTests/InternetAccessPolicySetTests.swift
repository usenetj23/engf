import Foundation
import Testing
@testable import ENGFCore

@Suite("Internet Access Policy set") struct InternetAccessPolicySetTests {
    private func policy(_ description: String, host: String) -> String {
        #"{"ApplicationDescription":"\#(description)","Connections":[{"Host":"\#(host)","Purpose":"purpose of \#(host)"}]}"#
    }

    private func write(_ text: String, to resources: URL) throws {
        try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)
        try Data(text.utf8).write(to: resources.appendingPathComponent("InternetAccessPolicy.json"))
    }

    private func fixture() throws -> URL {
        let bundle = FileManager.default.temporaryDirectory.appendingPathComponent("iap-set-\(UUID().uuidString).app")
        try write(policy("App", host: "app.example"), to: bundle.appendingPathComponent("Contents/Resources"))
        try write(policy("Updater", host: "update.example"), to: bundle.appendingPathComponent("Contents/XPCServices/Updater.xpc/Contents/Resources"))
        try write(policy("Login", host: "login.example"), to: bundle.appendingPathComponent("Contents/Library/LoginItems/Login.app/Contents/Resources"))
        try write(policy("Kit", host: "kit.example"), to: bundle.appendingPathComponent("Contents/Frameworks/Kit.framework/Resources"))
        try write(policy("Deep", host: "deep.example"), to: bundle.appendingPathComponent("Contents/Frameworks/Kit.framework/Deeper/Inner.xpc/Contents/Resources"))
        try write(policy("Wrong", host: "wrong.example"), to: bundle.appendingPathComponent("Contents/Plugins/Other.xpc/Contents/Resources"))
        return bundle
    }

    private func set(of bundle: URL) -> InternetAccessPolicySet {
        InternetAccessPolicySet(app: InternetAccessPolicy(data: Data(policy("App", host: "app.example").utf8)),
                                components: InternetAccessPolicyLoader.componentsForTesting(in: bundle))
    }

    @Test func componentsAreFoundInTheKnownFoldersOnly() throws {
        let bundle = try fixture()
        defer { try? FileManager.default.removeItem(at: bundle) }
        let names = set(of: bundle).components.map(\.name)
        #expect(names == ["Updater", "Login", "Kit"])
    }

    @Test func aComponentsOwnPolicyComesBeforeTheApplications() throws {
        let bundle = try fixture()
        defer { try? FileManager.default.removeItem(at: bundle) }
        let set = set(of: bundle)
        let executable = bundle.path + "/Contents/XPCServices/Updater.xpc/Contents/MacOS/Updater"
        let own = set.entry(forExecutable: executable, in: bundle, host: "update.example", ip: "203.0.113.5", port: 443, transport: .tcp, incoming: false)
        #expect(own?.purpose == "purpose of update.example")
        let inherited = set.entry(forExecutable: executable, in: bundle, host: "app.example", ip: "203.0.113.6", port: 443, transport: .tcp, incoming: false)
        #expect(inherited?.purpose == "purpose of app.example")
        let main = set.entry(forExecutable: bundle.path + "/Contents/MacOS/App", in: bundle, host: "update.example", ip: "203.0.113.5", port: 443, transport: .tcp, incoming: false)
        #expect(main == nil)
    }

    @Test func theInnermostComponentIsChosen() throws {
        let set = InternetAccessPolicySet(components: [
            .init(name: "Kit", relativePath: "Contents/Frameworks/Kit.framework", policy: try #require(InternetAccessPolicy(data: Data(policy("Kit", host: "kit.example").utf8)))),
            .init(name: "Inner", relativePath: "Contents/Frameworks/Kit.framework/Deeper/Inner.xpc", policy: try #require(InternetAccessPolicy(data: Data(policy("Inner", host: "inner.example").utf8)))),
        ])
        let bundle = URL(fileURLWithPath: "/Applications/X.app")
        #expect(set.component(forExecutable: "/Applications/X.app/Contents/Frameworks/Kit.framework/Deeper/Inner.xpc/Contents/MacOS/Inner", in: bundle)?.name == "Inner")
        #expect(set.component(forExecutable: "/Applications/X.app/Contents/Frameworks/Kit.framework/Versions/A/Tool", in: bundle)?.name == "Kit")
        #expect(set.component(forExecutable: "/Applications/X.app/Contents/Frameworks/KitOther.framework/Tool", in: bundle) == nil)
    }

    @Test func unsignedBundlesGiveAnEmptySet() throws {
        let bundle = try fixture()
        defer { try? FileManager.default.removeItem(at: bundle) }
        #expect(InternetAccessPolicyLoader.loadSet(bundle: bundle).isEmpty)
    }

    @Test func theCacheReadsOnceUntilTheBundleChanges() throws {
        let bundle = try fixture()
        defer { try? FileManager.default.removeItem(at: bundle) }
        let seal = bundle.appendingPathComponent("Contents/_CodeSignature")
        try FileManager.default.createDirectory(at: seal, withIntermediateDirectories: true)
        let sealFile = seal.appendingPathComponent("CodeResources")
        try Data("a".utf8).write(to: sealFile)
        final class Counter: @unchecked Sendable { var value = 0 }
        let counter = Counter()
        let cache = InternetAccessPolicyCache { _ in counter.value += 1; return InternetAccessPolicySet() }
        _ = cache.policies(bundle: bundle)
        _ = cache.policies(bundle: bundle)
        #expect(counter.value == 1)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: 3600)], ofItemAtPath: sealFile.path)
        _ = cache.policies(bundle: bundle)
        #expect(counter.value == 2)
    }
}
