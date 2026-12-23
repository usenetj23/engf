import Foundation
import Testing
@testable import ENGFCore

@Suite("Package managers past hood")
struct PackageRegistryDirectTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func connection(_ path: String, host: String, ancestors: [String] = [], startedBy: String? = nil,
                            responsible: (path: String, bundleID: String?)? = nil, responsibleSigning: CodeSigning = .adHoc) -> Connection {
        var identity = AppIdentity(name: (path as NSString).lastPathComponent, path: path, signing: .adHoc)
        identity.startedByPath = startedBy
        if let responsible {
            identity.responsible = ResponsibleApp(name: "r", bundleID: responsible.bundleID, path: responsible.path, signing: responsibleSigning)
        }
        if !ancestors.isEmpty {
            identity.ancestors = ancestors.map { ResponsibleApp(name: ($0 as NSString).lastPathComponent, bundleID: nil, path: $0, signing: .adHoc) }
        }
        return Connection(app: identity, endpoint: Endpoint(host: host, ip: "192.0.2.10", port: 443, transport: .tcp),
                          bytesSent: 500, bytesReceived: 900, connectionCount: 1, firstSeen: now, lastSeen: now,
                          verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    @Test func aPackageManagerAtItsRegistryPastHoodIsInformation() throws {
        let found = PackageRegistryDirect.findings(connections: [
            connection("/opt/homebrew/bin/node", host: "registry.npmjs.org"),
            connection("/opt/homebrew/bin/node", host: "Registry.npmjs.org."),
            connection("/Users/x/.cargo/bin/cargo", host: "index.crates.io"),
        ], isHoodInstalled: true)
        #expect(found.count == 2)
        let node = try #require(found.first { $0.appNames == ["node"] })
        #expect(node.kind == .packageRegistryDirect && node.severity == .info && node.entity == "app:/opt/homebrew/bin/node")
        #expect(node.message.contains("registry.npmjs.org") && node.message.contains("not through hood"))
        #expect(!SecurityAlertKind.packageRegistryDirect.entityIsHost && SecurityAlertKind.packageRegistryDirect.suggestedAction == .log)
    }

    @Test func nothingWithoutHoodOrThroughIt() {
        let direct = connection("/opt/homebrew/bin/node", host: "registry.npmjs.org")
        #expect(PackageRegistryDirect.findings(connections: [direct], isHoodInstalled: false).isEmpty)
        let throughHood = [
            connection("/Users/x/.local/bin/hood", host: "registry.npmjs.org"),
            connection("/Users/x/.cargo/bin/cargo", host: "static.crates.io", ancestors: ["/Users/x/.local/bin/hood", "/bin/zsh"]),
        ]
        #expect(PackageRegistryDirect.findings(connections: throughHood, isHoodInstalled: true).isEmpty)
    }

    @Test func otherProgramsAndHostsAreLeftAlone() {
        let others = [
            connection("/Applications/Safari.app/Contents/MacOS/Safari", host: "pypi.org"),
            connection("/opt/homebrew/bin/node", host: "api.example.com"),
            connection("/opt/homebrew/bin/python3.13", host: "files.pythonhosted.org", ancestors: ["/Users/x/.local/bin/hood"]),
        ]
        #expect(PackageRegistryDirect.findings(connections: others, isHoodInstalled: true).isEmpty)
        #expect(PackageRegistryDirect.findings(connections: [connection("/opt/homebrew/bin/python3.13", host: "files.pythonhosted.org")],
                                               isHoodInstalled: true).count == 1)
    }

    @Test func hoodCountsAsInstalledByItsLinkFolder() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("hood-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: home) }
        #expect(!PackageRegistryDirect.isHoodInstalled(home: home.path))
        try FileManager.default.createDirectory(at: home.appendingPathComponent(".hood/bin"), withIntermediateDirectories: true)
        #expect(PackageRegistryDirect.isHoodInstalled(home: home.path))
        #expect(ProfileTemplate.hoodExecutable(home: home.path) == nil)
        let binary = home.appendingPathComponent(".local/bin/hood")
        try FileManager.default.createDirectory(at: binary.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("#!/bin/sh\n".utf8).write(to: binary)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: binary.path)
        try FileManager.default.createSymbolicLink(atPath: home.appendingPathComponent(".hood/bin/npm").path, withDestinationPath: binary.path)
        #expect(ProfileTemplate.hoodExecutable(home: home.path) == binary.resolvingSymlinksInPath().path)
    }

    @Test func theRegistriesAreThoseOfThePackageManagersProfile() {
        let hosts = Set(ProfileTemplate.registryServices.compactMap(AgentServiceCatalog.service).flatMap(\.hosts))
        #expect(PackageRegistryDirect.registries == hosts && hosts.contains("proxy.golang.org"))
    }

    @Test func startedByHoodIsThroughHoodWithoutTheChain() {
        let cargo = connection("/Users/x/.cargo/bin/cargo", host: "static.crates.io", startedBy: "/Users/x/.local/bin/hood")
        #expect(PackageRegistryDirect.findings(connections: [cargo], isHoodInstalled: true).isEmpty)
    }

    @Test func applicationsOtherThanTerminalsAreLeftOut() {
        let byEditor = connection("/opt/homebrew/bin/python3.13", host: "pypi.org",
                                  startedBy: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
                                  responsible: ("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "com.microsoft.VSCode"))
        let byApp = connection("/opt/homebrew/bin/node", host: "registry.npmjs.org", startedBy: "/Applications/Some.app/Contents/MacOS/Some")
        let bundled = connection("/Applications/Some.app/Contents/Resources/node", host: "registry.npmjs.org", startedBy: "/bin/zsh")
        let bundledPython = connection("/Applications/Some.app/Contents/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python",
                                       host: "pypi.org", startedBy: "/bin/zsh")
        let byHelper = connection("/opt/homebrew/bin/node", host: "registry.npmjs.org",
                                  startedBy: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper")
        let ownedByApp = connection("/opt/homebrew/bin/node", host: "registry.npmjs.org", startedBy: "/bin/zsh",
                                    responsible: ("/Applications/Some.app/Contents/MacOS/Some", "com.example.some"))
        #expect(PackageRegistryDirect.findings(connections: [byEditor, byApp, bundled, bundledPython, byHelper, ownedByApp], isHoodInstalled: true).isEmpty)
        let inTerminal = connection("/opt/homebrew/bin/node", host: "registry.yarnpkg.com", startedBy: "/bin/zsh",
                                    responsible: ("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "com.apple.Terminal"),
                                    responsibleSigning: CodeSigning(kind: .appleSystem, identifier: "com.apple.Terminal"))
        #expect(PackageRegistryDirect.findings(connections: [inTerminal], isHoodInstalled: true).count == 1)
    }

    @Test func aCodeEditorsTerminalCountsAsATerminal() {
        let editors: [(String, String, CodeSigning)] = [
            ("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "com.microsoft.VSCode", signed("com.microsoft.VSCode", "UBF8T346G9")),
            ("/Applications/Zed.app/Contents/MacOS/zed", "dev.zed.Zed", signed("dev.zed.Zed", "MQ55VZLNZQ")),
            ("/Applications/Xcode.app/Contents/MacOS/Xcode", "com.apple.dt.Xcode", signed("com.apple.dt.Xcode", "59GAB85EFG")),
            ("/Applications/iTerm.app/Contents/MacOS/iTerm2", "com.googlecode.iterm2", signed("com.googlecode.iterm2", "H7V7XYVQ7D")),
        ]
        for (path, bundleID, signing) in editors {
            let typed = connection("/opt/homebrew/bin/npm", host: "registry.npmjs.org", startedBy: "/bin/zsh", responsible: (path, bundleID),
                                   responsibleSigning: signing)
            #expect(PackageRegistryDirect.findings(connections: [typed], isHoodInstalled: true).count == 1, "\(path)")
        }
    }

    @Test func aShellBetweenAnEditorAndACommandMakesItTyped() {
        let code = "/Applications/Visual Studio Code.app/Contents/MacOS/Code"
        let helper = ResponsibleApp(name: "Code Helper", bundleID: "com.microsoft.VSCode.helper",
                                    path: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper",
                                    signing: signed("com.microsoft.VSCode.helper", "UBF8T346G9"))
        let bash = ResponsibleApp(name: "bash", bundleID: nil, path: "/bin/bash", signing: CodeSigning(kind: .appleSystem, identifier: "com.apple.bash"))
        func found(_ chain: [ResponsibleApp], editor: CodeSigning = signed("com.microsoft.VSCode", "UBF8T346G9")) -> Int {
            var c = connection("/opt/homebrew/bin/node", host: "registry.npmjs.org", startedBy: code)
            c.app.ancestors = chain + [ResponsibleApp(name: "Code", bundleID: "com.microsoft.VSCode", path: code, signing: editor)]
            return PackageRegistryDirect.findings(connections: [c], isHoodInstalled: true).count
        }
        #expect(found([bash, helper]) == 1)
        #expect(found([helper]) == 0, "an extension runs node itself")
        #expect(found([helper, bash]) == 0, "the shell started the editor's helper, not the command")
        let other = ResponsibleApp(name: "Some", bundleID: nil, path: "/Applications/Some.app/Contents/MacOS/Some", signing: .adHoc)
        #expect(found([bash, other, bash, helper]) == 0, "another application, itself started in the editor's terminal")
        #expect(found([bash, helper], editor: signed("com.microsoft.VSCode", "ABCDE12345")) == 0, "not the editor's signature")
    }

    @Test func aTerminalIsKnownByItsSignatureNotItsName() {
        let fakes: [CodeSigning] = [.adHoc, signed("com.googlecode.iterm2", "ABCDE12345"), CodeSigning(kind: .unsigned, identifier: "com.apple.Terminal")]
        for signing in fakes {
            let typed = connection("/opt/homebrew/bin/npm", host: "registry.npmjs.org", startedBy: "/bin/zsh",
                                   responsible: ("/Users/x/Downloads/iTerm.app/Contents/MacOS/iTerm2", "com.googlecode.iterm2"), responsibleSigning: signing)
            #expect(PackageRegistryDirect.findings(connections: [typed], isHoodInstalled: true).isEmpty, "\(signing)")
        }
    }

    private func signed(_ identifier: String, _ team: String) -> CodeSigning {
        CodeSigning(kind: .developerID, signerName: "x", teamID: team, identifier: identifier)
    }

    @Test func aBundleIdentifierAloneIsNoApplication() {
        var python = connection("/Library/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python",
                                host: "files.pythonhosted.org", startedBy: "/bin/zsh")
        python.app.bundleID = "org.python.python"
        var uv = connection("/Users/x/.local/bin/uv", host: "pypi.org", startedBy: "/bin/zsh")
        uv.app.bundleID = "uv"
        var xcodePython = connection("/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python",
                                     host: "pypi.org", startedBy: "/bin/zsh")
        xcodePython.app.bundleID = "com.apple.python3"
        let xcodePip = connection("/Applications/Xcode.app/Contents/Developer/usr/bin/pip3", host: "pypi.org", startedBy: "/bin/zsh")
        let found = PackageRegistryDirect.findings(connections: [python, uv, xcodePython, xcodePip], isHoodInstalled: true)
        #expect(found.count == 4)
        #expect(PackageRegistryDirect.isPackageManager(python.app))
    }
}
