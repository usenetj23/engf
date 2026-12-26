import Foundation
import Testing
@testable import ENGFCore

@Suite("Name and version of any program") struct ProgramReleaseTests {
    private func inFolder(_ files: [String: Any], _ work: (String) throws -> Void) throws {
        let root = FileManager.default.temporaryDirectory.appending(path: "engf-\(UUID().uuidString)").path + "/"
        defer { try? FileManager.default.removeItem(atPath: root) }
        for (path, content) in files {
            let url = URL(fileURLWithPath: root + path)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            if let text = content as? String { try Data(text.utf8).write(to: url) } else {
                try PropertyListSerialization.data(fromPropertyList: content, format: .xml, options: 0).write(to: url)
            }
        }
        try work(root)
    }

    private func read(_ path: String) -> ProgramRelease? { ProgramRelease.read(AppIdentity(name: "x", path: path, signing: CodeSigning(kind: .unsigned))) }

    @Test func theOutermostApplicationCountsWithItsEngine() throws {
        try inFolder([
            "Code.app/Contents/Info.plist": ["CFBundleIdentifier": "com.example.code", "CFBundleShortVersionString": "1.151.1", "CFBundleVersion": "7"],
            "Code.app/Contents/Frameworks/Electron Framework.framework/Resources/Info.plist": ["CFBundleVersion": "43.8.13"],
            "Code.app/Contents/Frameworks/Code Helper.app/Contents/Info.plist": ["CFBundleShortVersionString": "9"],
            "Zen.app/Contents/Info.plist": ["CFBundleIdentifier": "app.zen", "CFBundleShortVersionString": "1.28b"],
            "Zen.app/Contents/Resources/platform.ini": "[Build]\nBuildID=1\nMilestone=162.0.2\n",
            "Fox.app/Contents/Info.plist": ["CFBundleIdentifier": "org.mozilla.firefox", "CFBundleShortVersionString": "162.0.2"],
            "Fox.app/Contents/Resources/platform.ini": "Milestone=162.0.2\n",
        ]) { root in
            let code = try #require(read(root + "Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"))
            #expect(code.name == "Code" && code.version == "1.151.1" && code.key == "com.example.code")
            #expect(code.engine?.title == "Electron 43.8.13" && code.engine?.package == "electron")
            let zen = try #require(read(root + "Zen.app/Contents/MacOS/zen"))
            #expect(zen.title == "Zen 1.28b" && zen.engine?.title == "Firefox 162.0.2" && zen.engine?.package == nil)
            #expect(read(root + "Fox.app/Contents/MacOS/firefox")?.engine == nil, "Firefox is not built on itself")
        }
    }

    @Test func foldersAndPackagesTellTheVersion() throws {
        try inFolder([
            "lib/node_modules/@scope/tool/package.json": #"{"name":"@scope/tool","version":"2.0.1"}"#,
            "lib/node_modules/secret/package.json": #"{"name":"secret","version":"1.0.0","private":true}"#,
            "lib/node_modules/@fast/darwin-arm64/package.json": #"{"name":"@fast/darwin-arm64","version":"0.25.0","os":["darwin"]}"#,
            "lib/node_modules/fast/package.json": #"{"name":"fast","version":"0.25.1","optionalDependencies":{"@fast/darwin-arm64":"0.25.0"}}"#,
            "lib/node_modules/@lone/darwin-arm64/package.json": #"{"name":"@lone/darwin-arm64","version":"1.0.0","cpu":["arm64"]}"#,
            "lib/node_modules/other/package.json": #"{"name":"else","version":"1.0.0"}"#,
        ]) { root in
            #expect(read(root + "lib/node_modules/@scope/tool/bin/run") == ProgramRelease(name: "@scope/tool", version: "2.0.1", package: "@scope/tool"))
            #expect(read(root + "lib/node_modules/secret/run")?.isPublic == false && read(root + "lib/node_modules/secret/run")?.package == nil)
            #expect(read(root + "lib/node_modules/@fast/darwin-arm64/bin/fast") == ProgramRelease(name: "fast", version: "0.25.1", package: "fast"))
            #expect(read(root + "lib/node_modules/@lone/darwin-arm64/bin/lone")?.isPublic == false, "its own package is not found")
            #expect(read(root + "lib/node_modules/other/run")?.version == nil)
        }
        #expect(read("/Users/me/.local/share/claude/versions/2.1.357") == ProgramRelease(name: "Claude Code", version: "2.1.357", package: "@anthropic-ai/claude-code"))
        #expect(read("/Users/me/x/versions/3.1/bin/x") == ProgramRelease(name: "x", version: "3.1"))
        #expect(ProgramRelease.owners(of: "@openai/codex-darwin-arm64").first == "@openai/codex" && ProgramRelease.owners(of: "@rollup/rollup-darwin-arm64").contains("rollup"))
        for path in ["/Users/jan/versions/2.0/tool", "/Users/jan/versions/2.0/jan", "/Users/me/.rbenv/versions/3.4.1/bin/ruby"] {
            #expect(read(path)?.version == nil && read(path)?.name == (path as NSString).lastPathComponent, "\(path)")
        }
        #expect(read("/Users/me/bin/thing") == ProgramRelease(name: "thing", version: nil))
        #expect(read("/usr/bin/curl") == nil && read("System") == nil)
    }

    @Test func aLanguageIsAskedAboutByItsKnownName() {
        let python = read("/Users/me/.hermes/tools/python-3.14.9+20261021-darwin-arm64/bin/python3.14")
        #expect(python == ProgramRelease(name: "Python", version: "3.14.9", product: NVDProduct(vendor: "python", product: "python")))
    }

    @Test func aHeaderBesideTheProgramTellsItsVersion() throws {
        try inFolder([
            "python/include/python3.13/patchlevel.h": "#define PY_VERSION \"3.13.15\"\n",
            "node/include/node/node_version.h": "#define NODE_MAJOR_VERSION 26\n#define NODE_MINOR_VERSION 15\n#define NODE_PATCH_VERSION 1\n",
        ]) { root in
            func version(_ path: String) -> String? { ProgramVersion.read(AppIdentity(name: "x", path: root + path, signing: CodeSigning(kind: .unsigned)))?.version }
            #expect(version("python/bin/python3.13") == "3.13.15" && version("node/bin/node") == "26.15.1" && version("python/bin/python3.12") == nil)
        }
    }

    @Test(arguments: [("4.2.1 (1234)", "4.2.1"), ("1.0+build", "1.0"), ("1.28b", "1.28b"), ("$(VERSION)", nil), ("", nil), ("0.0.0", nil), ("0.0.1", "0.0.1"), ("beta", nil), ("1:2", nil), ("1.0&x", nil)] as [(String, String?)])
    func onlyAPlainVersionIsSent(_ stated: String, _ version: String?) { #expect(ProgramRelease.version(stated) == version) }
}
