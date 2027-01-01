import Darwin
import Foundation
import Testing
@testable import ENGFCore

@Suite struct AppIdentityDifferentialTests {
    static func programs(limit: Int) -> [String] {
        let manager = FileManager.default
        var found: [String] = ["/usr/bin/true", "/usr/bin/curl", "/usr/libexec/nsurlsessiond", "/bin/ls"]
        for folder in ["/Applications", "/System/Applications", "/System/Applications/Utilities"] {
            for app in ((try? manager.contentsOfDirectory(atPath: folder)) ?? []).sorted() where app.hasSuffix(".app") {
                let contents = "\(folder)/\(app)/Contents"
                for program in ((try? manager.contentsOfDirectory(atPath: contents + "/MacOS")) ?? []).prefix(2) {
                    found.append("\(contents)/MacOS/\(program)")
                }
                let nested = manager.enumerator(atPath: contents)
                var extra = 0
                while extra < 3, let item = nested?.nextObject() as? String {
                    let isProgram = item.contains("/MacOS/") || item.contains("Developer/usr/bin/") || item.contains("Resources/bin/")
                    guard isProgram, !item.hasPrefix("MacOS/"), manager.isExecutableFile(atPath: "\(contents)/\(item)") else { continue }
                    var isFolder: ObjCBool = false
                    guard manager.fileExists(atPath: "\(contents)/\(item)", isDirectory: &isFolder), !isFolder.boolValue else { continue }
                    found.append("\(contents)/\(item)")
                    extra += 1
                }
                if found.count >= limit { return found }
            }
        }
        return found
    }

    @Test func programsOfThisMacAreIdentifiedAsBefore() {
        let ours = AppIdentityResolver(), theirs = ReferenceAppIdentityResolver()
        let paths = Self.programs(limit: 120)
        #expect(paths.count > 10)
        for path in paths {
            if BundlePlace(path: path).isTool, theirs.identity(executablePath: path).containerBundleID == nil {
                #expect(BundlePlace.isGeneralTool((path as NSString).lastPathComponent), "\(path)")
                continue
            }
            var identity = ours.identity(executablePath: path)
            let former = theirs.identity(executablePath: path)
            if identity.signing.identifier != former.signing.identifier {
                #expect(identity.signing.cdhash.flatMap { CodeSignature.onDisk(path, holding: $0) } == identity.signing, "\(path)")
                #expect(BundlePlace.owner(of: path)?.isMain != true, "\(path)")
                identity.signing.identifier = former.signing.identifier
            }
            #expect(identity == former, "\(path)")
            #expect(AppIdentityResolver.codeHashes(executablePath: path) == ReferenceAppIdentityResolver.codeHashes(executablePath: path), "\(path)")
            #expect(AppIdentityResolver.codeHash(executablePath: path) == ReferenceAppIdentityResolver.codeHash(executablePath: path), "\(path)")
            let owner = AppIdentityResolver.owningApplication(executablePath: path)
            let formerOwner = ReferenceAppIdentityResolver.owningApplication(executablePath: path)
            #expect(owner?.bundleID == formerOwner?.bundleID && owner?.isMain == formerOwner?.isMain, "\(path)")
        }
    }

    @Test func pathsThatAreNotThereAndRunningProcesses() {
        let ours = AppIdentityResolver(), theirs = ReferenceAppIdentityResolver()
        for path in ["/nonexistent/Tool.app/Contents/MacOS/Tool", "/Applications/Missing.app/Contents/Resources/bin/x", "/tmp", "relative/tool",
                     "/a.APP/b.appex/Contents/MacOS/c", "/x.framework/Versions/A/Helpers/y.app/Contents/MacOS/y"] {
            #expect(ours.identity(executablePath: path) == theirs.identity(executablePath: path), "\(path)")
        }
        func unclaimed(_ app: AppIdentity?) -> AppIdentity? {
            var app = app
            app?.signing.claimed = nil
            return app
        }
        #expect(unclaimed(ours.identity(pid: getpid(), fallbackName: "x")) == theirs.identity(pid: getpid(), fallbackName: "x"))
        #expect(ours.identity(pid: 999_999, fallbackName: "gone") == theirs.identity(pid: 999_999, fallbackName: "gone"))
        #expect(unclaimed(ours.runningIdentity(pid: getpid())) == theirs.runningIdentity(pid: getpid()))
        var responsible = ours.responsibleApp(for: getpid())
        responsible?.signing.claimed = nil
        #expect(responsible == theirs.responsibleApp(for: getpid()))
    }

    @Test func tilesAsBefore() {
        var random = SystemRandomNumberGenerator()
        for key in ["", "com.apple.Safari", "/usr/bin/curl", "ünïcode ✓"] + (0..<2_000).map({ _ in String(UInt64.random(in: 0...UInt64.max, using: &random), radix: 36) }) {
            #expect(AppIdentityResolver.tileHex(for: key) == ReferenceAppIdentityResolver.tileHex(for: key), "\(key)")
        }
    }

    @Test func signerNames() {
        #expect(CodeSignature.signer("Developer ID Application: Example, Inc. (ABCDE12345)") == "Example, Inc.")
        #expect(CodeSignature.signer("Apple Development: a@b.c (X)") == "a@b.c")
        #expect(CodeSignature.signer("Plain") == "Plain")
        #expect(CodeSignature.signer(": ") == nil)
        #expect(CodeSignature.hex([0, 0xab, 0x0f]) == "00ab0f")
    }
}
