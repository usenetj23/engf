import Foundation
import Testing
@testable import ENGFCore

struct HoodWrapperTests {
    @Test func namesTheToolHoodRuns() {
        #expect(HoodWrapper.wrappedTool(["npm", "install", "left-pad"]) == "npm")
        #expect(HoodWrapper.wrappedTool(["hood", "cargo", "add", "serde"]) == "cargo")
        #expect(HoodWrapper.wrappedTool(["/usr/local/bin/hood", "exec", "--", "/usr/local/bin/terraform", "init"]) == "terraform")
        #expect(HoodWrapper.wrappedTool(["hood", "rules", "update"]) == nil)
        #expect(HoodWrapper.wrappedTool([]) == nil)
    }

    @Test func onlyHoodIsAskedAbout() {
        #expect(HoodWrapper.isHood(path: "/Users/x/.local/bin/hood"))
        #expect(!HoodWrapper.isHood(path: "/opt/homebrew/bin/npm"))
        #expect(HoodWrapper.describe(path: "/usr/bin/true", pid: getpid()) == nil)
        #expect(HoodWrapper.describe(path: "/Users/x/.local/bin/hood", pid: getpid()) == nil)
    }

    @Test func startedOnlyWhileHoodRunsAProgram() {
        #expect(HoodWrapper.line(named: "npm", programs: ["/opt/homebrew/bin/node"]) == "npm, which hood started (/opt/homebrew/bin/node)")
        #expect(HoodWrapper.line(named: nil, programs: ["/usr/local/bin/terraform"]) == "terraform, which hood started (/usr/local/bin/terraform)")
        #expect(HoodWrapper.line(named: "npm", programs: []) == "npm, as hood says it runs it")
        #expect(HoodWrapper.line(named: nil, programs: []) == nil)
    }

    @Test func aNameWithHiddenCharactersIsNoName() {
        #expect(HoodWrapper.wrappedTool(["hood", "exec", "/x/np\u{202E}m"]) == nil)
        #expect(HoodWrapper.wrappedTool(["hood", "exec", "/x/npm"]) == "npm")
    }
}
