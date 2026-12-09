import Foundation
import Testing
@testable import ENGFUI

@MainActor
@Suite("Starting the app again") struct RelaunchTests {
    @Test func theApplicationAndTheProcessReachTheShellAsArguments() throws {
        let app = URL(fileURLWithPath: "/Applications/Odd \"name\"; rm -rf x.app")
        let process = Relaunch.opener(of: app, after: 4242)
        let arguments = try #require(process.arguments)
        #expect(arguments.count == 4)
        #expect(arguments[0] == "-c" && !arguments[1].contains("Odd"))
        #expect(arguments[2] == "4242" && arguments[3] == app.path)
    }
}
