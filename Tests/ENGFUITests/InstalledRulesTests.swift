import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Rules for installed applications") @MainActor struct InstalledRulesTests {
    @Test func allowsVerifiedDeveloperAppsOnceAsRulesToReview() {
        let model = AppModel.preview
        let signed = AppIdentity(name: "Signed", bundleID: "org.example.signed", path: "/Applications/Signed.app/Contents/MacOS/Signed",
                                 signing: .developer("Example", team: "TEAM123456"))
        let unsigned = AppIdentity(name: "Loose", bundleID: "org.example.loose", path: "/Applications/Loose.app/Contents/MacOS/Loose",
                                   signing: .adHoc)
        let apple = AppIdentity(name: "Mail", bundleID: "com.apple.mail", path: "/System/Applications/Mail.app/Contents/MacOS/Mail",
                                signing: .apple)
        model.addRulesForInstalledApps([signed, unsigned, apple, signed])
        model.addRulesForInstalledApps([signed])
        let made = model.rules.filter(\.isUnapproved)
        #expect(made.count == 1)
        #expect(made.first?.action == .allow && made.first?.condition.direction == .outgoing)
        #expect(made.first?.condition.app == .app(signed.ref()))
    }

    @Test func manyAppsAreOneChangeToUndo() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        model.bootstrapDefaults()
        model.isLoaded = true
        model.observeRuleChange()
        let apps = (0..<5).map { n in
            AppIdentity(name: "App\(n)", bundleID: "org.example.app\(n)", path: "/Applications/App\(n).app/Contents/MacOS/App\(n)",
                        signing: .developer("Example", team: "TEAM123456"))
        }
        model.addRulesForInstalledApps(apps)
        #expect(model.rules.count == 5)
        #expect(Set(model.rules.map(\.sortOrder)).count == 5)
        model.undoRuleChange()
        #expect(model.rules.isEmpty)
    }
}
