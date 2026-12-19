import Foundation
import Testing
@testable import ENGFCore

@Suite("App identity storage") struct AppIdentityStorageTests {
    @Test func aCopyIsIndependentOfTheOriginal() {
        let original = Fx.slack
        var copy = original
        #expect(copy.isShared(with: original) && copy == original)
        copy.name = "Other"
        copy.signing.teamID = "ZZZZZZZZZZ"
        copy.groupNames.append("Work")
        #expect(original.name == Fx.slack.name && original.signing.teamID == Fx.slack.signing.teamID)
        #expect(original.groupNames == Fx.slack.groupNames && !copy.isShared(with: original) && copy != original)
        #expect(copy.name == "Other" && copy.signing.teamID == "ZZZZZZZZZZ" && copy.groupNames.last == "Work")
    }

    @Test func aChangeAfterACopyLeavesTheCopyAsItWas() {
        var app = Fx.slack
        app.name = "Unshared"
        let before = app
        app.userID = 501
        #expect(!app.isShared(with: before) && before.userID == nil && app.userID == 501)
    }

    @Test func equalAndHashedByValue() throws {
        let decoded = try JSONDecoder().decode(AppIdentity.self, from: JSONEncoder().encode(Fx.slack))
        #expect(!decoded.isShared(with: Fx.slack) && decoded == Fx.slack && decoded.hashValue == Fx.slack.hashValue)
        #expect(Set([decoded, Fx.slack]).count == 1)
    }

    @Test func encodesAsBefore() throws {
        var app = Fx.slack
        app.startedByPath = "/bin/zsh"
        let object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(app)) as? [String: Any])
        #expect(Set(object.keys).isSuperset(of: ["id", "name", "letter", "tileHex", "path", "signing", "groupNames", "startedByPath"]))
        #expect(object["responsible"] == nil && object["userID"] == nil && object["storage"] == nil)
        let old = ##"{"id":"x","name":"X","letter":"X","tileHex":"#8E8E93","path":"/x","signing":{"kind":"unsigned"},"groupNames":[]}"##
        let read = try JSONDecoder().decode(AppIdentity.self, from: Data(old.utf8))
        #expect(read.id == "x" && read.path == "/x" && read.script == nil && read.signing.kind == .unsigned)
    }
}
