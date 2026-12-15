import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Policy note in an alert") struct AccessPolicyNoteTests {
    private let app = AppIdentity(name: "Notes", bundleID: "com.example.notes", path: "/Applications/Notes.app/Contents/MacOS/Notes",
                                  signing: CodeSigning(kind: .developerID, teamID: "ABCDE12345"))
    private let policy = InternetAccessPolicy(data: Data("""
        {"DeveloperName":"Example Inc.","ApplicationDescription":"d","Connections":[
         {"Host":"sync.example.com","Relevance":"Essential","Purpose":"Syncs notes.","DenyConsequences":"If you deny these connections, notes are not synced."}]}
        """.utf8))

    private func alert(_ host: String) -> PendingAlert {
        PendingAlert(app: app, endpoint: Endpoint(host: host, ip: "203.0.113.5", port: 443, transport: .tcp))
    }

    @Test func aMatchingEntryGivesANoteWithTheConsequences() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.accessPolicies["/Applications/Notes.app"] = .some(InternetAccessPolicySet(app: policy))
        let note = try #require(m.policyNote(for: alert("sync.example.com")))
        #expect(note == PolicyNote(developer: "Example Inc.", purpose: "Syncs notes.", isEssential: true,
                                   denyConsequences: "If you deny these connections, notes are not synced."))
    }

    @Test func anotherHostOrAnApplicationWithoutAPolicyGivesNone() throws {
        let m = AppModel(store: try Store(location: .memory))
        #expect(m.policyNote(for: alert("sync.example.com")) == nil)
        m.accessPolicies["/Applications/Notes.app"] = .some(InternetAccessPolicySet(app: policy))
        #expect(m.policyNote(for: alert("other.example.org")) == nil)
        m.accessPolicies["/Applications/Notes.app"] = .some(InternetAccessPolicySet())
        #expect(m.policyNote(for: alert("sync.example.com")) == nil)
    }

    @Test func anApplicationWithoutAVerifiedSignatureIsNeverLooked() async throws {
        let m = AppModel(store: try Store(location: .memory))
        var unsigned = app
        unsigned.signing = CodeSigning(kind: .adHoc)
        await m.checkAccessPolicy(for: PendingAlert(app: unsigned, endpoint: Endpoint(host: "a.example", ip: "203.0.113.5", port: 443, transport: .tcp)))
        #expect(m.accessPolicies.isEmpty)
    }
}
