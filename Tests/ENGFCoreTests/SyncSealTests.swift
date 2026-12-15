import Foundation
import Testing
@testable import ENGFCore

@Suite("Sealed rule sync") struct SyncSealTests {
    @Test func sealedForTrustedMacsOpensOnlyThere() throws {
        guard #available(macOS 26, *) else { return }
        let a = try SyncIdentity(id: "aaaa"), b = try SyncIdentity(id: "bbbb"), c = try SyncIdentity(id: "cccc")
        let cardA = try a.card(name: "A"), cardB = try b.card(name: "B"), cardC = try c.card(name: "C")
        #expect(cardA.isSelfSigned && cardB.isSelfSigned)
        let plain = Data("rules".utf8)
        let file = try SyncSeal.seal(plain, from: a, to: [cardB])
        #expect(file.range(of: plain) == nil)
        #expect(try SyncSeal.open(file, as: b, trusted: [cardA]).content == plain)
        #expect(throws: SyncSeal.Failure.notForThisMac) { try SyncSeal.open(file, as: c, trusted: [cardA]) }
        #expect(throws: SyncSeal.Failure.untrustedSender) { try SyncSeal.open(file, as: b, trusted: [cardC]) }
        var impostor = cardC; impostor.id = "aaaa"
        #expect(throws: SyncSeal.Failure.badSignature) { try SyncSeal.open(file, as: b, trusted: [impostor]) }
        #expect(throws: SyncSeal.Failure.noRecipients) { try SyncSeal.seal(plain, from: a, to: []) }
    }

    @Test func anyChangeToTheFileIsRefused() throws {
        guard #available(macOS 26, *) else { return }
        let a = try SyncIdentity(id: "aaaa"), b = try SyncIdentity(id: "bbbb")
        let file = try SyncSeal.seal(Data("rules".utf8), from: a, to: [try b.card(name: "B")])
        var envelope = try JSONDecoder().decode(SyncSeal.Envelope.self, from: file)
        envelope.content[envelope.content.count - 1] ^= 1
        let changed = try JSONEncoder().encode(envelope)
        #expect(throws: SyncSeal.Failure.badSignature) { try SyncSeal.open(changed, as: b, trusted: [try a.card(name: "A")]) }
    }

    @Test func identityAndCardSurviveStorage() throws {
        guard #available(macOS 26, *) else { return }
        let a = try SyncIdentity(id: "aaaa")
        let again = try SyncIdentity(stored: a.stored)
        #expect(try again.card(name: "A").sameKeys(as: try a.card(name: "A")))
        var swapped = try a.card(name: "A")
        swapped.agreementKey = try SyncIdentity(id: "x").card(name: "X").agreementKey
        #expect(!swapped.isSelfSigned)
        #expect(try a.card(name: "A").fingerprint.split(separator: " ").count == 5)
    }
}
