import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Keys at uninstall") struct UninstallKeysTests {
    private func model() throws -> (AppModel, any FeedCredentialStore, any FeedCredentialStore, any FeedCredentialStore) {
        let model = AppModel.preview, ai = InMemoryFeedCredentialStore(), sync = InMemoryFeedCredentialStore(), seal = InMemoryFeedCredentialStore()
        for provider in AIProvider.allCases { try ai.setAPIKey("key", for: AppModel.keyID(provider)) }
        try sync.setAPIKey("key", for: AppModel.syncIdentityKeyID)
        try seal.setAPIKey("seal", for: ConfigurationSeal.account)
        (model.aiCredentials, model.syncKeyStore, model.configurationSealStore) = (ai, sync, seal)
        return (model, ai, sync, seal)
    }

    @Test func deletingTheDataDeletesEveryKey() async throws {
        let (model, ai, sync, seal) = try model()
        _ = await model.removeSystemChanges(keepingData: false)
        #expect(AIProvider.allCases.allSatisfy { ai.apiKey(for: AppModel.keyID($0)) == nil })
        #expect(sync.apiKey(for: AppModel.syncIdentityKeyID) == nil)
        #expect(seal.apiKey(for: ConfigurationSeal.account) == nil)
    }

    @Test func keepingTheDataKeepsTheKeys() async throws {
        let (model, ai, sync, seal) = try model()
        _ = await model.removeSystemChanges(keepingData: true)
        #expect(AIProvider.allCases.allSatisfy { ai.apiKey(for: AppModel.keyID($0)) == "key" })
        #expect(sync.apiKey(for: AppModel.syncIdentityKeyID) == "key" && seal.apiKey(for: ConfigurationSeal.account) == "seal")
    }
}
