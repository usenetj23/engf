import Foundation
import Testing
@testable import ENGFCore

@Suite("Encrypting the saved configuration is a setting") struct EncryptSavedCopyTests {
    @Test func itIsOnByDefaultAndForOlderData() throws {
        #expect(AppSettings().encryptSavedConfiguration)
        #expect(FilterConfiguration().encryptsSavedCopy)
        let settings = try JSONDecoder().decode(AppSettings.self, from: Data("{}".utf8))
        #expect(settings.encryptSavedConfiguration)
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(FilterConfiguration())) as? [String: Any])
        json["encryptsSavedCopy"] = nil
        let old = try JSONDecoder().decode(FilterConfiguration.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(old.encryptsSavedCopy)
    }

    @Test func turningItOffSurvivesEncodingAndChangesWhatIsSent() throws {
        var configuration = FilterConfiguration()
        let on = try JSONEncoder().encode(configuration)
        configuration.encryptsSavedCopy = false
        let off = try JSONEncoder().encode(configuration)
        #expect(try !JSONDecoder().decode(FilterConfiguration.self, from: off).encryptsSavedCopy)
        #expect(ConfigurationWatch.digest(of: on) != ConfigurationWatch.digest(of: off))
    }
}
