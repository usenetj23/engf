import Foundation
import ENGFCore

enum AppLanguage {
    private static let key = "AppleLanguages"

    static func available(in bundle: Bundle = .main) -> [(code: String, name: String)] {
        let codes = Set(bundle.localizations).subtracting(["Base", "en"]).sorted()
        return (["en"] + codes).map { code in
            (code, Locale(identifier: code).localizedString(forIdentifier: code)?.capitalized(with: Locale(identifier: code)) ?? code)
        }
    }

    static func chosen(in defaults: UserDefaults = .standard, domain: String? = Bundle.main.bundleIdentifier,
                       among codes: [String] = available().map(\.code)) -> String? {
        guard let domain, let languages = defaults.persistentDomain(forName: domain)?[key] as? [String], let first = languages.first else { return nil }
        return Bundle.preferredLocalizations(from: codes, forPreferences: [first]).first
    }

    static let atStart = chosen()

    static func choose(_ code: String?, in defaults: UserDefaults = .standard) {
        if let code { defaults.set([code], forKey: key) } else { defaults.removeObject(forKey: key) }
    }
}
