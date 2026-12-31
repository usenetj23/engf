import Foundation
import Synchronization

public enum Localization {
    private struct State {
        var forced: String?
        var bundles: [String: Bundle] = [:]
    }
    private static let state = Mutex(State())

    public static func force(language: String?) { state.withLock { $0.forced = language } }

    public static var language: String {
        taskLanguage ?? state.withLock { $0.forced } ?? Bundle.main.preferredLocalizations.first ?? "en"
    }

    @TaskLocal public static var taskLanguage: String?

    public static func inEnglish<T>(_ body: () throws -> T) rethrows -> T { try $taskLanguage.withValue("en", operation: body) }

    public static var locale: Locale { language == "en" ? Locale(identifier: "en_US") : Locale(identifier: language) }

    public static var comma: String { language.hasPrefix("zh") ? "，" : ", " }
    public static var fullStop: String { language.hasPrefix("zh") ? "。" : "." }

    public static func resourceBundle(named name: String, near anchor: AnyClass) -> Bundle? {
        let file = name + ".bundle"
        let places = [Bundle.main.resourceURL, Bundle.main.bundleURL, Bundle(for: anchor).resourceURL,
                      Bundle(for: anchor).bundleURL.deletingLastPathComponent(), Bundle.main.executableURL?.deletingLastPathComponent()]
        return places.lazy.compactMap { $0 }.compactMap { Bundle(url: $0.appending(path: file, directoryHint: .isDirectory)) }.first
    }

    public static func english(_ value: String.LocalizationValue, in bundle: Bundle?) -> String {
        $taskLanguage.withValue("en") { String(localized: value, bundle: lookup(in: bundle) ?? .main, locale: Locale(identifier: "en_US")) }
    }

    public static func lookup(in bundle: Bundle?) -> Bundle? {
        guard let bundle else { return nil }
        let language = language
        let key = bundle.bundlePath + "|" + language
        if let known = state.withLock({ $0.bundles[key] }) { return known }
        let folders = [language, "en"].compactMap { bundle.url(forResource: $0, withExtension: "lproj") }
        guard let found = folders.lazy.compactMap({ Bundle(url: $0) }).first else { return bundle }
        state.withLock { $0.bundles[key] = found }
        return found
    }
}

private final class CatalogAnchor {}
private let catalog = Localization.resourceBundle(named: "eNGF_ENGFCore", near: CatalogAnchor.self)

func stored(_ value: String.LocalizationValue) -> String {
    Localization.english(value, in: catalog)
}

func tr(_ value: String.LocalizationValue) -> String {
    String(localized: value, bundle: Localization.lookup(in: catalog) ?? .main)
}
