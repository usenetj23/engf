import Foundation
import ENGFCore

private final class CatalogAnchor {}
nonisolated private let catalog = Localization.resourceBundle(named: "eNGF_ENGFUI", near: CatalogAnchor.self)

nonisolated func tr(_ value: String.LocalizationValue) -> String {
    String(localized: value, bundle: Localization.lookup(in: catalog) ?? .main)
}

nonisolated func stored(_ value: String.LocalizationValue) -> String { Localization.english(value, in: catalog) }

nonisolated func trKey(_ key: String) -> String {
    Localization.lookup(in: catalog)?.localizedString(forKey: key, value: key, table: nil) ?? key
}

nonisolated func trResource(_ value: String.LocalizationValue) -> LocalizedStringResource {
    LocalizedStringResource(value, bundle: catalog.map { .atURL($0.bundleURL) } ?? .main)
}
