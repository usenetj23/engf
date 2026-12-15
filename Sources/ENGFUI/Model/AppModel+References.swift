import Foundation
import ENGFCore

extension AppModel {
    func references(to target: ReferenceTarget) -> [Reference] {
        ReferenceFinder.references(to: target, rules: rules, appGroups: appGroups, profiles: profiles, blocklists: blocklists,
                                   settings: settings)
    }
}
