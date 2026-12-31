import Foundation
@testable import ENGFCore
@testable import ENGFUI

extension AppModel {
    func put(schedules: [Schedule]? = nil, portGroups: [PortGroup]? = nil, appGroups: [AppGroup]? = nil, hostGroups: [HostGroup]? = nil) {
        func put(_ items: [some LiveSetupItem]?, _ kind: LiveSetup.Kind) {
            guard let items else { return }
            if let revision = unwrittenSetup()?.revision { liveSetup.written(kind, revision) }
            guard let saved = try? JSONEncoder().encode(items), (try? takeSaved(kind, saved, count: items.count)) != nil else { preconditionFailure("the library takes what is saved") }
        }
        put(schedules, .schedules); put(portGroups, .portGroups); put(appGroups, .appGroups); put(hostGroups, .hostGroups)
    }
}
