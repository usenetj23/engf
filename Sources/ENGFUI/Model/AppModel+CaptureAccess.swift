import Foundation
import ENGFCore

extension AppModel {
    var captureAccessExtensionPresent: Bool { EndpointIPC.isEmbedded(in: Bundle.main.bundleURL) }

    func captureAccessConfig(ownTeamID: String?) -> CaptureAccessConfig {
        CaptureAccessConfig(mode: settings.captureAccessMode, rules: settings.captureAccessRules,
                            ownTeamID: ownTeamID, ownBundleID: FilterIPC.appBundleID)
    }
}
