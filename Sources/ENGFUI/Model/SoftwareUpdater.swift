import SwiftUI

@MainActor
public protocol SoftwareUpdater: AnyObject {
    var canCheckForUpdates: Bool { get }
    var automaticallyChecksForUpdates: Bool { get set }
    var automaticallyDownloadsUpdates: Bool { get set }
    var lastUpdateCheckDate: Date? { get }
    var hasBetaVersions: Bool { get }
    var receivesBetaVersions: Bool { get set }
    var readyVersion: String? { get }
    func checkForUpdates()
    func installReadyUpdate()
}

public struct CheckForUpdatesButton: View {
    let updater: any SoftwareUpdater

    public init(updater: any SoftwareUpdater) { self.updater = updater }

    public var body: some View {
        Button(tr("Check for Updates…")) { updater.checkForUpdates() }
            .disabled(!updater.canCheckForUpdates)
    }
}
