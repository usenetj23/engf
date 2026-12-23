import SwiftUI
import ENGFCore

struct InspectedOriginRows: View {
    let app: AppIdentity
    @State private var origin: ProgramOrigin?

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            if let origin {
                KeyValueRow("Notarization") { Text(origin.notarization.title).help(origin.notarization.reason) }
                if let download = origin.download { KeyValueRow("Downloaded", download.text) }
                if let package = origin.package { packageRows(package) }
            }
        }
        .task(id: app.path + (app.signing.cdhash ?? "")) {
            origin = nil
            let found = await ProgramOrigin.cached(app, isRunning: false)
            if !Task.isCancelled { origin = found }
        }
    }

    @ViewBuilder private func packageRows(_ package: PackageOrigin) -> some View {
        KeyValueRow("Package", package.title)
        if let summary = package.summary { KeyValueRow("Description", summary) }
        if let homepage = package.homepage {
            KeyValueRow("Home page") { Link(homepage.host() ?? homepage.absoluteString, destination: homepage).help(homepage.absoluteString) }
        }
        if let installed = package.installedAt { KeyValueRow("Recorded", installed.formatted(date: .abbreviated, time: .omitted)) }
    }
}
