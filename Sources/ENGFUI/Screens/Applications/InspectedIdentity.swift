import SwiftUI
import ENGFCore

struct InspectedAppHeader: View {
    let app: AppIdentity
    let isLive: Bool

    var body: some View {
        HStack(spacing: Theme.Spacing.m) {
            AppIconTile(app: app, size: 44)
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                HStack(spacing: Theme.Spacing.xs) {
                    Text(app.name).font(.title3.weight(.semibold)).lineLimit(2)
                    if isLive { LiveDot(size: 7) }
                }
                SigningLabel(signing: app.signing).font(.callout).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
    }
}

struct InspectedAppIdentityCard: View {
    let app: AppIdentity

    var body: some View {
        SectionCard("Identity", symbol: "person.text.rectangle.fill") {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                if let bundleID = app.bundleID { InspectedCode.row("Bundle ID", bundleID) }
                if let helper = app.helperName { KeyValueRow("Helper", helper) }
                if let team = app.signing.teamID { InspectedCode.row("Team ID", team) }
                KeyValueRow("Signing", app.signingSummary)
                InspectedOriginRows(app: app)
                InspectedCode.block("Path", app.path)
                Button("Reveal in Finder", systemImage: "folder") { FinderReveal.reveal(path: app.path) }
                    .disabled(!FinderReveal.exists(app.path))
                    .controlSize(.small)
            }
        }
    }
}

enum InspectedCode {
    static func text(_ value: String) -> Text { Text(value).font(.egMonoSmall) }

    static func row(_ key: String, _ value: String) -> some View {
        KeyValueRow(key) { text(value).textSelection(.enabled) }
    }

    static func block(_ key: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text(key).font(.callout).foregroundStyle(.secondary)
            text(value).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
    }
}
