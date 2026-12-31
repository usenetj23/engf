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
        SectionCard(tr("Identity"), symbol: "person.text.rectangle.fill") {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                if let bundleID = app.bundleID { InspectedCode.row(tr("Bundle ID"), bundleID) }
                if let helper = app.helperName { KeyValueRow(tr("Helper"), helper) }
                if let team = app.signing.teamID { InspectedCode.row(tr("Team ID"), team) }
                KeyValueRow(tr("Signing"), app.signingSummary)
                if let software = MonitoringSoftware(app) {
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Text(tr("Kind of Software")).font(.callout).foregroundStyle(.secondary)
                        Text(software.summary).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                }
                InspectedOriginRows(app: app)
                InspectedCode.block(tr("Path"), app.path)
                Button(tr("Reveal in Finder"), systemImage: "folder") { FinderReveal.reveal(path: app.path) }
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
