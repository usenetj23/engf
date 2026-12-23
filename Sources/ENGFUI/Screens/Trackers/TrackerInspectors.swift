import SwiftUI
import ENGFCore

struct TrackersAppInspector: View {
    @Environment(AppModel.self) private var model
    let entry: AppTrackers?

    var body: some View {
        if let entry {
            Form {
                heading(entry)
                blockingSection(entry.app)
                Section("Trackers") {
                    ForEach(entry.contacts) { TrackerContactRow(contact: $0) }
                }
            }
            .formStyle(.grouped)
        } else {
            TrackerNothingSelected(title: "No App Selected", message: "Select an app to see the trackers it contacted.")
        }
    }

    private func heading(_ entry: AppTrackers) -> some View {
        let trackers = TrackerReport.counted(entry.trackerCount, "tracker", "trackers")
        let companies = TrackerReport.counted(entry.companies.count, "company", "companies")
        return Section {
            HStack(spacing: Theme.Spacing.m) {
                AppIconTile(app: entry.app, size: 36)
                VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                    Text(entry.app.name)
                        .font(.title3.weight(.semibold))
                        .lineLimit(2)
                    Text(trackers + " from " + companies)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
            TrackerFigures(connections: entry.connections, blocked: entry.blocked)
        }
    }

    private func blockingSection(_ app: AppIdentity) -> some View {
        let needed = model.trackerBlocking(for: app).needed
        return Section {
            TrackerBlockSwitch(app: app)
                .infoHelp("Block this app's trackers", more: "The rules go in the “Blocked Trackers” group.")
            if !needed.isEmpty {
                LabeledContent("Needed by the app") {
                    Text(needed.joined(separator: ", ")).foregroundStyle(.secondary)
                }
            }
        }
    }
}

struct TrackersCompanyInspector: View {
    let entry: CompanyTrackers?

    var body: some View {
        if let entry {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                        Text(entry.company)
                            .font(.title3.weight(.semibold))
                        Text(entry.trackers.joined(separator: ", "))
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    LabeledContent("Apps", value: Formatting.count(entry.appCount))
                        .tabularNumbers()
                    TrackerFigures(connections: entry.connections, blocked: entry.blocked)
                }
                ForEach(Self.byApp(entry.contacts), id: \.app.id) { group in
                    Section {
                        ForEach(group.contacts) { TrackerContactRow(contact: $0.contact) }
                        TrackerBlockSwitch(app: group.app)
                    } header: {
                        HStack(spacing: Theme.Spacing.s) {
                            AppIconTile(app: group.app, size: 16)
                            Text(group.app.name)
                        }
                    }
                }
            }
            .formStyle(.grouped)
        } else {
            TrackerNothingSelected(title: "No Company Selected", message: "Select a company to see which apps contacted its trackers.")
        }
    }

    static func byApp(_ contacts: [CompanyTrackers.Contact]) -> [(app: AppIdentity, contacts: [CompanyTrackers.Contact])] {
        var apps: [String: (app: AppIdentity, contacts: [CompanyTrackers.Contact])] = [:]
        for contact in contacts { apps[contact.app.id, default: (contact.app, [])].contacts.append(contact) }
        return apps.values.sorted { $0.app.name.localizedStandardCompare($1.app.name) == .orderedAscending }
    }
}

private struct TrackerNothingSelected: View {
    let title: String
    let message: String

    var body: some View {
        ContentUnavailableView(title, systemImage: Route.trackers.symbolName, description: Text(message))
    }
}

#Preview("App inspector, nothing selected") {
    TrackersAppInspector(entry: nil)
        .environment(AppModel.preview)
        .frame(width: 320, height: 500)
}
