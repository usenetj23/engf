import ENGFCore
import SwiftUI

struct BlocklistMatchesSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let list: Blocklist
    @State private var matches: BlocklistMatches?

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                Text(tr("Recorded Connections on “\(list.name)”")).font(.headline)
                if let matches {
                    Text(tr("\(matches.total) of \(Formatting.count(matches.checked)) recorded connections")).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Theme.Spacing.l)
            Divider()
            if let matches { content(matches) } else { ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity) }
            Divider()
            HStack {
                Spacer()
                Button(tr("Close")) { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.m)
        }
        .listSheetFrame(width: Theme.Sheet.wide, idealHeight: 560)
        .task { matches = await model.recordedMatches(of: list) }
    }

    private func content(_ matches: BlocklistMatches) -> some View {
        List(matches.apps) { app in
            DisclosureGroup {
                ForEach(app.examples) { example in
                    HStack {
                        RuleBadge(action: example.action)
                        Text(verbatim: "\(example.target):\(example.port)").font(.egMonoSmall).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Text(verbatim: example.entry).font(.egMonoSmall).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                    }
                }
                if app.count > app.examples.count {
                    Text(tr("\(app.count - app.examples.count) more")).foregroundStyle(.secondary)
                }
            } label: {
                HStack {
                    Text(app.name)
                    Spacer()
                    Text(tr("\(app.count) connections")).tabularNumbers().foregroundStyle(.secondary)
                }
            }
        }
        .overlay { if matches.apps.isEmpty { ContentUnavailableView(tr("No Matches"), systemImage: "checkmark.circle") } }
    }
}
