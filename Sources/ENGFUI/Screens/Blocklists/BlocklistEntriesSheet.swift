import ENGFCore
import SwiftUI

struct BlocklistEntriesSheet: View {
    @Environment(AppModel.self) private var model
    let listID: UUID

    @State private var filter = ""
    @State private var matching = 0

    var body: some View {
        let list = model.blocklists.first { $0.id == listID }
        BlocklistSheetLayout {
            header(name: list?.name, total: list?.entries.count ?? 0)
                .padding(Theme.Spacing.l)
            Divider()
            TextListTable(texts: list?.entries.texts ?? TextList(), filter: filter, count: $matching) { code in
                BlocklistEntryKind(code: code)?.title ?? ""
            }
        }
        .listSheetFrame(width: Theme.Sheet.wide, idealHeight: 600)
    }

    private func header(name: String?, total: Int) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 0) {
                Text(name ?? "Entries").font(.headline)
                Text("\(Formatting.count(matching)) of \(Formatting.count(total)) entries")
                    .font(.caption).foregroundStyle(.secondary).tabularNumbers()
            }
            Spacer()
            TextField("Filter entries", text: $filter)
                .textFieldStyle(.roundedBorder)
                .frame(width: 220)
                .accessibilityLabel("Filter entries")
        }
    }
}

struct BlocklistSheetLayout<Content: View>: View {
    @Environment(\.dismiss) private var dismiss
    @ViewBuilder var content: Content

    var body: some View {
        VStack(spacing: 0) {
            content
            Divider()
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.m)
        }
    }
}
