import AppKit
import ENGFCore
import SwiftUI

struct BlocklistTable: View {
    @Environment(AppModel.self) private var model
    let lists: [Blocklist]
    @Binding var selection: UUID?
    var onRemove: (UUID) -> Void
    var onShowDetails: (UUID) -> Void

    @State private var whereUsed: WhereUsedItem?

    var body: some View {
        ListTable(lists, name: "blocklists", label: tr("Blocklists"), columns: columns, fill: "list", selection: $selection.asSet(), rowHeight: 38,
                  delete: removeSelected, perform: { _, list in model.toggleBlocklist(list.id, by: .window) }, open: { onShowDetails($0.id) }, menu: menu)
            .overlay {
                if lists.isEmpty { ContentUnavailableView.search(text: model.searchText) }
            }
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .sheet(item: $whereUsed) { WhereUsedSheet(title: $0.title, target: $0.target) }
    }

    private func removeSelected() {
        guard let list = model.blocklists.first(where: { $0.id == model.selectedBlocklistID }), !list.isBuiltIn else { return }
        onRemove(list.id)
    }


    private static func ink(_ list: Blocklist) -> NSColor { list.status == .off ? .secondaryLabelColor : .labelColor }

    private var columns: [OutlineColumn<Blocklist>] {
        [
            OutlineColumn(id: "on", title: tr("On##column"), ideal: 44, order: nil) { list in
                .checkbox(list.isEnabled, .init(id: "on", label: tr("Enable \(list.name)")))
            },
            OutlineColumn(id: "list", title: tr("List"), ideal: 260, min: 150, order: KeyPathComparator(\.name)) { list in
                let lines: [CellContent.Line] = [.init(text: list.name, color: Self.ink(list), isTitle: true), .init(text: list.sourceDescription)]
                return CellContent(parts: [.lines(lines)], help: tr("\(list.name)\n\(list.sourceDescription)"))
            },
            OutlineColumn(id: "contains", title: tr("Contains"), ideal: 110, min: 70, order: nil) { list in
                .text(BlocklistKindsCache.kinds(for: list), color: Self.ink(list))
            },
            OutlineColumn(id: "source", title: tr("Source"), ideal: 110, min: 76, order: KeyPathComparator(\.sourceTitle)) { list in
                CellContent(parts: [.symbol(list.sourceSymbol, color: Self.ink(list)), .text(list.sourceTitle, color: Self.ink(list))])
            },
            OutlineColumn(id: "entries", title: tr("Entries"), ideal: 80, min: 56, isTrailing: true, order: KeyPathComparator(\.entryCount)) { list in
                .number(Formatting.count(list.entryCount), color: Self.ink(list))
            },
            OutlineColumn(id: "updated", title: tr("Updated"), ideal: 130, min: 76, order: KeyPathComparator(\.updatedAt)) { list in
                .text(list.updatedText, color: Self.ink(list))
            },
            OutlineColumn(id: "blocked", title: tr("Blocked"), ideal: 70, min: 56, isTrailing: true, order: KeyPathComparator(\.blockedToday)) { list in
                let wouldHave = tr("Connections this list would have blocked today. Report only: they were allowed.")
                return .number(list.status == .off ? tr("Off##rule") : Formatting.count(list.blockedToday), color: Self.ink(list),
                               help: list.isReportOnly ? wouldHave : nil)
            },
            OutlineColumn(id: "status", title: tr("Status"), ideal: 110, min: 76, order: KeyPathComparator(\.statusTitle)) { list in
                let isWaiting = model.stagedBlocklistUpdates[list.id] != nil
                let tag = isWaiting ? TagLabel(tr("Update waiting"), tone: .warning) : TagLabel(list.statusTitle, tone: list.statusTone)
                return CellContent(parts: [.tag(tag.text, color: NSColor(tag.color))])
            },
        ]
    }


    @ViewBuilder private func menu(for ids: Set<UUID>) -> some View {
        if let list = ids.first.flatMap({ id in model.blocklists.first { $0.id == id } }) {
            Button(list.isEnabled ? tr("Disable") : tr("Enable")) { model.toggleBlocklist(list.id, by: .window) }
            if !list.isReportOnly {
                Button(tr("Report Only")) { model.setBlocklistStatus(list.id, .reportOnly, by: .window) }
            }
            Button(tr("Show Details")) { onShowDetails(list.id) }
            if model.stagedBlocklistUpdates[list.id] != nil {
                Button(tr("Review Update…")) { model.reviewedBlocklistID = list.id }
            }
            Button(tr("Where Used…")) { whereUsed = WhereUsedItem(title: list.name, target: .blocklist(list.id)) }
            ForEach([BlocklistCommand.revealFile, .update].filter { $0.isOffered(by: list) }, id: \.self) {
                BlocklistCommandButton(command: $0, list: list, isMenuItem: true, onRemove: onRemove)
            }
            if BlocklistCommand.remove.isOffered(by: list) {
                Divider()
                BlocklistCommandButton(command: .remove, list: list, isMenuItem: true, onRemove: onRemove)
            }
        }
    }
}
