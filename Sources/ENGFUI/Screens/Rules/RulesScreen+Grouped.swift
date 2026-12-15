import SwiftUI
import ENGFCore

private enum Column {
    static let enabled: CGFloat = 36
    static let action: CGFloat = 46
    static let port: CGFloat = 70
    static let direction: CGFloat = 60
    static let group: CGFloat = 120
    static let matches: CGFloat = 60
    static let traffic: CGFloat = 110
    static let added: CGFloat = 80
    static let blockRadius: CGFloat = 6
    static let headerLeading: CGFloat = 18
    static let headerTrailing: CGFloat = 34
}

extension RulesScreen {
    func groupedList(rows: [RuleRow], allCount: Int) -> some View {
        VStack(spacing: 0) {
            groupedLine { column in
                switch column {
                case .application: Text("Application")
                case .enabled: Text("On")
                case .action: Text("Action")
                case .server: Text("Server")
                case .port: Text("Port")
                case .direction: Text("Direction")
                case .group: Text("Group")
                case .matches: Text("Matches")
                case .traffic: Text("Traffic")
                case .added: Text("Added")
                }
            }
            .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            .padding(.leading, Column.headerLeading).padding(.trailing, Column.headerTrailing).padding(.vertical, 6)
            Divider()
            List(selection: $selection) {
                ForEach(rows) { row in
                    Group {
                        if let header = row.separator { separatorRow(header) } else { groupedRow(row) }
                    }
                    .draggable(row.isBlocklist && !showsSeparators && !model.isTopToBottom ? ""
                              : row.group?.hiddenIDs.map { RuleDrag.payload($0) } ?? RuleDrag.payload(row.id))
                    .listRowSeparator(.hidden)
                    .listRowBackground(blockBackground(row))
                }
                .dropDestination(for: String.self) { payloads, offset in
                    dropOnList(at: offset, payloads: payloads, rows: rows)
                }
            }
            .listStyle(.inset)
            .ruleListActions(self, rows: rows, allCount: allCount)
        }
        .onWidthChange { applyListWidth($0) }
    }

    private func groupedRow(_ row: RuleRow) -> some View {
        groupedLine { column in
            switch column {
            case .application: applicationCell(row).opacity(row.isInert ? 0.5 : 1)
            case .enabled: enabledCell(row)
            case .action: actionCell(row)
            case .server: serverCell(row)
            case .port: portCell(row)
            case .direction: directionCell(row)
            case .group: groupCell(row)
            case .matches: matchesCell(row)
            case .traffic: trafficCell(row)
            case .added: addedCell(row)
            }
        }
        .frame(minHeight: 24)
    }

    private static let columnTiers: [CGFloat] = [440, 600, 740, 860, 980]
    private static let widthSettleDelay: Duration = .milliseconds(80)

    private func applyListWidth(_ width: CGFloat) {
        let tier = Self.columnTiers.last { $0 <= width } ?? 0
        widthSettle.task?.cancel()
        guard tier != listWidth else { widthSettle.task = nil; return }
        widthSettle.task = Task { @MainActor in
            try? await Task.sleep(for: Self.widthSettleDelay)
            guard !Task.isCancelled else { return }
            listWidth = tier
        }
    }

    private enum GroupedColumn { case application, enabled, action, server, port, direction, group, matches, traffic, added }

    private func groupedLine<Cell: View>(@ViewBuilder cell: @escaping (GroupedColumn) -> Cell) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            cell(.application).frame(minWidth: 90, idealWidth: 200, maxWidth: 240, alignment: .leading)
            cell(.enabled).frame(width: Column.enabled, alignment: .leading)
            cell(.action).frame(width: Column.action, alignment: .leading)
            cell(.server).frame(minWidth: 100, maxWidth: .infinity, alignment: .leading)
            if listWidth >= 440 { cell(.port).frame(width: Column.port, alignment: .leading) }
            if listWidth >= 600 { cell(.direction).frame(width: Column.direction, alignment: .leading) }
            if listWidth >= 740 { cell(.group).frame(width: Column.group, alignment: .leading) }
            if listWidth >= 600 { cell(.matches).frame(width: Column.matches, alignment: .trailing) }
            if listWidth >= 860 { cell(.traffic).frame(width: Column.traffic, alignment: .center) }
            if listWidth >= 980 { cell(.added).frame(width: Column.added, alignment: .trailing) }
        }
        .lineLimit(1)
    }

    @ViewBuilder private func blockBackground(_ row: RuleRow) -> some View {
        if let header = row.separator {
            RoundedRectangle(cornerRadius: Column.blockRadius, style: .continuous)
                .fill(Theme.color(for: header.separator.color).opacity(selection.contains(row.id) ? 0.55 : 0.3))
                .padding(.horizontal, 8)
        } else {
            memberBackground(row)
                .overlay(alignment: .leading) {
                    if let color = row.separatorColor { Theme.color(for: color).frame(width: 3).padding(.leading, 8) }
                }
        }
    }

    private func memberBackground(_ row: RuleRow) -> some View {
        let block = row.group
        let top = block?.isFirst == true ? Column.blockRadius : 0
        let bottom = block?.isLast == true ? Column.blockRadius : 0
        let fill: Color = selection.contains(row.id) ? Color.accentColor.opacity(0.35)
            : block?.isShaded == true ? Color.primary.opacity(0.07) : .clear
        return UnevenRoundedRectangle(topLeadingRadius: top, bottomLeadingRadius: bottom,
                                      bottomTrailingRadius: bottom, topTrailingRadius: top, style: .continuous)
            .fill(fill)
            .padding(.horizontal, 8)
    }
}
