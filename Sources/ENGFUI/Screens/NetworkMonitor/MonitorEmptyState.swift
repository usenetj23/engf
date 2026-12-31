import SwiftUI
import ENGFCore

enum MonitorEmptyReason: Equatable {
    case noConnections
    case outOfRange(TrafficRange)
    case focusedOnSeparator(String)
    case focusedOnRule(String)
    case focusedOnApp(AppRef)
    case noSearchResults(String)
    case filtered
    case viewScope(String)
}

struct MonitorEmptyState: View {
    @Environment(AppModel.self) private var model
    let reason: MonitorEmptyReason

    var body: some View {
        if case .noSearchResults(let term) = reason {
            ContentUnavailableView.search(text: term)
        } else {
            ContentUnavailableView {
                Label(title, systemImage: symbol)
            } description: {
                description
            } actions: {
                action
            }
        }
    }

    private var title: String {
        switch reason {
        case .noConnections: tr("No Connections Yet")
        case .outOfRange: tr("No Connections in This Range")
        case .focusedOnSeparator(let name): tr("No Connections for \(name)")
        case .focusedOnRule: tr("No Connections")
        case .focusedOnApp(let ref): tr("No Connections for \(AppDisplayName.resolve(ref))")
        case .viewScope, .filtered: tr("No Matching Connections")
        case .noSearchResults: ""
        }
    }

    private var symbol: String {
        switch reason {
        case .noConnections: "waveform.path.ecg"
        case .outOfRange: "clock.arrow.circlepath"
        case .focusedOnSeparator, .focusedOnRule, .focusedOnApp: "binoculars"
        case .viewScope: "viewfinder.circle"
        case .filtered: "line.3.horizontal.decrease.circle"
        case .noSearchResults: "magnifyingglass"
        }
    }

    @ViewBuilder private var description: some View {
        switch reason {
        case .noConnections:
            Text(tr("Connections appear here as apps use the network."))
            if model.status != .active { Text(model.status.text) }
        case .outOfRange(let range): Text(tr("Nothing used the network in the \(range.phrase)."))
        case .focusedOnSeparator: Text(tr("No rule in this separator has decided a connection in this range."))
        case .focusedOnRule(let title): Text(tr("\(title) has not decided a connection in this range."))
        case .focusedOnApp(let ref): Text(tr("\(AppDisplayName.resolve(ref)) has not used the network in this range."))
        case .viewScope(let summary): Text(tr("Nothing matches \(summary) in this range."))
        case .filtered: Text(tr("No connections match the current filters."))
        case .noSearchResults: EmptyView()
        }
    }

    @ViewBuilder private var action: some View {
        switch reason {
        case .noConnections, .noSearchResults: EmptyView()
        case .outOfRange(let range):
            if let longer = TrafficRange.monitorRanges.first(where: { $0.duration > range.duration }) {
                Button(tr("Show \(longer.title)")) { model.monitorRange = longer }
            }
        case .focusedOnSeparator: Button(tr("Show All Connections")) { model.monitorFocusSeparator = nil }
        case .focusedOnRule: Button(tr("Show All Connections")) { model.monitorFocusRule = nil }
        case .focusedOnApp: Button(tr("Show All Apps")) { model.monitorFocusApp = nil }
        case .viewScope: Button(tr("Clear Filter")) { model.clearViewScope() }
        case .filtered: Button(tr("Reset Filters")) { model.monitorFilter = MonitorFilter() }
        }
    }
}
