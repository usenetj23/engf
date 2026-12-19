import SwiftUI
import ENGFCore

extension AppModel {
    public static let whatWasBlockedWindowID = "what-was-blocked"
}

public struct WhatWasBlockedView: View {
    @Environment(AppModel.self) private var model
    @State private var filter = BlockedFilter()
    @State private var madeByAllowAll: [UUID] = []

    public init() {}

    public var body: some View {
        TimelineView(.everyMinute) { context in
            let listing = BlockedListing(recent: model.recentlyBlocked(), filter: filter)
            VStack(spacing: 0) {
                BlockedHeader(shown: listing.shown, madeByAllowAll: $madeByAllowAll)
                BlockedNotices()
                if listing.hasAny { BlockedFilterBar(filter: $filter) }
                Divider()
                BlockedList(listing: listing, now: context.date)
                Divider()
                PauseBar()
            }
        }
        .frame(minWidth: 520, idealWidth: 600, minHeight: 440, idealHeight: 580)
        .hiddenWhileLocked()
    }

    static func countLine(_ count: Int) -> String {
        switch count {
        case 0: "The last hour"
        case 1: "1 connection in the last hour"
        default: "\(count) connections in the last hour"
        }
    }
}

struct BlockedFilter: Equatable {
    enum Scope: Hashable { case all, browsers }

    var scope = Scope.all
    var search = ""
}

struct BlockedListing {
    enum Content {
        case nothingBlocked
        case noMatch
        case apps([BlockedApp])
    }

    let hasAny: Bool
    let shown: [Connection]

    init(recent: [Connection], filter: BlockedFilter) {
        hasAny = !recent.isEmpty
        shown = AppModel.narrowing(recent, browsersOnly: filter.scope == .browsers, matching: filter.search)
    }

    var content: Content {
        if !hasAny { return .nothingBlocked }
        return shown.isEmpty ? .noMatch : .apps(BlockedApp.grouping(shown))
    }
}

private struct BlockedHeader: View {
    @Environment(AppModel.self) private var model
    let shown: [Connection]
    @Binding var madeByAllowAll: [UUID]

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text("What Was Blocked")
                    .font(.title2.weight(.semibold))
                Text(WhatWasBlockedView.countLine(shown.count))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .tabularNumbers()
            }
            Spacer(minLength: Theme.Spacing.m)
            if !madeByAllowAll.isEmpty {
                Button("Undo") {
                    model.removeRules(madeByAllowAll)
                    madeByAllowAll = []
                }
                .help("Remove the rules made by Allow All")
            }
            Button("Allow All") { madeByAllowAll = model.allowAllBlocked(shown) }
                .glassButton(prominent: true)
                .disabled(shown.isEmpty)
                .help("Allow every connection listed here")
        }
        .padding(Theme.Spacing.l)
    }
}

private struct BlockedFilterBar: View {
    @Binding var filter: BlockedFilter

    var body: some View {
        HStack(spacing: Theme.Spacing.m) {
            Picker("Applications", selection: $filter.scope) {
                Text("All").tag(BlockedFilter.Scope.all)
                Text("Browsers").tag(BlockedFilter.Scope.browsers)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            TextField("Site or application", text: $filter.search)
                .textFieldStyle(.roundedBorder)
        }
        .blockedBandInset()
    }
}

private struct BlockedList: View {
    @Environment(AppModel.self) private var model
    let listing: BlockedListing
    let now: Date

    var body: some View {
        switch listing.content {
        case .nothingBlocked:
            ContentUnavailableView("Nothing was blocked in the last hour", systemImage: "checkmark.shield",
                                   description: Text("Connections eNGF denies show up here."))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .noMatch:
            ContentUnavailableView.search
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .apps(let apps):
            List(apps) { group in
                Section {
                    ForEach(group.connections) { connection in
                        BlockedConnectionRow(connection: connection, now: now) { model.allowBlocked(connection) }
                    }
                } header: {
                    BlockedAppHeader(app: group.app)
                }
            }
            .listStyle(.inset)
        }
    }
}

extension View {
    func blockedBandInset() -> some View {
        padding(.horizontal, Theme.Spacing.l)
            .padding(.bottom, Theme.Spacing.m)
    }
}
