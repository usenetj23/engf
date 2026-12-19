import SwiftUI

enum SettingsSearch {
    struct Entry: Hashable, Identifiable, Sendable {
        enum Kind: Hashable, Sendable { case section, setting }
        let tab: SettingsTab
        let section: String
        let label: String
        let kind: Kind
        var id: String { "\(tab.rawValue)|\(section)|\(label)" }
        var place: String { section.isEmpty || kind == .section ? tab.title : "\(tab.title), \(section)" }
    }

    static let resultLimit = 50

    static func results(for text: String, in entries: [Entry] = index) -> [Entry] {
        let words = text.split(whereSeparator: \.isWhitespace).map { fold(String($0)) }
        guard !words.isEmpty else { return [] }
        let phrase = words.joined(separator: " ")
        var ranked: [(rank: Int, order: Int, entry: Entry)] = []
        for (order, entry) in entries.enumerated() {
            let label = fold(entry.label)
            let haystack = label + " " + fold(entry.section) + " " + fold(entry.tab.title)
            guard words.allSatisfy(haystack.contains) else { continue }
            let rank = label.hasPrefix(phrase) ? 0 : (entry.kind == .section ? 1 : (words.allSatisfy(label.contains) ? 2 : 3))
            ranked.append((rank, order, entry))
        }
        return ranked.sorted { ($0.rank, $0.order) < ($1.rank, $1.order) }.prefix(resultLimit).map(\.entry)
    }

    static func anchor(_ section: String) -> String { "settings.section." + section }

    private static func fold(_ s: String) -> String {
        s.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil)
    }
}

extension View {
    func settingsAnchor(_ section: String) -> some View { id(SettingsSearch.anchor(section)) }
}

struct SettingsPage<Content: View>: View {
    @Environment(SettingsWindowSizer.self) private var sizer: SettingsWindowSizer?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let tab: SettingsTab
    @Binding var target: SettingsSearch.Entry?
    @ViewBuilder let content: Content

    var body: some View {
        ScrollViewReader { proxy in
            content.onChange(of: target, initial: true) {
                guard let entry = target, entry.tab == tab else { return }
                Task {
                    try? await Task.sleep(for: .milliseconds(80))
                    if !entry.section.isEmpty {
                        withAnimation(Motion.animation(.default, reduceMotion: reduceMotion)) { proxy.scrollTo(SettingsSearch.anchor(entry.section), anchor: .top) }
                    }
                    target = nil
                }
            }
        }
        .onScrollGeometryChange(for: SettingsScrollMetrics.self, of: SettingsScrollMetrics.init) { _, metrics in
            sizer?.report(metrics, from: tab)
        }
    }
}

struct SettingsSearchResults: View {
    @Environment(AppModel.self) private var model
    let query: String
    let choose: (SettingsSearch.Entry) -> Void

    var body: some View {
        let results = SettingsSearch.results(for: query, scope: SettingsSearch.Scope(model))
        Group {
            if results.isEmpty {
                ContentUnavailableView.search(text: query)
            } else {
                List(results) { entry in
                    Button { choose(entry) } label: {
                        Label {
                            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                                Text(entry.label)
                                Text(entry.place).font(.caption).foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: entry.tab.symbolName)
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(.background)
    }
}
