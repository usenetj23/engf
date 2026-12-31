import SwiftUI
import ENGFCore

enum SettingsSearch {
    struct Entry: Hashable, Identifiable, Sendable {
        enum Kind: Hashable, Sendable { case section, setting }
        let tab: SettingsTab
        let section: String
        let label: String
        let kind: Kind
        var id: String { "\(tab.rawValue)|\(section)|\(label)" }
        var title: String { trKey(label) }
        var place: String { section.isEmpty || kind == .section ? tab.title : tr("\(tab.title), \(trKey(section))") }
    }

    static let resultLimit = 50

    static func results(for text: String, in entries: [Entry] = index) -> [Entry] {
        let words = text.split(whereSeparator: \.isWhitespace).map { fold(String($0)) }
        guard !words.isEmpty else { return [] }
        let phrase = words.joined(separator: " ")
        let tabs = Dictionary(uniqueKeysWithValues: SettingsTab.allCases.map { tab in
            (tab, fold(Localization.inEnglish { tab.title }) + " " + fold(tab.title))
        })
        var ranked: [(rank: Int, order: Int, entry: Entry)] = []
        for (order, entry) in entries.enumerated() {
            let labels = [fold(entry.label), fold(entry.title)]
            let sections = entry.section.isEmpty ? "" : fold(entry.section) + " " + fold(trKey(entry.section))
            let haystack = labels.joined(separator: " ") + " " + sections + " " + tabs[entry.tab, default: ""]
            guard words.allSatisfy(haystack.contains) else { continue }
            let isInLabel = labels.contains { label in words.allSatisfy(label.contains) }
            let rank = labels.contains { $0.hasPrefix(phrase) } ? 0 : (entry.kind == .section ? 1 : (isInLabel ? 2 : 3))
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
                                Text(entry.title)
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
