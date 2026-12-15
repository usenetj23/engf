import Foundation
import ENGFCore

public struct SavedSearch: Codable, Hashable, Identifiable, Sendable {
    public var id = UUID()
    public var name: String
    public var query: String
    public var range: TrafficRange?
    var filter: MonitorFilter?
    var scope: ViewScope?

    init(id: UUID = UUID(), name: String, query: String, range: TrafficRange? = nil,
         filter: MonitorFilter? = nil, scope: ViewScope? = nil) {
        self.id = id; self.name = name; self.query = query; self.range = range; self.filter = filter; self.scope = scope
    }

    var details: String {
        var parts: [String] = []
        if let range { parts.append(range.title) }
        if let filter, filter.isActive { parts.append(FilterSummary.text(filter)) }
        if let scope { parts += [scope.app?.name, scope.country?.name].compactMap { $0 } }
        return parts.joined(separator: ", ")
    }
}

extension AppModel {
    static let savedSearchesKey = "engf.monitor.savedSearches"
    static let recentSearchesKey = "engf.monitor.recentSearches"
    static let recentSearchLimit = 10
    static let savedSearchLimit = 100

    func loadMonitorSearches(from defaults: UserDefaults) {
        searchDefaults = defaults
        if let data = defaults.data(forKey: Self.savedSearchesKey),
           let saved = try? JSONDecoder().decode([SavedSearch].self, from: data) {
            savedSearches = Array(saved.prefix(Self.savedSearchLimit))
        }
        recentSearches = Array((defaults.stringArray(forKey: Self.recentSearchesKey) ?? []).prefix(Self.recentSearchLimit))
    }

    var canSaveMonitorSearch: Bool {
        !ConnectionQuery.parse(searchText).isEmpty || monitorFilter.isActive || viewScope.app != nil || viewScope.country != nil
    }

    @discardableResult
    func saveMonitorSearch(name: String, withPeriod: Bool) -> Bool {
        let query = ConnectionQuery.parse(searchText)
        let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard canSaveMonitorSearch, !title.isEmpty else { return false }
        var filter = monitorFilter
        filter.conditions = filter.conditions.filter { !$0.isEmpty }
        let search = SavedSearch(name: title, query: query.text, range: withPeriod ? monitorRange : nil,
                                 filter: filter, scope: viewScope)
        var all = savedSearches.filter { $0.name.caseInsensitiveCompare(title) != .orderedSame }
        all.append(search)
        savedSearches = Array(all.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }.prefix(Self.savedSearchLimit))
        persistMonitorSearches()
        return true
    }

    func applySavedSearch(_ search: SavedSearch) {
        applySavedSettings(of: search)
        searchText = search.query
    }

    func applySavedSettings(of search: SavedSearch) {
        if let range = search.range, monitorRange != range || monitorSpan != nil { monitorSpan = nil; monitorRange = range }
        if let filter = search.filter, monitorFilter != filter { monitorFilter = filter }
        if let scope = search.scope, viewScope != scope { viewScope = scope }
    }

    private static let savedChoicePrefix = "\u{E000}saved:"

    static func savedSearchCompletion(_ search: SavedSearch) -> String { savedChoicePrefix + search.id.uuidString }

    @discardableResult
    func applySavedSearchChoice() -> Bool {
        guard searchText.hasPrefix(Self.savedChoicePrefix) else { return false }
        let id = UUID(uuidString: String(searchText.dropFirst(Self.savedChoicePrefix.count)))
        if let search = savedSearches.first(where: { $0.id == id }) { applySavedSearch(search) } else { searchText = "" }
        return true
    }

    func removeSavedSearch(_ id: UUID) {
        savedSearches.removeAll { $0.id == id }
        persistMonitorSearches()
    }

    func recordRecentSearch(_ text: String) {
        let query = ConnectionQuery.parse(text)
        guard !query.isEmpty else { return }
        var recent = recentSearches.filter { ConnectionQuery.parse($0).key != query.key }
        recent.insert(query.text, at: 0)
        recent = Array(recent.prefix(Self.recentSearchLimit))
        guard recent != recentSearches else { return }
        recentSearches = recent
        persistMonitorSearches()
    }

    func clearRecentSearches() {
        recentSearches = []
        persistMonitorSearches()
    }

    private func persistMonitorSearches() {
        guard let defaults = searchDefaults else { return }
        if let data = try? JSONEncoder().encode(savedSearches) { defaults.set(data, forKey: Self.savedSearchesKey) }
        defaults.set(recentSearches, forKey: Self.recentSearchesKey)
    }
}
