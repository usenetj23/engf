import SwiftUI
import ENGFCore

struct DNSLogView: View {
    @Environment(AppModel.self) private var model
    @State private var snapshot: DNSLogSnapshot?
    @State private var loaded = false
    let search: String
    let refresh: Int

    private var entries: [DNSQueryRecord] {
        let all = (snapshot?.entries ?? []).reversed()
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !query.isEmpty else { return Array(all) }
        return all.filter { $0.name.lowercased().contains(query) || ($0.application ?? "").lowercased().contains(query) }
    }

    var body: some View {
        VStack(spacing: 0) {
            if let snapshot {
                resolverTable(snapshot.resolvers)
                Divider()
                queryTable
            } else if loaded {
                ContentUnavailableView("No DNS Log", systemImage: "network.slash",
                                       description: Text("The filter is not running, or DNS Protection is off."))
            } else {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .toolbar {
            Button("Clear Lookups", systemImage: "trash") {
                model.dnsLogClearer?()
                snapshot = DNSLogSnapshot(entries: [], resolvers: [])
            }
            .disabled(snapshot?.entries.isEmpty != false)
            .help("Forget the lookups kept so far")
        }
        .navigationSubtitle(snapshot.map(Self.subtitle) ?? "")
        .task(id: refresh) {
            while !Task.isCancelled {
                snapshot = await model.dnsLogReader?()
                loaded = true
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    @ViewBuilder private func resolverTable(_ counts: [DNSResolverCount]) -> some View {
        if counts.isEmpty {
            Text("No resolver has answered yet").foregroundStyle(.secondary).padding()
        } else {
            Table(counts) {
                TableColumn("Resolver", value: \.resolver)
                TableColumn("Answered") { Text("\($0.answered)").monospacedDigit() }.width(80)
                TableColumn("Failed") { Text("\($0.failed)").monospacedDigit() }.width(80)
                TableColumn("Average") { count in
                    Text(count.averageMilliseconds.map { "\($0) ms" } ?? "").monospacedDigit()
                }.width(90)
            }
            .frame(height: min(CGFloat(counts.count) * 28 + 36, 160))
        }
    }

    private var queryTable: some View {
        Table(entries) {
            TableColumn("Time") { Text($0.time.formatted(date: .omitted, time: .standard)).monospacedDigit() }.width(80)
            TableColumn("Name") { Text($0.name).lineLimit(1).truncationMode(.middle) }
            TableColumn("Type") { Text($0.type) }.width(60)
            TableColumn("Application") { Text($0.application ?? "").lineLimit(1) }
            TableColumn("Result") { record in
                Text(record.wouldBlock == nil ? Self.title(record.result) : "Would block")
                    .help(record.wouldBlock.map { "Report only: \($0) would have refused this name. It was answered." } ?? "")
            }.width(80)
            TableColumn("Resolver") { Text($0.resolver ?? "").lineLimit(1) }
            TableColumn("Time (ms)") { Text($0.milliseconds.map(String.init) ?? "").monospacedDigit() }.width(70)
        }
    }

    static func subtitle(_ snapshot: DNSLogSnapshot) -> String {
        let lookups = "\(Formatting.count(snapshot.entries.count)) lookups"
        guard let cache = snapshot.cache, cache.hits + cache.coalesced > 0 else { return lookups }
        return "\(lookups), \(Formatting.count(cache.hits)) from cache, \(Formatting.count(cache.coalesced)) merged"
    }

    static func title(_ result: DNSQueryRecord.Result) -> String {
        switch result {
        case .answered: "Answered"
        case .blocked: "Blocked"
        case .overridden: "Overridden"
        case .failed: "Failed"
        case .refused: "Refused"
        case .cached: "Cached"
        }
    }
}

extension DNSQueryRecord: Identifiable {
    public var id: String { "\(time.timeIntervalSince1970)|\(name)|\(type)|\(application ?? "")|\(resolver ?? "")" }
}

extension DNSResolverCount: Identifiable {
    public var id: String { resolver }
}
