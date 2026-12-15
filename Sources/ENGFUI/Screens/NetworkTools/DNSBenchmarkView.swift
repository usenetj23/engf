import SwiftUI
import ENGFCore

struct DNSBenchmarkView: View {
    @Environment(AppModel.self) private var model
    @Bindable var benchmark: DNSBenchmarkModel
    @State private var sortOrder = [KeyPathComparator(\DNSBenchmarkResult.sortMedian)]

    var body: some View {
        VSplitView {
            resolvers
            results.frame(minHeight: 200)
        }
        .onAppear { benchmark.refreshSystemResolvers() }
    }

    private var resolvers: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            List(benchmark.candidates) { candidate in
                HStack {
                    Toggle(isOn: Binding(get: { benchmark.isChosen(candidate) }, set: { benchmark.setChosen(candidate, $0) })) {
                        Text(candidate.name)
                    }
                    .disabled(benchmark.isRunning)
                    .help("Include \(candidate.name) when the test runs. Its queries go to \(candidate.address).")
                    Spacer()
                    Text(candidate.transport).foregroundStyle(.secondary)
                    if candidate.source == .custom {
                        Button("Remove", systemImage: "minus.circle") { benchmark.removeCustom(candidate) }
                            .labelStyle(.iconOnly)
                            .buttonStyle(.borderless)
                            .disabled(benchmark.isRunning)
                            .help("Remove this resolver from the list")
                    }
                }
                .help(candidate.address)
            }
            .frame(minHeight: 120, idealHeight: 260)
            HStack {
                TextField("Add resolver", text: $benchmark.newAddress, prompt: Text("1.1.1.1, host:853 or https://host/dns-query"))
                    .onSubmit { benchmark.addNewAddress() }
                    .frame(maxWidth: 360)
                    .help("A plain address, a DNS over TLS host with port 853, or a DNS over HTTPS address")
                Button("Add") { benchmark.addNewAddress() }
                    .disabled(benchmark.newAddress.trimmingCharacters(in: .whitespaces).isEmpty)
                if let rejected = benchmark.rejectedAddress {
                    Text("Not a resolver address: \(rejected)").foregroundStyle(Theme.denied).lineLimit(1)
                }
                Spacer()
                Button("Choose All") { benchmark.candidates.forEach { benchmark.setChosen($0, true) } }
                    .disabled(benchmark.isRunning)
                    .help("Measure every resolver in the list")
                Button("Choose None") { benchmark.candidates.forEach { benchmark.setChosen($0, false) } }
                    .disabled(benchmark.isRunning)
                    .help("Clear the list, then tick the resolvers to compare")
                Toggle("Connect time", isOn: $benchmark.includesConnectTime)
                    .disabled(benchmark.isRunning)
                    .help("Also connect to port 443 of the first address each resolver returns for three well known sites, to show which resolver leads to the closer server")
                if benchmark.isRunning {
                    ProgressView(value: Double(benchmark.finished), total: Double(max(benchmark.total, 1)))
                        .frame(width: 120)
                    Button("Stop") { benchmark.stop() }
                        .help("Stop sending queries")
                } else {
                    Button("Run") { benchmark.run() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(benchmark.chosen.isEmpty)
                        .help("Send the test queries to the chosen resolvers. The names are fixed; none comes from your history.")
                }
            }
        }
        .padding(Theme.Spacing.l)
    }

    private var results: some View {
        Table(benchmark.results.sorted(using: sortOrder), sortOrder: $sortOrder) {
            TableColumn("Resolver") { row in
                Text(row.candidate.name).lineLimit(1).truncationMode(.middle)
            }
            .width(min: 140, ideal: 200)
            TableColumn("Type") { Text($0.candidate.transport) }
                .width(min: 40, ideal: 50)
            TableColumn("Median", value: \.sortMedian) { Text(LatencyFormat.milliseconds($0.uncached.median)).tabularNumbers() }
                .width(min: 70, ideal: 80)
            TableColumn("Cached", value: \.sortCachedMedian) { Text(LatencyFormat.milliseconds($0.cached.median)).tabularNumbers() }
                .width(min: 70, ideal: 80)
            TableColumn("Worst", value: \.sortWorst) { Text(LatencyFormat.milliseconds($0.uncached.worst)).tabularNumbers() }
                .width(min: 70, ideal: 80)
            TableColumn("Jitter", value: \.sortJitter) { Text(LatencyFormat.milliseconds($0.uncached.jitter)).tabularNumbers() }
                .width(min: 70, ideal: 80)
            TableColumn("Connect", value: \.sortConnect) { row in
                Text(row.connect == nil ? "-" : LatencyFormat.milliseconds(row.connect?.median)).tabularNumbers()
            }
            .width(min: 70, ideal: 80)
            TableColumn("Failures") { row in
                Text("\(row.failures) of \(row.attempts)")
                    .tabularNumbers()
                    .foregroundStyle(row.failures == 0 ? Color.primary : Theme.denied)
            }
            .width(min: 70, ideal: 80)
            TableColumn("") { row in
                if isInUse(row) {
                    Text("In use").foregroundStyle(.secondary)
                } else {
                    Button("Use") { use(row) }
                        .help("Set \(row.candidate.name) as the DNS Protection resolver. macOS network settings are not changed.")
                }
            }
            .width(min: 60, ideal: 70)
        }
        .overlay {
            if benchmark.results.isEmpty {
                ContentUnavailableView(benchmark.isRunning ? "Measuring" : "No Results Yet", systemImage: "gauge.with.dots.needle.67percent")
            }
        }
    }

    private func isInUse(_ row: DNSBenchmarkResult) -> Bool {
        model.settings.dnsUpstreamURL.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare(row.candidate.address) == .orderedSame
    }

    private func use(_ row: DNSBenchmarkResult) {
        _ = model.updateSettingsFromWindow { $0.dnsUpstreamURL = row.candidate.address }
    }
}
