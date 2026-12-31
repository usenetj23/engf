import SwiftUI
import ENGFCore

struct DNSBenchmarkView: View {
    @Environment(AppModel.self) private var model
    @Bindable var benchmark: DNSBenchmarkModel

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
                        Text(shown(candidate.name))
                    }
                    .disabled(benchmark.isRunning)
                    .help(tr("Include \(shown(candidate.name)) when the test runs. Its queries go to \(candidate.address)."))
                    Spacer()
                    Text(candidate.transport).foregroundStyle(.secondary)
                    if candidate.source == .custom {
                        Button(tr("Remove"), systemImage: "minus.circle") { benchmark.removeCustom(candidate) }
                            .labelStyle(.iconOnly)
                            .buttonStyle(.borderless)
                            .disabled(benchmark.isRunning)
                            .help(tr("Remove this resolver from the list"))
                    }
                }
                .help(candidate.address)
            }
            .frame(minHeight: 120, idealHeight: 260)
            HStack {
                TextField(tr("Add resolver"), text: $benchmark.newAddress, prompt: Text(tr("1.1.1.1, host:853 or https://host/dns-query")))
                    .onSubmit { benchmark.addNewAddress() }
                    .frame(maxWidth: 360)
                    .help(tr("A plain address, a DNS over TLS host with port 853, or a DNS over HTTPS address"))
                Button(tr("Add")) { benchmark.addNewAddress() }
                    .disabled(benchmark.newAddress.trimmingCharacters(in: .whitespaces).isEmpty)
                if let rejected = benchmark.rejectedAddress {
                    Text(tr("Not a resolver address: \(rejected)")).foregroundStyle(Theme.denied).lineLimit(1)
                }
                Spacer()
                Button(tr("Choose All")) { benchmark.candidates.forEach { benchmark.setChosen($0, true) } }
                    .disabled(benchmark.isRunning)
                    .help(tr("Measure every resolver in the list"))
                Button(tr("Choose None")) { benchmark.candidates.forEach { benchmark.setChosen($0, false) } }
                    .disabled(benchmark.isRunning)
                    .help(tr("Clear the list, then tick the resolvers to compare"))
                Toggle(tr("Connect time"), isOn: $benchmark.includesConnectTime)
                    .disabled(benchmark.isRunning)
                    .help(tr("Also connect to port 443 of the first address each resolver returns for three well known sites, to show which resolver leads to the closer server"))
                if benchmark.isRunning {
                    ProgressView(value: Double(benchmark.finished), total: Double(max(benchmark.total, 1)))
                        .frame(width: 120)
                    Button(tr("Stop")) { benchmark.stop() }
                        .help(tr("Stop sending queries"))
                } else {
                    Button(tr("Run")) { benchmark.run() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(benchmark.chosen.isEmpty)
                        .help(tr("Send the test queries to the chosen resolvers. The names are fixed; none comes from your history."))
                }
            }
        }
        .padding(Theme.Spacing.l)
    }

    private var results: some View {
        func time(_ id: String, _ title: String, _ order: KeyPathComparator<DNSBenchmarkResult>, _ value: @escaping (DNSBenchmarkResult) -> String) -> OutlineColumn<DNSBenchmarkResult> {
            OutlineColumn(id: id, title: title, ideal: 80, min: 70, order: order) { .text(value($0)) }
        }
        return ListTable(benchmark.results, name: "dnsBenchmark", label: tr("Results"), columns: [
            OutlineColumn(id: "resolver", title: tr("Resolver"), ideal: 200, min: 140, order: KeyPathComparator(\.candidate.name)) { CellContent(parts: [.text(shown($0.candidate.name))], truncatesMiddle: true, help: shown($0.candidate.name)) },
            OutlineColumn(id: "type", title: tr("Type"), ideal: 60, order: KeyPathComparator(\.candidate.transport)) { .text($0.candidate.transport) },
            time("median", tr("Median"), KeyPathComparator(\.sortMedian)) { LatencyFormat.milliseconds($0.uncached.median) },
            time("cached", tr("Cached"), KeyPathComparator(\.sortCachedMedian)) { LatencyFormat.milliseconds($0.cached.median) },
            time("worst", tr("Worst"), KeyPathComparator(\.sortWorst)) { LatencyFormat.milliseconds($0.uncached.worst) },
            time("jitter", tr("Jitter"), KeyPathComparator(\.sortJitter)) { LatencyFormat.milliseconds($0.uncached.jitter) },
            time("connect", tr("Connect"), KeyPathComparator(\.sortConnect)) { $0.connect == nil ? "-" : LatencyFormat.milliseconds($0.connect?.median) },
            OutlineColumn(id: "failures", title: tr("Failures"), ideal: 80, min: 70, order: nil) { .text(tr("\($0.failures) of \($0.attempts)"), color: $0.failures == 0 ? .labelColor : NSColor(Theme.denied)) },
            OutlineColumn(id: "use", title: "", ideal: 70, min: 60, order: nil) { row in
                isInUse(row) ? .text(tr("In use"), color: .secondaryLabelColor)
                    : CellContent(parts: [.link(tr("Use"), font: .regular, .init(id: "use", label: tr("Use \(shown(row.candidate.name))")))],
                                  help: tr("Set \(shown(row.candidate.name)) as the DNS Protection resolver. macOS network settings are not changed."))
            },
        ], fill: "resolver", sortedBy: KeyPathComparator(\.sortMedian), perform: { _, row in use(row) })
        .overlay {
            if benchmark.results.isEmpty {
                ContentUnavailableView(benchmark.isRunning ? tr("Measuring") : tr("No Results Yet"), systemImage: "gauge.with.dots.needle.67percent")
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
