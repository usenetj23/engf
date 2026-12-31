import SwiftUI
import ENGFCore

struct CaptureDetailView: View {
    @Environment(AppModel.self) private var model
    let record: CaptureRecord?
    var initialPane = Pane.sessions

    enum Pane: String, CaseIterable {
        case sessions, advice, rules, info

        var title: String {
            switch self { case .sessions: tr("Sessions"); case .advice: tr("Advice"); case .rules: tr("Rules"); case .info: tr("Info##tab") }
        }
    }

    private enum Content {
        case loading
        case ready(CaptureAnalysis)
        case failed(String)
    }

    @State private var pane: Pane?
    @State private var content = Content.loading

    private var shownPane: Pane { pane ?? initialPane }

    private static let liveRefresh = Duration.seconds(2)

    var body: some View {
        if let record {
            VStack(spacing: 0) {
                Picker(tr("View"), selection: Binding(get: { shownPane }, set: { pane = $0 })) {
                    ForEach(Pane.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                .padding(Theme.Spacing.s)
                .help(tr("Sessions, advice, packet rules or facts about the file"))
                body(of: record)
            }
            .task(id: "\(record.id) \(record.state.rawValue) \(model.captures.rulesRevision)") { await load(record) }
        } else {
            ContentUnavailableView(tr("No Capture Selected"), systemImage: "sidebar.leading")
        }
    }

    @ViewBuilder private func body(of record: CaptureRecord) -> some View {
        switch (shownPane, content) {
        case (.info, _): overview(record)
        case (_, .loading): placeholder { ProgressView() }
        case (_, .failed(let why)): placeholder { Text(why) }
        case (.sessions, .ready(let analysis)): CaptureSessionsView(analysis: analysis).id(record.id)
        case (.advice, .ready(let analysis)): CaptureAdviceView(record: record, analysis: analysis)
        case (.rules, .ready(let analysis)): CaptureRulesView(analysis: analysis)
        }
    }

    private func placeholder(@ViewBuilder _ content: () -> some View) -> some View {
        content().frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func overview(_ record: CaptureRecord) -> some View {
        HStack(alignment: .top, spacing: 0) {
            Form {
                LabeledContent(tr("File")) { Text(record.path).textSelection(.enabled).lineLimit(3) }
                LabeledContent(tr("Kind"), value: kind(record))
                if !record.interface.isEmpty { LabeledContent(tr("Interface"), value: CapturesView.interfaceTitle(record.interface)) }
                if !record.filter.isEmpty { LabeledContent(tr("Filter##capture")) { Text(record.filter).textSelection(.enabled) } }
                if let spec = record.spec {
                    LabeledContent(tr("Limits"), value: spec.maxPackets == 0 ? tr("\(spec.seconds) s, any number of packets") : tr("\(spec.seconds) s, \(spec.maxPackets) packets"))
                }
                if case .ready(let analysis) = content {
                    LabeledContent(tr("Packets"), value: Formatting.count(analysis.summary.packetCount))
                    if let first = analysis.summary.firstSeen, let last = analysis.summary.lastSeen {
                        LabeledContent(tr("Traffic span"), value: tr("\(Int(last.timeIntervalSince(first).rounded())) s"))
                    }
                    if analysis.summary.truncated { LabeledContent(tr("Read"), value: tr("Not to the end of the file")) }
                    LabeledContent(tr("Signals"), value: Formatting.count(analysis.report.signals.count))
                }
                if let dropped = record.dropped { LabeledContent(tr("Dropped by the system"), value: Formatting.count(dropped)) }
                if let failure = record.failure { LabeledContent(tr("Problem")) { Text(shown(failure)).foregroundStyle(Theme.problem) } }
            }
            .formStyle(.grouped)
            .frame(maxWidth: 460)
            if case .ready(let analysis) = content, !analysis.summary.flows.isEmpty {
                chart(analysis).padding()
            } else {
                Spacer()
            }
        }
    }

    private func kind(_ record: CaptureRecord) -> String {
        switch record.source {
        case .live: tr("Live capture with packet contents")
        case .metadata: tr("Flow metadata, no packet contents")
        case .imported: tr("Added file")
        }
    }

    private func chart(_ analysis: CaptureAnalysis) -> some View {
        CaptureBytesChart(top: CaptureBytesChart.top(analysis.summary.flows))
            .frame(maxHeight: .infinity, alignment: .top)
    }

    private func load(_ record: CaptureRecord) async {
        content = .loading
        let center = model.captures
        var sizeRead: Int?
        repeat {
            let size = (try? FileManager.default.attributesOfItem(atPath: record.path))?[.size] as? Int
            if let size, size == sizeRead {
                try? await Task.sleep(for: Self.liveRefresh)
                continue
            }
            let read = await Self.read(record.url, rules: center.hasRules ? center.rulesURL : nil, builtIn: center.builtInRules)
            guard !Task.isCancelled else { return }
            content = read
            if case .ready = read { sizeRead = size }
            guard record.state == .running else { return }
            try? await Task.sleep(for: Self.liveRefresh)
        } while !Task.isCancelled
    }

    @concurrent private static func read(_ url: URL, rules: URL?, builtIn: Set<Int>) async -> Content {
        do {
            return .ready(try CaptureAnalysis.load(url, rulesAt: rules, builtIn: builtIn))
        } catch {
            return .failed(error.message)
        }
    }
}

struct CaptureBytesChart: View {
    struct Pair: Equatable {
        var key: String
        var value: Int
    }

    let top: [Pair]

    static func top(_ flows: [PcapReader.FlowStat]) -> [Pair] {
        var totals: [String: Int] = [:]
        for flow in flows {
            let pair = [flow.src, flow.dst].sorted()
            totals["\(pair[0]) ↔ \(pair[1])", default: 0] += flow.bytes
        }
        return totals.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.prefix(8).map { Pair(key: $0.key, value: $0.value) }
    }

    private static let rowHeight: CGFloat = 44
    private static let barHeight: CGFloat = 10
    private static let amountWidth: CGFloat = 64

    var body: some View {
        let most = Double(max(top.map(\.value).max() ?? 1, 1))
        VStack(alignment: .leading, spacing: 0) {
            ForEach(top, id: \.key) { item in
                let size = Formatting.bytes(UInt64(max(0, item.value)))
                VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                    Text(item.key).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    HStack(spacing: Theme.Spacing.s) {
                        MeterBar(value: Double(max(0, item.value)), total: most, height: Self.barHeight)
                        Text(size).font(.caption).foregroundStyle(.secondary).monospacedDigit().lineLimit(1)
                            .frame(width: Self.amountWidth, alignment: .trailing)
                    }
                }
                .frame(height: Self.rowHeight)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(item.key)
                .accessibilityValue(size)
            }
        }
        .padding(.vertical, Theme.Spacing.xxs)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(tr("Bytes per conversation"))
        .accessibilityChartDescriptor(Descriptor(top: top))
    }

    struct Descriptor: AXChartDescriptorRepresentable {
        let top: [Pair]

        func makeChartDescriptor() -> AXChartDescriptor {
            let names = top.map(\.key)
            let most = Double(max(top.map(\.value).max() ?? 1, 1))
            let x = AXCategoricalDataAxisDescriptor(title: tr("Conversation"), categoryOrder: names)
            let y = AXNumericDataAxisDescriptor(title: tr("Bytes"), range: 0...most, gridlinePositions: []) { Formatting.bytes(UInt64(max(0, $0))) }
            let series = AXDataSeriesDescriptor(name: tr("Bytes"), isContinuous: false, dataPoints: top.map { AXDataPoint(x: $0.key, y: Double($0.value)) })
            return AXChartDescriptor(title: tr("Bytes per conversation"), summary: nil, xAxis: x, yAxis: y, additionalAxes: [], series: [series])
        }

        func updateChartDescriptor(_ descriptor: AXChartDescriptor) {}
    }
}
