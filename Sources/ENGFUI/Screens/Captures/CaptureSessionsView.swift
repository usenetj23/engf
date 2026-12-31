import SwiftUI
import ENGFCore

struct CaptureSessionsView: View {
    @Environment(AppModel.self) private var model
    let analysis: CaptureAnalysis

    enum Filter: String, CaseIterable {
        case all = "All", dns = "DNS", tcp = "TCP", udp = "UDP", tls = "TLS", http = "HTTP", quic = "QUIC", errors = "Errors"

        var title: String { switch self { case .all: tr("All"); case .errors: tr("Errors"); default: rawValue } }

        func admits(_ session: CaptureSession) -> Bool {
            switch self {
            case .all: true
            case .errors: session.failed
            case .tcp: session.transport == "TCP"
            case .udp: session.transport == "UDP"
            case .dns, .tls, .http, .quic: session.kind.rawValue == rawValue
            }
        }
    }

    @State private var filter = Filter.all
    @State private var search = ""
    @State private var selection: CaptureSession.ID?
    @State private var packetNumber: Int?
    @State private var note: String?

    private var shown: [CaptureSession] {
        let needle = search.trimmingCharacters(in: .whitespaces)
        return analysis.conversations.sessions.filter { session in
            filter.admits(session) && (needle.isEmpty
                || [session.client, session.server, session.host ?? "", session.summary, ENGFCore.shown(session.summary)]
                    .contains { $0.localizedCaseInsensitiveContains(needle) })
        }
    }

    var body: some View {
        let sessions = shown
        let apps = model.recordedApps()
        let selected = selection.flatMap { id in analysis.conversations.sessions.first { $0.id == id } }
        VStack(spacing: 0) {
            HStack {
                Picker(tr("Protocol"), selection: $filter) {
                    ForEach(Filter.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                .help(tr("Show one kind of conversation"))
                Spacer()
                TextField(tr("Search"), text: $search, prompt: Text(tr("Address, name or text")))
                    .textFieldStyle(.roundedBorder)
                    .labelsHidden()
                    .frame(maxWidth: 220)
            }
            .padding(.horizontal, Theme.Spacing.s)
            .padding(.bottom, Theme.Spacing.row)
            traffic
            VSplitView {
                table(sessions, apps: apps)
                    .frame(minHeight: 120, maxHeight: .infinity)
                if let selected {
                    CapturePacketInspector(analysis: analysis, session: selected, packetNumber: $packetNumber,
                                           app: apps["\(selected.serverIP)|\(selected.serverPort)"]) { note = $0 }
                        .frame(minHeight: 160, idealHeight: 240, maxHeight: .infinity)
                }
            }
            HStack {
                Text(tr("\(sessions.count) of \(analysis.conversations.sessions.count) conversations"))
                if analysis.conversations.truncated { Text(tr("(only the start of the file was read)")) }
                Spacer()
                if let note { Text(note) }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(Theme.Spacing.row)
        }
        .onChange(of: selection) { packetNumber = nil }
    }

    @ViewBuilder private var traffic: some View {
        if analysis.conversations.timeline.count > 1 {
            CaptureTimelineChart(timeline: analysis.conversations.timeline.map { .init(start: $0.start, bytes: $0.bytes) })
                .frame(height: 70)
                .padding(.horizontal, Theme.Spacing.s)
        }
    }

    private func table(_ sessions: [CaptureSession], apps: [String: AppIdentity]) -> some View {
        ListTable(sessions, name: "captureSessions", label: tr("Conversations"), columns: [
            OutlineColumn(id: "time", title: tr("Time"), ideal: 76, min: 70, order: KeyPathComparator(\.started)) { .text($0.first.map { $0.formatted(date: .omitted, time: .standard) } ?? "") },
            OutlineColumn(id: "source", title: tr("Source"), ideal: 140, min: 90, order: KeyPathComparator(\.client)) { .text($0.client, help: $0.client) },
            OutlineColumn(id: "destination", title: tr("Destination"), ideal: 140, min: 90, order: KeyPathComparator(\.server)) { .text($0.server, help: $0.server) },
            OutlineColumn(id: "host", title: tr("Host"), ideal: 170, min: 90, order: KeyPathComparator(\.name)) { .text($0.host ?? "", help: $0.host) },
            OutlineColumn(id: "app", title: tr("App"), ideal: 100, min: 60, order: nil) { .text(apps["\($0.serverIP)|\($0.serverPort)"]?.name ?? "") },
            OutlineColumn(id: "protocol", title: tr("Protocol"), ideal: 66, order: KeyPathComparator(\.kind.rawValue)) { .text($0.kind.rawValue) },
            OutlineColumn(id: "packets", title: tr("Packets"), ideal: 64, order: KeyPathComparator(\.packetCount)) { .text(Formatting.count($0.packetCount)) },
            OutlineColumn(id: "bytes", title: tr("Bytes"), ideal: 70, order: KeyPathComparator(\.bytes)) { .text(Formatting.bytes(UInt64($0.bytes))) },
            OutlineColumn(id: "summary", title: tr("Summary"), ideal: 240, min: 120, order: KeyPathComparator(\.summary)) {
                .text(ENGFCore.shown($0.summary), color: $0.failed ? .systemRed : .labelColor, help: ENGFCore.shown($0.summary))
            },
        ], fill: "summary", sortedBy: KeyPathComparator(\.started), selection: $selection.asSet()) { ids in
            if let id = ids.first, let session = analysis.conversations.sessions.first(where: { $0.id == id }) {
                CaptureDestinationMenu(host: session.kind == .dns ? nil : session.host, address: session.serverIP,
                                       port: session.serverPort == 0 ? nil : session.serverPort,
                                       app: apps["\(session.serverIP)|\(session.serverPort)"]) { note = $0 }
            }
        }
        .overlay {
            if sessions.isEmpty { ContentUnavailableView(tr("No Conversations"), systemImage: "arrow.left.arrow.right") }
        }
    }
}

struct CapturePacketInspector: View {
    let analysis: CaptureAnalysis
    let session: CaptureSession
    @Binding var packetNumber: Int?
    let app: AppIdentity?
    let added: (String) -> Void

    private var packet: CaptureSession.Packet? {
        session.packets.first { $0.number == packetNumber } ?? session.packets.first
    }

    var body: some View {
        let bytes = packet.map(analysis.frame) ?? []
        VStack(spacing: 0) {
            HStack {
                Text(session.name).font(.headline).textSelection(.enabled)
                if let app { Text(app.name).foregroundStyle(.secondary) }
                Spacer()
                Menu(tr("Add Rule")) {
                    CaptureDestinationMenu(host: session.kind == .dns ? nil : session.host, address: session.serverIP,
                                           port: session.serverPort == 0 ? nil : session.serverPort, app: app, added: added)
                }
                .fixedSize()
                .help(tr("Block or allow this destination, or capture only its traffic"))
            }
            .padding(Theme.Spacing.row)
            HSplitView {
                ListTable(session.packets, name: "capturePackets", label: tr("Packets"), columns: [
                    OutlineColumn(id: "packet", title: tr("Packet"), ideal: 70, min: 50, order: nil) { item in
                        CellContent(parts: [.symbol(item.fromClient ? "arrow.up" : "arrow.down", color: .labelColor, size: 11), .text(String(item.number))],
                                    help: item.fromClient ? tr("Sent") : tr("Received"), label: item.fromClient ? tr("Sent, \(item.number)") : tr("Received, \(item.number)"))
                    },
                    OutlineColumn(id: "length", title: tr("Length"), ideal: 60, isTrailing: true, order: nil) { .number("\($0.length) B", color: .secondaryLabelColor) },
                ], fill: "packet", selection: Binding(get: { packet?.number }, set: { packetNumber = $0 }).asSet())
                .frame(minWidth: 130, idealWidth: 150, maxWidth: 220)
                List(PacketDecoder.layers(of: bytes, linkType: packet?.linkType ?? 0)) { layer in
                    Section(layer.name) {
                        ForEach(layer.fields.indices.map { "\(layer.name) \($0)" }, id: \.self) { id in
                            if let index = Int(id.split(separator: " ").last ?? ""), layer.fields.indices.contains(index) {
                                LabeledContent(layer.fields[index].label) { Text(layer.fields[index].value).textSelection(.enabled) }
                            }
                        }
                    }
                }
                .frame(minWidth: 220, maxWidth: .infinity)
                ScrollView([.vertical, .horizontal]) {
                    Text(PacketDecoder.hex(bytes).joined(separator: "\n"))
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .fixedSize()
                        .padding(Theme.Spacing.s)
                }
                .frame(minWidth: 200, idealWidth: 460, maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
        }
    }
}

struct CaptureTimelineChart: View {
    struct Bucket: Equatable, Identifiable {
        var start: Date
        var bytes: Int
        var id: Date { start }
    }

    let timeline: [Bucket]

    var body: some View {
        let plot = Self.plot(timeline)
        LineChart(plot: plot, isFilled: true).equatable()
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(tr("Traffic over time"))
            .accessibilityValue(Formatting.bytes(UInt64(max(0, timeline.reduce(0) { $0 + $1.bytes }))))
            .accessibilityChartDescriptor(LineChartDescriptor(title: tr("Traffic over time"), axes: (tr("Seconds"), tr("Bytes")), plot: plot,
                                                              xFormat: { tr("\($0.formatted(.number.precision(.fractionLength(0...1)))) s") }, format: Self.bytes))
    }

    static func plot(_ timeline: [Bucket]) -> LineChartPlot {
        let start = timeline.first?.start ?? .distantPast
        let series = LineChartPlot.Series(id: "bytes", title: tr("Bytes"), color: Theme.accent,
                                          values: timeline.map { (x: $0.start.timeIntervalSince(start), y: Double($0.bytes)) })
        return LineChartPlot(series: [series], intervals: 2, marks: { range in
            let span = DateInterval(start: start.addingTimeInterval(range.lowerBound), end: start.addingTimeInterval(range.upperBound))
            return Calendar.current.timeMarks(in: span, withSeconds: true).map { (at: $0.at.timeIntervalSince(start), text: $0.text) }
        }, format: bytes)
    }

    nonisolated static func bytes(_ value: Double) -> String { Formatting.bytes(UInt64(max(0, value))) }
}
