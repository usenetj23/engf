import SwiftUI
import ENGFCore

public enum NetworkTool: String, CaseIterable, Identifiable, Sendable {
    case dnsBenchmark, ping, wifi, interfaces, siteCheck

    public var id: Self { self }

    var title: String {
        switch self {
        case .dnsBenchmark: tr("DNS Benchmark")
        case .ping: tr("Ping")
        case .wifi: "Wi-Fi"
        case .interfaces: tr("Interfaces")
        case .siteCheck: tr("Site Check")
        }
    }

    var symbolName: String {
        switch self {
        case .dnsBenchmark: "speedometer"
        case .ping: "dot.radiowaves.left.and.right"
        case .wifi: "wifi"
        case .interfaces: "network"
        case .siteCheck: "stethoscope"
        }
    }
}

public struct NetworkToolsView: View {
    @State private var tool = NetworkTool.dnsBenchmark
    @State private var benchmark = DNSBenchmarkModel()
    @State private var ping = PingModel()
    @State private var siteCheck = SiteCheckModel()

    private let chosenTool: NetworkTool?

    public init() { chosenTool = nil }

    init(tool: NetworkTool) { chosenTool = tool }

    private var shownTool: NetworkTool { chosenTool ?? tool }

    public var body: some View {
        content
            .navigationTitle(tr("Network Tools"))
            .navigationSubtitle(shownTool.title)
            .toolbar {
                if chosenTool == nil {
                    ToolbarItem {
                        Picker(tr("Tool"), selection: $tool) {
                            ForEach(NetworkTool.allCases) { Text($0.title).tag($0) }
                        }
                        .pickerStyle(.segmented)
                        .help(tr("Choose which tool to show"))
                    }
                }
            }
            .hiddenWhileLocked()
    }

    @ViewBuilder private var content: some View {
        switch shownTool {
        case .dnsBenchmark: DNSBenchmarkView(benchmark: benchmark)
        case .ping: PingView(ping: ping)
        case .wifi: WiFiStatusView()
        case .interfaces: InterfacesView()
        case .siteCheck: SiteCheckView(check: siteCheck)
        }
    }
}
