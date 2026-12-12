import SwiftUI
import AppKit
import ENGFCore

struct ScrollWheelZoomModifier: ViewModifier {
    let onZoom: (_ factor: CGFloat, _ location: CGPoint) -> Void
    @State private var tracker = PointerTracker()

    final class PointerTracker {
        var location: CGPoint?
        var monitor: Any?
        var onZoom: ((CGFloat, CGPoint) -> Void)?
    }

    func body(content: Content) -> some View {
        tracker.onZoom = onZoom
        return content
            .onContinuousHover(coordinateSpace: .local) { phase in
                if case .active(let location) = phase { tracker.location = location } else { tracker.location = nil }
            }
            .onAppear(perform: install)
            .onDisappear {
                if let monitor = tracker.monitor { NSEvent.removeMonitor(monitor) }
                tracker.monitor = nil
            }
    }

    private func install() {
        guard tracker.monitor == nil else { return }
        let tracker = tracker
        tracker.monitor = NSEvent.addLocalMonitorForEvents(matching: [.scrollWheel]) { event in
            guard let location = tracker.location, event.window != nil else { return event }
            let delta = event.hasPreciseScrollingDeltas ? event.scrollingDeltaY : event.scrollingDeltaY * 18
            tracker.onZoom?(exp(delta * 0.006), location)
            return nil
        }
    }
}

extension View {
    func scrollWheelZoom(_ onZoom: @escaping (_ factor: CGFloat, _ location: CGPoint) -> Void) -> some View {
        modifier(ScrollWheelZoomModifier(onZoom: onZoom))
    }
}

private struct Bucket {
    var bytes: UInt64 = 0, sent: UInt64 = 0, received: UInt64 = 0, allowed = 0, denied = 0
    var apps: Set<String> = [], ips: Set<String> = []
    var isLAN: Bool?
    var location: String?
    var resolvedName: String?
    var port: UInt16?
    var transport: TransportProtocol = .tcp
    var first = Date.distantFuture, last = Date.distantPast
}

struct TrafficGraphNode: Identifiable, Equatable {
    let id: String
    let label: String
    let isLAN: Bool
    let bytes: UInt64
    let sent: UInt64
    let received: UInt64
    let allowed: Int
    let denied: Int
    let apps: [String]
    let ips: [String]
    let location: String?
    let firstSeen: Date
    let lastSeen: Date
    let category: String
    let categoryLabel: String
    let categoryHex: String

    static let remoteLimit = 60
    static let localLimit = 30

    static func make(from connections: [Connection], resolved: [String: String] = [:]) -> [TrafficGraphNode] {
        var buckets: [String: Bucket] = [:]
        for c in connections {
            let host = c.endpoint.displayHost
            guard !host.isEmpty else { continue }
            let lan = c.endpoint.geo?.isLocal == true || c.endpoint.onLocalSubnet == true || IPAddress(c.endpoint.ip)?.isLocalNetwork == true
            var b = buckets[host] ?? Bucket()
            b.bytes += c.bytesSent + c.bytesReceived
            b.sent += c.bytesSent
            b.received += c.bytesReceived
            if c.isDenied { b.denied += c.connectionCount } else { b.allowed += c.connectionCount }
            b.apps.insert(c.app.name)
            if !c.endpoint.ip.isEmpty { b.ips.insert(c.endpoint.ip) }
            b.isLAN = (b.isLAN ?? true) && lan
            if b.location == nil, let geo = c.endpoint.geo, !geo.isLocal { b.location = geo.shortName }
            if b.port == nil { b.port = c.endpoint.port; b.transport = c.endpoint.transport }
            if c.endpoint.host == nil, b.resolvedName == nil, let name = resolved[c.endpoint.ip], !name.isEmpty {
                b.resolvedName = name
            }
            b.first = min(b.first, c.firstSeen); b.last = max(b.last, c.lastSeen)
            buckets[host] = b
        }
        var lan = buckets.filter { $0.value.isLAN == true }.map { node(for: $0, isLAN: true) }
        var remote = buckets.filter { $0.value.isLAN != true }.map { node(for: $0, isLAN: false) }
        lan.sort { $0.bytes != $1.bytes ? $0.bytes > $1.bytes : $0.id < $1.id }
        remote.sort { $0.bytes != $1.bytes ? $0.bytes > $1.bytes : $0.id < $1.id }
        return Array(remote.prefix(remoteLimit)) + Array(lan.prefix(localLimit))
    }

    private static func node(for entry: (key: String, value: Bucket), isLAN: Bool) -> TrafficGraphNode {
        let keyIsIP = entry.value.ips.contains(entry.key)
        let label = keyIsIP ? (entry.value.resolvedName ?? entry.key) : entry.key
        let classification = TrafficClassifier.classify(host: label == entry.key && keyIsIP ? nil : label,
                                                        ip: entry.value.ips.first ?? entry.key,
                                                        port: entry.value.port ?? 0,
                                                        transport: entry.value.transport)
        return TrafficGraphNode(id: entry.key, label: label, isLAN: isLAN, bytes: entry.value.bytes,
                                sent: entry.value.sent, received: entry.value.received,
                                allowed: entry.value.allowed, denied: entry.value.denied,
                                apps: entry.value.apps.sorted(), ips: entry.value.ips.sorted(),
                                location: entry.value.location, firstSeen: entry.value.first, lastSeen: entry.value.last,
                                category: classification.category.rawValue,
                                categoryLabel: classification.label,
                                categoryHex: classification.hexColor)
    }
}

private extension TrafficGraphNode {
    static let lanGray = Color(red: 0x64 / 255, green: 0x74 / 255, blue: 0x8B / 255)
}

extension TrafficGraphStage {
    static let lanGray = Color(red: 0x64 / 255, green: 0x74 / 255, blue: 0x8B / 255)
    static let lanNSGray = NSColor(calibratedRed: 0x64 / 255, green: 0x74 / 255, blue: 0x8B / 255, alpha: 1)
}

struct TrafficGraphStage: View {
    let nodes: [TrafficGraphNode]
    @Environment(AppModel.self) private var model
    @Binding var selectedID: String?
    let score: PrivacyScore?
    let report: TrafficReport

    @AppStorage("traffic.graph.panels") private var showPanels = true
    @State private var filter: GraphFilter = .all
    @State private var query = ""
    @State private var showLegend = false

    enum GraphFilter: String, CaseIterable, Identifiable {
        case all, https, tracking, cdn, dns, alerts
        var id: String { rawValue }
        var label: String {
            switch self {
            case .all: "All"; case .https: "HTTPS"; case .tracking: "Tracking"
            case .cdn: "CDN"; case .dns: "DNS"; case .alerts: "Alerts"
            }
        }
    }

    private var visibleNodes: [TrafficGraphNode] {
        nodes.filter { node in
            if !query.isEmpty {
                let q = query.lowercased()
                let hit = node.id.lowercased().contains(q) || node.label.lowercased().contains(q)
                    || node.ips.contains { $0.lowercased().contains(q) }
                    || node.apps.contains { $0.lowercased().contains(q) }
                if !hit { return false }
            }
            switch filter {
            case .all: return true
            case .https: return node.category == "safe" && (node.categoryLabel == "HTTPS" || node.categoryLabel == "QUIC/HTTP3")
            case .tracking: return node.category == "tracking"
            case .cdn: return node.category == "cdn"
            case .dns: return node.category == "dns"
            case .alerts: return node.denied > node.allowed || badVerdict(node) != nil
            }
        }
    }

    private func badVerdict(_ node: TrafficGraphNode) -> ThreatIntelVerdict? {
        node.ips.lazy.compactMap { model.threatVerdict(forIP: $0) }.first { $0.isBad }
    }

    private var items: [GraphItem] {
        var out = [GraphItem(id: Self.localID, lane: .center, weight: visibleNodes.reduce(0) { $0 + $1.bytes })]
        out += visibleNodes.map { GraphItem(id: $0.id, lane: $0.isLAN ? .lan : .remote, weight: $0.bytes) }
        return out
    }

    static let localID = "This Mac"

    private static let panelWidth: CGFloat = 340
    private static let barHeight: CGFloat = 56

    var body: some View {
        graph
            .overlay(alignment: .top) { controls.padding(Theme.Spacing.m) }
            .overlay(alignment: .topLeading) {
                if showPanels {
                    panels.frame(width: Self.panelWidth).padding(.leading, Theme.Spacing.m).padding(.top, Self.barHeight)
                        .padding(.bottom, Theme.Spacing.m)
                }
            }
    }

    private var controls: some View {
        HStack(spacing: Theme.Spacing.s) {
            Toggle(isOn: $showPanels) { Image(systemName: "sidebar.leading") }
                .toggleStyle(.button)
                .help(showPanels ? "Hide Panels" : "Show Panels")
                .accessibilityLabel(showPanels ? "Hide Panels" : "Show Panels")
            PillSegmented(selection: $filter, options: GraphFilter.allCases.map { ($0, $0.label) },
                          accessibilityLabel: "Graph filter")
            TextField("Search host, IP, app…", text: $query)
                .textFieldStyle(.plain)
                .frame(width: 170)
            Button { showLegend.toggle() } label: {
                Image(systemName: "info.circle")
            }
            .buttonStyle(.borderless)
            .help("Legend: node colours, ring meanings")
            .popover(isPresented: $showLegend, arrowEdge: .bottom) {
                legendContent
                    .padding(Theme.Spacing.m)
                    .frame(width: 340)
            }
        }
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
        .floatingGlass()
    }

    private var panels: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                GraphTotals(totals: report.totals)
                TopDestinationsCard(destinations: report.topDestinations, onOpen: { model.navigate(to: .networkMonitor, search: $0.host) })
                InsightCards(score: score)
            }
        }
        .scrollIndicators(.never)
    }

    private var legendContent: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            Text("Node colour").font(.caption.weight(.semibold))
            legendRow(Theme.allowed, "Allowed", "no blocks against this host")
            legendRow(Theme.denied, "Blocked", "more blocked than allowed flows")
            legendRow(Self.lanGray, "LAN device", "gray, on the dashed local-network ring")
            legendRow(Self.hexColor("#f59e0b"), "Tracking", "known ad/analytics domain")
            legendRow(Self.hexColor("#6366f1"), "CDN", "edge infrastructure, not a real endpoint")
            legendRow(Self.hexColor("#38bdf8"), "DNS", "resolver traffic (port 53/853)")
            legendRow(Self.hexColor("#fb923c"), "Admin", "SSH and other admin ports")
            legendRow(Self.hexColor("#94a3b8"), "Unknown", "no label yet")
            Divider()
            Text("Size, links, marks").font(.caption.weight(.semibold))
            legendSample(HStack(spacing: 4) {
                Circle().fill(Self.hexColor("#94a3b8")).frame(width: 6, height: 6)
                Circle().fill(Self.hexColor("#94a3b8")).frame(width: 15, height: 15)
            }, "Node size", "more traffic means a bigger node")
            legendSample(HStack(spacing: 6) {
                Capsule().fill(Self.lanGray).frame(width: 26, height: 1)
                Capsule().fill(Self.lanGray).frame(width: 26, height: 4)
            }, "Link thickness", "the line to This Mac grows with volume")
            legendSample(HStack(spacing: 4) {
                Circle().fill(Theme.allowed.opacity(0.85)).frame(width: 14, height: 14)
                Circle().fill(Theme.attention).frame(width: 6, height: 6).offset(x: -3)
            }, "Reputation dot", "opt-in threat-intel verdict on this host")
            legendSample(HStack(spacing: 5) {
                ForEach(0..<3, id: \.self) { _ in Circle().fill(Theme.allowed).frame(width: 5, height: 5) }
            }, "Moving dots", "data on a live link: outwards is sent, inwards is received")
            Text("Only the \(TrafficGraphNode.remoteLimit) busiest remote hosts and \(TrafficGraphNode.localLimit) busiest local devices are drawn. Drag a node to keep it in place, drag the background to pan, scroll to zoom.")
                .font(.caption2).foregroundStyle(.secondary)
        }
    }

    private func legendRow(_ color: Color, _ name: String, _ note: String) -> some View {
        legendSample(Circle().fill(color).frame(width: 10, height: 10), name, note)
    }

    private func legendSample(_ sample: some View, _ name: String, _ note: String) -> some View {
        HStack(alignment: .top, spacing: Theme.Spacing.s) {
            sample.frame(width: 34, alignment: .center).padding(.top, 2)
            VStack(alignment: .leading, spacing: 0) {
                Text(name).font(.caption)
                Text(note).font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    static func hexColor(_ hex: String) -> Color {
        var digits = hex
        if digits.hasPrefix("#") { digits.removeFirst() }
        guard digits.count == 6, let value = UInt64(digits, radix: 16) else { return Color.secondary }
        let r = Double((value >> 16) & 0xFF) / 255.0
        let g = Double((value >> 8) & 0xFF) / 255.0
        let b = Double(value & 0xFF) / 255.0
        return Color(.sRGB, red: r, green: g, blue: b, opacity: 1)
    }

    private var graph: some View {
        var infoByID: [String: GraphDrawInfo] = [:]
        for node in visibleNodes { infoByID[node.id] = drawInfo(for: node) }
        return TrafficGraphCanvas(items: items, infoByID: infoByID, selectedID: $selectedID,
                                  insets: EdgeInsets(top: Self.barHeight, leading: showPanels ? Self.panelWidth + Theme.Spacing.l : 0,
                                                     bottom: Theme.Spacing.xl, trailing: 0))
    }

    private func drawInfo(for node: TrafficGraphNode) -> GraphDrawInfo {
        let fill: Color
        if node.denied > node.allowed { fill = Theme.denied.opacity(0.85) }
        else if node.denied > 0 { fill = Theme.denied.opacity(0.45) }
        else if ["tracking", "cdn", "dns", "admin"].contains(node.category) {
            fill = Self.hexColor(node.categoryHex).opacity(0.85)
        } else if node.category == "unknown" {
            fill = Self.hexColor(node.categoryHex).opacity(0.7)
        } else {
            fill = Theme.allowed.opacity(0.8)
        }
        let verdict = verdict(for: node)
        let active = Date().timeIntervalSince(node.lastSeen) <= 10
        let edgeColor: Color
        let edgeWidth: CGFloat
        if !active {
            edgeColor = Self.lanGray.opacity(0.12)
            edgeWidth = 0.75
        } else {
            edgeColor = node.denied > node.allowed ? Theme.denied.opacity(0.55)
                : node.denied > 0 ? Theme.attention.opacity(0.45)
                : Theme.allowed.opacity(0.5)
            edgeWidth = min(1.5 + CGFloat(node.bytes) / 2_000_000, 3.5)
        }
        return GraphDrawInfo(
            label: node.label,
            fill: fill,
            edgeColor: edgeColor,
            edgeWidth: edgeWidth,
            markColor: verdict?.isBad == true
                ? (verdict?.status == .malicious ? Theme.denied : Theme.attention) : nil,
            pulsesOut: active ? GraphMotion.pulseCount(bytes: node.sent) : 0,
            pulsesIn: active ? GraphMotion.pulseCount(bytes: node.received) : 0,
            isAlert: node.denied > node.allowed || verdict?.isBad == true
        )
    }

    private func verdict(for node: TrafficGraphNode) -> ThreatIntelVerdict? {
        node.ips.lazy.compactMap { model.threatVerdict(forIP: $0) }.first { $0.isBad }
            ?? node.ips.lazy.compactMap { model.threatVerdict(forIP: $0) }.first
    }
}

private struct GraphTotals: View {
    let totals: TrafficTotals
    @Environment(AppModel.self) private var model

    var body: some View {
        Card(padding: Theme.Spacing.m) {
            Grid(alignment: .leading, horizontalSpacing: Theme.Spacing.l, verticalSpacing: Theme.Spacing.xs) {
                row("Download Rate", Formatting.rate(model.liveInRate), Theme.incoming)
                row("Upload Rate", Formatting.rate(model.liveOutRate), Theme.outgoing)
                row("Downloaded", Formatting.bytes(totals.bytesIn), Theme.incoming)
                row("Uploaded", Formatting.bytes(totals.bytesOut), Theme.outgoing)
                row("Connections", Formatting.count(totals.connections), .secondary)
                row("Denied", Formatting.count(totals.denied), Theme.denied)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func row(_ label: String, _ value: String, _ color: Color) -> some View {
        GridRow {
            HStack(spacing: 6) {
                RoundedRectangle(cornerRadius: 2).fill(color).frame(width: 8, height: 8).accessibilityHidden(true)
                Text(label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            }
            Text(value).font(.callout).tabularNumbers()
        }
    }
}
