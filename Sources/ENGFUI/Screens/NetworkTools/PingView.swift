import SwiftUI
import Charts
import ENGFCore

struct PingView: View {
    @Bindable var ping: PingModel

    var body: some View {
        VStack(spacing: 0) {
            controls
            chart
            Divider()
            table
        }
    }

    private var controls: some View {
        HStack {
            TextField("Another host", text: $ping.customHost, prompt: Text("IPv4 address"))
                .frame(maxWidth: 220)
                .disabled(ping.isRunning)
                .help("An IPv4 address to ping as well as the router, 1.1.1.1 and the first DNS resolver")
            if !ping.isCustomHostValid {
                Text("Not an IPv4 address").foregroundStyle(Theme.denied)
            }
            if let error = ping.errorText {
                Text(error).foregroundStyle(Theme.denied).lineLimit(1)
            }
            Spacer()
            if ping.isRunning {
                Button("Stop") { ping.stop() }
                    .keyboardShortcut(.defaultAction)
                    .help("Stop sending pings")
            } else {
                Button("Start") { ping.start() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!ping.isCustomHostValid)
                    .help("Send one ICMP echo request a second to the router and the internet host until you stop")
            }
        }
        .padding(Theme.Spacing.l)
    }

    private var chart: some View {
        Chart {
            ForEach(ping.series) { series in
                ForEach(series.answered, id: \.second) { point in
                    LineMark(x: .value("Seconds", point.second), y: .value("Round trip (ms)", point.milliseconds))
                        .foregroundStyle(by: .value("Target", series.target.title))
                }
            }
        }
        .chartYAxisLabel("ms")
        .chartXAxisLabel("seconds")
        .frame(height: 260)
        .padding(.horizontal, Theme.Spacing.l)
        .padding(.bottom, Theme.Spacing.m)
        .overlay {
            if ping.series.isEmpty { ContentUnavailableView("No Pings Sent", systemImage: "waveform.path.ecg") }
        }
    }

    private var table: some View {
        func time(_ id: String, _ title: String, help: String? = nil, _ value: @escaping (LatencySummary) -> Double?) -> OutlineColumn<PingSeries> {
            OutlineColumn(id: id, title: title, ideal: 84, min: 60, help: help ?? "", order: nil) { .text(LatencyFormat.milliseconds(value($0.summary))) }
        }
        return ListTable(ping.series, name: "ping", label: "Targets", columns: [
            OutlineColumn(id: "target", title: "Target", ideal: 140, min: 90, order: nil) { .text($0.target.title) },
            OutlineColumn(id: "address", title: "Address", ideal: 130, min: 100, help: "", order: nil) { .text($0.target.address) },
            time("min", "Min") { $0.minimum }, time("average", "Average") { $0.average }, time("max", "Max") { $0.worst },
            time("jitter", "Jitter", help: "Mean difference between the round trips of pings that follow each other") { $0.jitter },
            OutlineColumn(id: "loss", title: "Loss", ideal: 70, min: 50, order: nil) {
                .text(LatencyFormat.percent($0.summary.lossPercent), color: ($0.summary.lossPercent ?? 0) == 0 ? .labelColor : NSColor(Theme.denied))
            },
            OutlineColumn(id: "sent", title: "Sent", ideal: 70, min: 50, help: "", order: nil) { .text(String($0.summary.attempts)) },
        ], fill: "target")
    }
}
