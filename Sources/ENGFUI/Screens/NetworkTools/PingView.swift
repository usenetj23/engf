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
        Table(ping.series) {
            TableColumn("Target") { Text($0.target.title) }
                .width(min: 90, ideal: 110)
            TableColumn("Address") { Text($0.target.address).tabularNumbers() }
                .width(min: 100, ideal: 120)
            TableColumn("Min") { Text(LatencyFormat.milliseconds($0.summary.minimum)).tabularNumbers() }
            TableColumn("Average") { Text(LatencyFormat.milliseconds($0.summary.average)).tabularNumbers() }
            TableColumn("Max") { Text(LatencyFormat.milliseconds($0.summary.worst)).tabularNumbers() }
            TableColumn("Jitter") { row in
                Text(LatencyFormat.milliseconds(row.summary.jitter)).tabularNumbers()
                    .help("Mean difference between the round trips of pings that follow each other")
            }
            TableColumn("Loss") { row in
                Text(LatencyFormat.percent(row.summary.lossPercent))
                    .tabularNumbers()
                    .foregroundStyle((row.summary.lossPercent ?? 0) == 0 ? Color.primary : Theme.denied)
            }
            TableColumn("Sent") { Text("\($0.summary.attempts)").tabularNumbers() }
        }
    }
}
