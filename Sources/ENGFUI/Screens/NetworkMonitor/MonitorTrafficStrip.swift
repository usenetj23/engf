import SwiftUI
import ENGFCore

struct MonitorTrafficStrip: View {
    @Environment(AppModel.self) private var model

    private var preset: Binding<TrafficRange?> {
        Binding(get: { model.monitorSpan == nil ? model.monitorRange : nil },
                set: { range in
                    if let range { model.monitorRange = range; model.monitorSpan = nil }
                    else { model.monitorSpan = TimeSpan.interval(from: Date().addingTimeInterval(-3600), to: Date()) }
                })
    }

    private var samples: [TrafficSample] {
        guard let span = model.monitorSpan else { return model.trafficSeries(for: model.monitorRange) }
        let age = Date().timeIntervalSince(span.start)
        let reaching = TrafficRange.monitorRanges.first { $0.duration >= age } ?? .m12
        return model.trafficSeries(for: reaching).filter { span.contains($0.bucketStart) }
    }

    var body: some View {
        let samples = samples
        let hasTraffic = samples.contains { $0.bytesIn > 0 || $0.bytesOut > 0 }
        Card(padding: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                HStack(spacing: Theme.Spacing.l) {
                    RateLegend(title: "In", rate: model.liveInRate, color: Theme.incoming)
                    RateLegend(title: "Out", rate: model.liveOutRate, color: Theme.outgoing)
                    Spacer()
                    if model.monitorSpan != nil {
                        TimeSpanButton(span: Binding(get: { model.monitorSpan ?? DateInterval() }, set: { model.monitorSpan = $0 }))
                    }
                    Picker("Time range", selection: preset) {
                        ForEach(TrafficRange.monitorRanges) { Text($0.label).tag(TrafficRange?.some($0)) }
                        Text("Custom").tag(TrafficRange?.none)
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()
                    .accessibilityLabel("Time range")
                }
                if hasTraffic {
                    TrafficSparkline(samples: samples, height: 64)
                } else {
                    Text("No traffic recorded in this range")
                        .font(.caption).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity).frame(height: 64)
                }
            }
        }
    }
}

private struct RateLegend: View {
    let title: String, rate: Double, color: Color
    var body: some View {
        HStack(spacing: Theme.Spacing.xs + 2) {
            RoundedRectangle(cornerRadius: 2, style: .continuous).fill(color).frame(width: 8, height: 8)
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(Formatting.rate(rate)).font(.callout.weight(.semibold)).tabularNumbers()
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title == "In" ? "Incoming" : "Outgoing") \(Formatting.rate(rate))")
    }
}
