import SwiftUI
import ENGFCore

struct MonitorPeriodControls: View {
    @Environment(AppModel.self) private var model

    private var preset: Binding<TrafficRange?> {
        Binding(get: { model.monitorSpan == nil ? model.monitorRange : nil },
                set: { range in
                    if let range { model.monitorRange = range; model.monitorSpan = nil }
                    else { model.monitorSpan = TimeSpan.interval(from: Date().addingTimeInterval(-3600), to: Date()) }
                })
    }

    var body: some View {
        if model.monitorSpan != nil {
            TimeSpanButton(span: Binding(get: { model.monitorSpan ?? DateInterval() }, set: { model.monitorSpan = $0 }))
        }
        Button(tr("From Now")) { model.monitorSpan = TimeSpan.from(Date()) }
            .fixedSize()
            .help(tr("Show only what happens from this moment on"))
        rangePicker(locked: model.viewScope.limit(of: model.monitorSpan == nil ? model.monitorRange : nil))
    }

    private func rangePicker(locked limit: TrafficRange?) -> some View {
        Picker(tr("Time range"), selection: limit.map { .constant(TrafficRange?.some($0)) } ?? preset) {
            ForEach(TrafficRange.monitorRanges) { Text($0.label).help($0.title).tag(TrafficRange?.some($0)) }
            Text(tr("Custom")).tag(TrafficRange?.none)
        }
        .labelsHidden()
        .pickerStyle(.segmented)
        .fixedSize()
        .disabled(limit != nil)
        .help(limit != nil ? model.viewScope.limitHelp : "")
        .accessibilityLabel(tr("Time range"))
    }
}

struct RateLegend: View {
    let title: String, rate: Double, color: Color?, symbol: String

    private var spoken: String { symbol == "arrow.down" ? tr("Incoming \(Formatting.rate(rate))") : tr("Outgoing \(Formatting.rate(rate))") }

    var body: some View {
        HStack(spacing: Theme.Spacing.row) {
            if let color { Circle().fill(color).frame(width: 8, height: 8) }
            else { Image(systemName: symbol).font(.caption2).foregroundStyle(.secondary).frame(width: 8, height: 8) }
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(Formatting.rate(rate))
                .font(.callout.weight(.semibold))
                .tabularNumbers()
                .frame(minWidth: 72, alignment: .leading)
        }
        .lineLimit(1)
        .fixedSize()
        .accessibilityElement(children: .combine)
        .accessibilityLabel(spoken)
    }
}
