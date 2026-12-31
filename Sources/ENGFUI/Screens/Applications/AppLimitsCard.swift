import SwiftUI
import ENGFCore

struct AppLimitsCard: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity

    private static let rateUnits: [LimitUnit] = [LimitUnit("KB/s", 1_000), LimitUnit("MB/s", 1_000_000)]

    var body: some View {
        let limit = model.appLimit(for: app)
        SectionCard(tr("Limits"), symbol: "gauge.with.needle") {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                LimitField(title: tr("Daily data limit"), unit: LimitUnit.data, defaultValue: 1_000_000_000,
                           value: Binding(get: { limit?.dailyBytes }, set: { new in model.updateLimit(for: app) { $0.dailyBytes = new; $0.liftedDay = nil } }))
                    .help(tr("Blocks new connections of \(app.name) once it has sent and received this much since midnight. A warning comes first. Open connections are not cut."))
                usage
                if model.features.routing || limit?.downBytesPerSecond != nil || limit?.upBytesPerSecond != nil {
                    LimitField(title: tr("Download limit"), unit: Self.rateUnits, defaultValue: 1_000_000,
                               value: Binding(get: { limit?.downBytesPerSecond.map(UInt64.init) },
                                              set: { new in model.updateLimit(for: app) { $0.downBytesPerSecond = new.map { Int(clamping: $0) } } }))
                        .disabled(!model.features.routing && limit?.downBytesPerSecond == nil)
                        .help(rateHelp(isDownload: true))
                    LimitField(title: tr("Upload limit"), unit: Self.rateUnits, defaultValue: 250_000,
                               value: Binding(get: { limit?.upBytesPerSecond.map(UInt64.init) },
                                              set: { new in model.updateLimit(for: app) { $0.upBytesPerSecond = new.map { Int(clamping: $0) } } }))
                        .disabled(!model.features.routing && limit?.upBytesPerSecond == nil)
                        .help(rateHelp(isDownload: false))
                    if limit?.speed.isActive == true {
                        Toggle(tr("Limit calls and games too (UDP)"), isOn: Binding(get: { limit?.limitsOtherUDP == true },
                                                                               set: { new in model.updateLimit(for: app) { $0.limitsOtherUDP = new } }))
                            .disabled(!model.features.routing)
                            .help(tr("Calls and games may stutter, and direct connections between two devices may fail"))
                    }
                }
            }
            .toggleStyle(.checkbox)
        }
    }

    private func rateHelp(isDownload: Bool) -> String {
        guard model.features.routing else { return tr("Speed limits need Route connections by rules in Settings, Protection, Routing") }
        return isDownload ? tr("Slows what \(app.name) received over TCP and QUIC, all its connections together")
            : tr("Slows what \(app.name) sent over TCP and QUIC, all its connections together")
    }

    @ViewBuilder private var usage: some View {
        if let status = model.dataLimitStatus(for: app), let cap = status.limit.dailyBytes {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                KeyValueRow(tr("Used today")) {
                    Text(tr("\(Formatting.bytes(status.used)) of \(Formatting.bytes(cap))")).tabularNumbers()
                        .foregroundStyle(status.level == .reached ? Theme.denied : status.level == .warning ? Theme.attention : .primary)
                }
                ProgressView(value: min(status.fraction, 1))
                    .tint(status.level == .reached ? Theme.denied : status.level == .warning ? Theme.attention : Theme.accent)
                if status.level == .reached {
                    Label(tr("Data limit reached"), systemImage: "nosign").font(.callout).foregroundStyle(Theme.denied)
                }
                if status.level == .reached || status.level == .lifted {
                    Button(status.level == .lifted ? tr("Lifted for Today") : tr("Lift for Today")) { model.liftDataLimitToday(app) }
                        .controlSize(.small)
                        .disabled(status.level == .lifted)
                        .help(tr("Allows \(app.name) again until midnight; the limit applies again tomorrow"))
                }
            }
        }
    }
}

struct LimitUnit: Hashable {
    static let data = [LimitUnit("MB", 1_000_000), LimitUnit("GB", 1_000_000_000)]

    let name: String
    let size: UInt64
    init(_ name: String, _ size: UInt64) { self.name = name; self.size = size }
}

struct LimitField: View {
    let title: String
    let unit: [LimitUnit]
    let defaultValue: UInt64
    @Binding var value: UInt64?
    @State private var amount: Double = 1
    @State private var chosen: LimitUnit

    init(title: String, unit: [LimitUnit], defaultValue: UInt64, value: Binding<UInt64?>) {
        self.title = title; self.unit = unit; self.defaultValue = defaultValue; self._value = value
        let (amount, unit) = Self.split(value.wrappedValue ?? defaultValue, units: unit)
        self._amount = State(initialValue: amount); self._chosen = State(initialValue: unit)
    }

    private static func split(_ value: UInt64, units: [LimitUnit]) -> (Double, LimitUnit) {
        let unit = units.last { value >= $0.size && value % $0.size == 0 } ?? units.last { value >= $0.size } ?? units[0]
        return (Double(value) / Double(unit.size), unit)
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Theme.Spacing.s) { toggle; Spacer(minLength: 0); amountFields }
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                toggle
                HStack(spacing: Theme.Spacing.s) { Spacer(minLength: 0); amountFields }
            }
        }
        .onChange(of: amount) { commit() }
        .onChange(of: chosen) { commit() }
    }

    private var toggle: some View {
        Toggle(title, isOn: Binding(get: { value != nil }, set: { on in value = on ? UInt64(amount * Double(chosen.size)) : nil }))
    }

    @ViewBuilder private var amountFields: some View {
        TextField(title, value: $amount, format: .number.precision(.fractionLength(0...2)))
            .labelsHidden()
            .multilineTextAlignment(.trailing)
            .frame(width: 64)
            .disabled(value == nil)
        Picker(title, selection: $chosen) {
            ForEach(unit, id: \.self) { Text($0.name).tag($0) }
        }
        .labelsHidden()
        .frame(width: 80)
        .disabled(value == nil)
    }

    private func commit() {
        guard value != nil else { return }
        let bytes = (amount * Double(chosen.size)).rounded()
        guard bytes >= 1, bytes < Double(UInt64(Int.max)) else { amount = Double(value ?? defaultValue) / Double(chosen.size); return }
        value = UInt64(bytes)
    }
}
