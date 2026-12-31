import SwiftUI
import ENGFCore

struct ConnectionRateSection: View {
    @Environment(AppModel.self) private var model

    private var policy: ConnectionRatePolicy { model.settings.connectionRates }

    private func change(_ edit: @escaping (inout ConnectionRatePolicy) -> Void) {
        model.updateSettingsFromWindow { settings in
            var next = settings.connectionRates
            edit(&next)
            settings.connectionRates = ConnectionRatePolicy(mode: next.mode, maxConnections: next.maxConnections,
                                                            windowSeconds: next.windowSeconds, blockMinutes: next.blockMinutes,
                                                            detectsScans: next.detectsScans)
        }
    }

    var body: some View {
        Section {
            Picker(tr("Connection rate limit"), selection: Binding(get: { policy.mode }, set: { mode in change { $0.mode = mode } })) {
                ForEach(ConnectionRateMode.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .infoHelp(tr("What happens when one program opens more new connections than the limit."), more: tr("When one program opens more new connections than the limit, Warn raises a finding and Block also denies that program's new outgoing connections for a while with a temporary rule. Apple's own software is only warned about, and nothing is counted for 2 minutes after a network change. Off by default."))
            if policy.mode != .off {
                Stepper(tr("More than \(policy.maxConnections) connections"),
                        value: Binding(get: { policy.maxConnections }, set: { value in change { $0.maxConnections = value } }),
                        in: ConnectionRatePolicy.connectionRange, step: 50)
                    .infoHelp(tr("The number of new connections one program may open within the time below."), more: tr("The number of new connections one program may open within the time below before it counts as too many. From 10 to 10000, 300 by default."))
                Picker(tr("Within"), selection: Binding(get: { policy.windowSeconds }, set: { value in change { $0.windowSeconds = value } })) {
                    ForEach(ConnectionRatePolicy.windowSeconds, id: \.self) { Text(tr("\($0) seconds")).tag($0) }
                }
                .infoHelp(tr("The length of the sliding window the connections are counted in."), more: tr("New connections are counted over this sliding window. A shorter window catches short bursts, a longer one catches steady high rates. 60 seconds by default."))
            }
            if policy.mode == .block {
                Stepper(tr("Block for \(policy.blockMinutes) min"),
                        value: Binding(get: { policy.blockMinutes }, set: { value in change { $0.blockMinutes = value } }),
                        in: ConnectionRatePolicy.blockMinutesRange, step: 5)
                    .infoHelp(tr("How long the program's new outgoing connections are denied."), more: tr("How long the program's new outgoing connections are denied, from 1 to 1440 minutes, 10 by default. The temporary rule appears in Rules and in the menu bar, and can be deleted there before it ends."))
            }
            Toggle(tr("Detect scans from this Mac"), isOn: Binding(get: { policy.detectsScans }, set: { value in change { $0.detectsScans = value } }))
                .infoHelp(tr("Raise a finding when a program on this Mac scans ports or hosts."), more: tr("A finding is raised when one program tries many ports of one host, or one port on many hosts of the same network, within half a minute. It only reports and never blocks. eNGF sees connections, not packets, so a slow scan can go unseen."))
        } header: {
            Text(tr("Connection Rates"))
        }
        .settingsAnchor("Connection Rates")
    }
}
