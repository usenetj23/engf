import SwiftUI
import ENGFCore

struct WiFiStatusView: View {
    @Environment(AppModel.self) private var model
    @State private var status: WiFiStatus?
    @State private var hasRead = false

    private static let refresh = Duration.seconds(2)

    var body: some View {
        Group {
            if let status {
                details(status)
            } else if hasRead {
                ContentUnavailableView(tr("No Wi-Fi Interface"), systemImage: "wifi.slash")
            } else {
                ProgressView()
            }
        }
        .task {
            while !Task.isCancelled {
                status = WiFiStatus.current()
                hasRead = true
                try? await Task.sleep(for: Self.refresh)
            }
        }
    }

    private func details(_ status: WiFiStatus) -> some View {
        Form {
            Section(tr("Connection")) {
                LabeledContent(tr("Network")) { networkName(status) }
                LabeledContent(tr("Interface"), value: status.interfaceName ?? "-")
                LabeledContent(tr("Power"), value: status.isPoweredOn ? tr("On") : tr("Off"))
                LabeledContent(tr("Security"), value: status.isConnected ? status.security : "-")
            }
            Section(tr("Signal")) {
                LabeledContent(tr("Signal (RSSI)"), value: status.isConnected ? "\(status.rssi) dBm" : "-")
                LabeledContent(tr("Noise"), value: status.isConnected && status.noise != 0 ? "\(status.noise) dBm" : "-")
                LabeledContent(tr("Signal to noise")) {
                    Text(status.snr.map { tr("\($0) dB") } ?? "-")
                }
                LabeledContent(tr("Quality"), value: status.quality?.title ?? "-")
            }
            Section(tr("Link")) {
                LabeledContent(tr("Channel"), value: status.isConnected ? channel(status) : "-")
                LabeledContent(tr("Transmit rate"), value: status.isConnected ? "\(Int(status.transmitRate.rounded())) Mbit/s" : "-")
                LabeledContent(tr("Standard"), value: status.isConnected ? status.phyMode : "-")
            }
        }
        .formStyle(.grouped)
        .monospacedDigit()
    }

    @ViewBuilder private func networkName(_ status: WiFiStatus) -> some View {
        if !status.isConnected {
            Text(tr("Not connected"))
        } else if let name = status.ssid {
            Text(name)
        } else {
            HStack {
                Text(tr("Name hidden (needs Location access)"))
                if model.wifiNameAccess == .notDetermined {
                    Button(tr("Allow…")) { model.requestWiFiNameAccess() }
                        .help(tr("Ask macOS for location permission, which Wi-Fi network names use"))
                } else {
                    Button(tr("Open Location Settings")) { model.openSystemSettings(.location) }
                }
            }
        }
    }

    private func channel(_ status: WiFiStatus) -> String {
        var text = "\(status.channel), \(status.band.title)"
        if let width = status.channelWidth { text += ", \(width) MHz" }
        return text
    }
}
