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
                ContentUnavailableView("No Wi-Fi Interface", systemImage: "wifi.slash")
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
            Section("Connection") {
                LabeledContent("Network") { networkName(status) }
                LabeledContent("Interface", value: status.interfaceName ?? "-")
                LabeledContent("Power", value: status.isPoweredOn ? "On" : "Off")
                LabeledContent("Security", value: status.isConnected ? status.security : "-")
            }
            Section("Signal") {
                LabeledContent("Signal (RSSI)", value: status.isConnected ? "\(status.rssi) dBm" : "-")
                LabeledContent("Noise", value: status.isConnected && status.noise != 0 ? "\(status.noise) dBm" : "-")
                LabeledContent("Signal to noise") {
                    Text(status.snr.map { "\($0) dB" } ?? "-")
                }
                LabeledContent("Quality", value: status.quality?.title ?? "-")
            }
            Section("Link") {
                LabeledContent("Channel", value: status.isConnected ? channel(status) : "-")
                LabeledContent("Transmit rate", value: status.isConnected ? "\(Int(status.transmitRate.rounded())) Mbit/s" : "-")
                LabeledContent("Standard", value: status.isConnected ? status.phyMode : "-")
            }
        }
        .formStyle(.grouped)
        .monospacedDigit()
    }

    @ViewBuilder private func networkName(_ status: WiFiStatus) -> some View {
        if !status.isConnected {
            Text("Not connected")
        } else if let name = status.ssid {
            Text(name)
        } else {
            HStack {
                Text("Name hidden (needs Location access)")
                if model.wifiNameAccess == .notDetermined {
                    Button("Allow…") { model.requestWiFiNameAccess() }
                        .help("Ask macOS for location permission, which Wi-Fi network names use")
                } else {
                    Button("Open Location Settings") { model.openSystemSettings(.location) }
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
