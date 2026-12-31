import SwiftUI
import ENGFCore

struct LanDevicesCard: View {
    @Environment(AppModel.self) private var model
    static let presenceWindow: TimeInterval = 6 * 3600
    static let collapsedLimit = 12
    @State private var showsAll = false

    static func visibleCount(total: Int, showsAll: Bool) -> Int { showsAll ? total : min(total, collapsedLimit) }

    private var shown: [LanDevice] {
        LanDevices.recent(model.lanDevices, within: LanDevicesCard.presenceWindow)
            .filter { LanDevices.lanVisible($0) }
            .sorted { ($0.displayName).lowercased() < ($1.displayName).lowercased() }
    }

    var body: some View {
        let devices = shown
        SectionCard(tr("LAN Devices"), symbol: "network", accessory: {
            HStack(spacing: Theme.Spacing.s) {
                Text(devices.isEmpty ? tr("none yet") : "\(devices.count)")
                    .font(.caption).foregroundStyle(.secondary)
                Button(tr("Open")) { model.openWindow(id: AppModel.lanDevicesWindowID) }
                    .buttonStyle(.link).font(.caption)
            }
        }) {
            if devices.isEmpty {
                Text(tr("No neighbors seen yet"))
                    .font(.callout).foregroundStyle(.secondary)
                    .infoHelp(tr("Devices appear once macOS has talked to them"),
                              more: tr("eNGF reads the system ARP and NDP tables every minute: devices appear once macOS has talked to them."))
                    .padding(.vertical, Theme.Spacing.s)
            } else {
                let visible = Array(devices.prefix(Self.visibleCount(total: devices.count, showsAll: showsAll)))
                VStack(spacing: 0) {
                    ForEach(visible) { device in
                        row(device)
                        if device.id != visible.last?.id { Divider() }
                    }
                    if devices.count > Self.collapsedLimit {
                        Button(showsAll ? tr("Show fewer") : tr("+\(devices.count - Self.collapsedLimit) more")) { showsAll.toggle() }
                            .buttonStyle(.link).font(.caption)
                            .frame(maxWidth: .infinity, alignment: .leading).padding(.top, Theme.Spacing.xs)
                    }
                }
            }
        }
        .collapsible(key: "LAN Devices")
    }

    private func row(_ device: LanDevice) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Image(systemName: device.isIPv6 ? "network" : "cable.connector")
                .foregroundStyle(.secondary).frame(width: 18)
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text(device.displayName).font(.callout.weight(.medium))
                HStack(spacing: Theme.Spacing.xs) {
                    Text(device.ip).font(.caption.monospaced()).foregroundStyle(.secondary)
                    if let mac = device.mac {
                        Text(mac).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                }
            }
            Spacer()
            if !device.isTrusted, Date().timeIntervalSince(device.firstSeen) <= LanBaselineStore.defaultUntrustedWindow {
                TagLabel(tr("New"), tone: .warning)
            }
            if device.isTrusted {
                TagLabel(tr("Trusted"), tone: .success)
            }
            Button(device.isTrusted ? tr("Untrust") : tr("Trust")) {
                if device.isTrusted { model.unblessLANDevice(device.ip) } else { model.blessLANDevice(device.ip) }
            }
            .buttonStyle(.link)
            .font(.caption)
            .help(device.isTrusted
                  ? tr("Show this device as new again and notify about it. Traffic is not affected.")
                  : tr("Mark this device as known: it stops showing as new and no longer notifies. Traffic is not affected."))
            if device.hasPrivateMAC {
                TagLabel(device.isRandomizedMAC ? tr("Private MAC") : tr("Local MAC"), tone: .info)
            }
            if let vendor = device.vendor {
                TagLabel(vendor, tone: .neutral)
            }
            Text(Formatting.relativeTime(from: device.lastSeen))
                .font(.caption).foregroundStyle(.secondary).tabularNumbers()
        }
        .padding(.vertical, Theme.Spacing.xs)
    }
}
