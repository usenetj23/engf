import Foundation
import ENGFCore
import os

extension AppModel {
    var hasLANScanRules: Bool {
        let ids = [LanScanRule.outgoingID, LanScanRule.repliesID]
        return ids.allSatisfy { id in rules.contains { $0.id == id && $0.isEnabled } }
            && (activeProfile?.enabledGroupIDs.contains(LanScanRule.groupID) ?? true)
    }

    func addLANScanRules() {
        guard let path = Bundle.main.executablePath else { return }
        let app = AppIdentityResolver().identity(executablePath: path).ref()
        if !groups.contains(where: { $0.id == LanScanRule.groupID }) {
            let group = RuleGroup(id: LanScanRule.groupID, name: LanScanRule.groupName, color: .gray,
                                  sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
            groups.append(group)
            persist(.groups([group]))
        }
        for rule in LanScanRule.rules(app: app, createdAt: Date()) {
            if let existing = rules.first(where: { $0.id == rule.id }) {
                if !existing.isEnabled { var enabled = existing; enabled.isEnabled = true; updateRule(enabled) }
            } else {
                addRule(rule)
            }
        }
        if var profile = activeProfile, !profile.enabledGroupIDs.contains(LanScanRule.groupID) {
            profile.enabledGroupIDs.insert(LanScanRule.groupID)
            updateProfile(profile)
        }
    }

    func scanLAN(_ hosts: [String]) {
        guard !isScanningLAN, !hosts.isEmpty else { return }
        isScanningLAN = true
        let listen = layer2Scanner
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(2))
            async let announced = listen?() ?? []
            let pinged = await Task.detached(priority: .userInitiated) { LanScanner.ping(hosts) }.value
            self?.absorbScan(pinged, now: Date())
            let neighbours = await self?.neighbourScanner?() ?? []
            let present = Set(pinged.compactMap(\.ip)).union(neighbours.filter { $0.mac != nil }.map(\.ip))
            let asked = hosts.filter(present.contains)
            let answered = await Task.detached(priority: .userInitiated) { LanScanner.identify(asked) }.value
            self?.absorbScan(answered, now: Date())
            self?.absorbScan(await announced, now: Date())
            self?.isScanningLAN = false
            self?.refreshLANDevices()
        }
    }

    func absorbScan(_ findings: [LanFinding], now: Date) {
        let counts = Dictionary(grouping: findings, by: \.source.title).mapValues(\.count)
        Logger(subsystem: "io.github.usenetj23.engf.app", category: "networks")
            .info("LAN scan: \(counts.sorted { $0.key < $1.key }.map { "\($0.key) \($0.value)" }.joined(separator: ", "), privacy: .public)")
        for finding in findings.sorted(by: { Self.weight($0.source) < Self.weight($1.source) }) {
            let mac = finding.mac.flatMap(OuiPrefix.canonicalMAC)
            guard let ip = finding.ip ?? mac.flatMap({ mac in lanDevices.first { $0.mac == mac }?.ip }),
                  isNeighbourAddress(ip) else { continue }
            var device = LanDevice(ip: ip, mac: mac, source: finding.source, firstSeen: now)
            device.about = finding.about
            if let known = lanDevices.first(where: { $0.id == device.id }) {
                device.flags = known.flags
                if Self.weight(finding.source) == 0 {
                    if known.about.model != nil { device.about.model = nil }
                    if known.about.os != nil { device.about.os = nil }
                }
            }
            lanDevices = LanDevices.merge(lanDevices, [applyBaselineTrust(device)], at: now)
        }
    }

    private static func weight(_ source: LanDeviceSource) -> Int {
        switch source {
        case .ping, .ssdp, .service: 0
        case .netbios, .snmp: 1
        default: 2
        }
    }
}
