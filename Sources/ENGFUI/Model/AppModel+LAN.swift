import Foundation
import ENGFCore

extension AppModel {
    func refreshLANDevices(now: Date = Date()) {
        guard !lanRefreshInFlight else { return }
        lanRefreshInFlight = true
        let seenLAN = connections.compactMap { connection -> (ip: String, interface: String?)? in
            guard connection.endpoint.onLocalSubnet == true, connection.app.bundleID != FilterIPC.appBundleID,
                  let address = IPAddress(connection.endpoint.ip),
                  !address.isMulticast, !address.isBroadcast, !address.isLocal else { return nil }
            return (connection.endpoint.ip, connection.interface.name)
        }
        let scanner = neighbourScanner
        Task.detached(priority: .utility) {
            var discovered: [LanDevice] = []
            if let neighbours = await scanner?() {
                discovered = NeighbourTable.devices(from: neighbours, at: now)
                discovered.append(contentsOf: Self.ipv6Routers(at: now))
            } else {
                if let arp = Self.captureText("/usr/sbin/arp", ["-a", "-n"]) {
                    discovered.append(contentsOf: LanDevices.parseArpTable(arp, at: now).devices)
                }
                if let ndp = Self.captureText("/usr/sbin/ndp", ["-a", "-n"]) {
                    discovered.append(contentsOf: LanDevices.parseNDPTable(ndp, at: now).devices)
                }
            }
            let hidden = Self.isNeighbourTableHidden(discovered)
            let own = NeighbourTable.ownAddresses()
            let route = Self.captureText("/sbin/route", ["-n", "get", "default"])
            if let route, let gateway = Self.parseDefaultGateway(route) {
                discovered.append(gateway)
            }
            for peer in seenLAN {
                discovered.append(LanDevice(ip: peer.ip, interface: peer.interface,
                                            source: .flow, firstSeen: now))
            }
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.lanRefreshInFlight = false
                self.neighbourTableHidden = hidden
                self.ownAddresses = own
                self.absorbLANObservations(discovered, now: now)
            }
        }
    }

    func isNeighbourAddress(_ ip: String) -> Bool {
        guard let address = IPAddress(ip) else { return false }
        return !ownAddresses.contains(address) && !LanNetwork.isBroadcast(ip, of: Array(network.subnets))
    }

    func absorbLANObservations(_ discovered: [LanDevice], now: Date) {
        let discovered = discovered.filter { isNeighbourAddress($0.ip) }
        lanDevices.removeAll { !isNeighbourAddress($0.ip) }
        observeNeighbours(discovered, now: now)
        if lanBaseline.merge(live: discovered, now: now) { persistLANBaseline() }
        lanDevices = LanDevices.merge(lanDevices, discovered.map { applyBaselineTrust($0) }, at: now)
        notifyNewLANDevices(now: now)
    }

    nonisolated static func parseDefaultGateway(_ text: String) -> LanDevice? {
        var gateway: String?, interface: String?
        for line in text.components(separatedBy: "\n") {
            let parts = line.trimmingCharacters(in: .whitespaces)
                .split(separator: ":", maxSplits: 1, omittingEmptySubsequences: true)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            if key == "gateway", !value.isEmpty { gateway = value }
            if key == "interface", !value.isEmpty { interface = value }
        }
        guard let gateway else { return nil }
        return LanDevice(ip: gateway, interface: interface, hostname: "Default gateway",
                         source: .gateway, firstSeen: Date())
    }

    nonisolated static func captureText(_ path: String, _ arguments: [String], timeout: TimeInterval = 5) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        let out = Pipe()
        process.standardOutput = out
        process.standardError = Pipe()
        do { try process.run() } catch { return nil }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) { if process.isRunning { process.terminate() } }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return nil }
        return String(data: data, encoding: .utf8)
    }


    func applyBaselineTrust(_ device: LanDevice) -> LanDevice {
        guard let record = lanBaseline.record(for: device.ip) else { return device }
        var device = device
        device.isTrusted = record.blessed
        if let label = record.label, !label.isEmpty { device.userLabel = label }
        return device
    }

    public func blessLANDevice(_ address: String) {
        if lanBaseline.record(for: address) == nil,
           let device = lanDevices.first(where: { $0.ip == LanDevices.normalize(ip: address) }) {
            lanBaseline.merge(live: [device], now: device.lastSeen)
        }
        lanBaseline.bless(address: address)
        applyBaselineTrustToDevices()
        persistLANBaseline()
    }

    public func unblessLANDevice(_ address: String) {
        lanBaseline.unbless(address: address)
        applyBaselineTrustToDevices()
        persistLANBaseline()
    }

    private func applyBaselineTrustToDevices() {
        lanDevices = lanDevices.map { applyBaselineTrust($0) }
    }

    private func notifyNewLANDevices(now: Date) {
        for device in lanBaseline.newUntrusted(now: now) where !notifiedNewLANDevices.contains(device.address) {
            notifiedNewLANDevices.insert(device.address)
            notifyNewDevice(device.label ?? device.hostname ?? device.address, address: device.address)
        }
    }

    private func persistLANBaseline() {
        guard let data = try? JSONEncoder().encode(lanBaseline) else { return }
        persist(.setting(StoreKey.lanBaseline, String(decoding: data, as: UTF8.self)))
    }
}
