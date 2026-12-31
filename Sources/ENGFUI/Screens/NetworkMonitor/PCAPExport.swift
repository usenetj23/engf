import AppKit
import ENGFCore

enum PCAPExport {

    @MainActor
    static func run(for connection: Connection, in model: AppModel) {
        guard let url = destination("\(connection.endpoint.displayHost)-\(connection.endpoint.port)-meta.pcap") else { return }
        do {
            try PcapWriter.write(connections: [connection], to: url)
        } catch {
            fail(tr("Could not write the PCAP file"), error.localizedDescription)
            return
        }
        let id = model.captures.addFile(url, source: .metadata)
        followUp(url, id: id, host: model.hostName(for: connection.endpoint), model: model,
                 note: tr("The file holds this flow's headers and timings. eNGF never sees payload bytes (content filter limitation). “Capture Live Packets” gets the data itself."))
    }


    @MainActor
    static func captureApplication(_ app: AppIdentity, in model: AppModel) {
        guard model.captures.activeID == nil else {
            fail(tr("A capture is already running"), tr("Stop it in the Packet Captures window first."))
            return
        }
        Task { @MainActor in
            let processes = await AppProcesses.ofAsync(executablePath: app.path)
            beginApplicationCapture(app, processes: processes, in: model)
        }
    }

    @MainActor
    private static func beginApplicationCapture(_ app: AppIdentity, processes: (names: [String], pids: [Int32]), in model: AppModel) {
        guard model.captures.activeID == nil else { return }
        guard let url = destination("\(app.name)-live.pcapng") else { return }

        let ask = NSAlert()
        ask.messageText = tr("Capture \(app.name) for \(LiveCapture.durationSeconds) s")
        ask.informativeText = tr("macOS asks for an admin password once: eNGF runs the system tcpdump filtered to the processes of \(app.name). Traffic other system services send for it may be missing.")
        ask.addButton(withTitle: tr("Start"))
        ask.addButton(withTitle: tr("Cancel"))
        guard ask.runVisibly() == .alertFirstButtonReturn else { return }

        let spec = CaptureSpec(seconds: LiveCapture.durationSeconds, maxPackets: 0,
                               processNames: processes.names, processIDs: processes.pids)
        do {
            try model.captures.start(spec, to: url) { record in
                guard record.state == .finished else {
                    fail(tr("Capture did not finish"), record.failure.map { shown($0) } ?? tr("tcpdump produced no file."))
                    return
                }
                followUp(url, id: record.id, host: app.name, model: model,
                         note: tr("A full payload capture. Open it in your pcap analyzer or inspect it in eNGF."))
            }
        } catch let error as CaptureSpec.Invalid {
            fail(tr("Cannot capture this application"), shown(error.message))
        } catch {
            fail(tr("Could not start the capture"), error.localizedDescription)
        }
    }

    static func captureLive(for connection: Connection, in model: AppModel) {
        guard model.captures.activeID == nil else {
            fail(tr("A capture is already running"), tr("Stop it in the Packet Captures window first."))
            return
        }
        let ip = connection.endpoint.ip
        guard !ip.isEmpty, IPAddress(ip) != nil else {
            fail(tr("Cannot capture this connection"), tr("The endpoint has no usable IP address."))
            return
        }
        guard let url = destination("\(connection.endpoint.displayHost)-\(connection.endpoint.port)-live.pcap") else { return }

        let ask = NSAlert()
        ask.messageText = tr("Capture live packets for \(LiveCapture.durationSeconds) s")
        ask.informativeText = tr("macOS asks for an admin password once: eNGF runs the system tcpdump filtered to \(ip) port \(String(connection.endpoint.port)). When it finishes, you choose what to do with the file.")
        ask.addButton(withTitle: tr("Start"))
        ask.addButton(withTitle: tr("Cancel"))
        guard ask.runVisibly() == .alertFirstButtonReturn else { return }

        let spec = CaptureSpec(seconds: LiveCapture.durationSeconds, maxPackets: 0,
                               hosts: .init(values: ip), ports: .init(values: "\(connection.endpoint.port)"))
        let host = model.hostName(for: connection.endpoint)
        do {
            try model.captures.start(spec, to: url) { record in
                guard record.state == .finished else {
                    fail(tr("Capture did not finish"), record.failure.map { shown($0) } ?? tr("tcpdump produced no file."))
                    return
                }
                followUp(url, id: record.id, host: host, model: model,
                         note: tr("A full payload capture. Open it in your pcap analyzer or inspect it in eNGF."))
            }
        } catch let error as CaptureSpec.Invalid {
            fail(tr("Cannot capture this connection"), shown(error.message))
        } catch LiveCapture.CommandError.invalidUserName {
            fail(tr("Cannot capture this connection"),
                 tr("Your account name contains characters tcpdump cannot be given safely, so the capture was not started."))
        } catch {
            fail(tr("Could not start the capture"), error.localizedDescription)
        }
    }


    @MainActor
    private static func destination(_ name: String) -> URL? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        return panel.runVisibly() == .OK ? panel.url : nil
    }

    @MainActor
    private static func followUp(_ url: URL, id: UUID, host: String, model: AppModel, note: String) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = tr("PCAP ready for \(host)")
        alert.informativeText = note
        alert.addButton(withTitle: tr("Open in pcap analyzer"))
        alert.addButton(withTitle: tr("Reveal in Finder"))
        alert.addButton(withTitle: tr("Analyze in eNGF"))
        alert.addButton(withTitle: tr("Done"))
        switch alert.runVisibly() {
        case .alertFirstButtonReturn:
            model.openCaptures([url])
        case .alertSecondButtonReturn:
            NSWorkspace.shared.activateFileViewerSelecting([url])
        case .alertThirdButtonReturn:
            model.showCaptures(selecting: id)
        default: break
        }
    }

    private static func fail(_ title: String, _ text: String) {
        Task { @MainActor in
            let a = NSAlert()
            a.messageText = title
            a.informativeText = text
            a.runVisibly()
        }
    }
}
