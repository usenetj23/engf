import AppKit

enum Relaunch {
    static func opener(of application: URL, after pid: Int32) -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", #"while kill -0 "$0" 2>/dev/null; do sleep 0.2; done; exec /usr/bin/open "$1""#,
                             String(pid), application.path]
        return process
    }

    static func now(noting refusedKeys: [String]) throws {
        if !refusedKeys.isEmpty {
            let alert = NSAlert()
            alert.messageText = tr("Some keys were not stored")
            alert.informativeText = tr("The Keychain refused the keys for \(refusedKeys.joined(separator: ", ")). Enter them again in Settings once eNGF has started again.")
            alert.runVisibly()
        }
        try now()
    }

    static func now() throws {
        try opener(of: Bundle.main.bundleURL, after: ProcessInfo.processInfo.processIdentifier).run()
        NSApp.perform(#selector(NSApplication.terminate(_:)), with: nil, afterDelay: 0)
        DispatchQueue.global().asyncAfter(deadline: .now() + giveUpAfter) { exit(0) }
    }

    static let giveUpAfter: DispatchTimeInterval = .seconds(12)
}
