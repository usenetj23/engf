import AppKit

enum Relaunch {
    static func opener(of application: URL, after pid: Int32) -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", #"while kill -0 "$0" 2>/dev/null; do sleep 0.2; done; exec /usr/bin/open "$1""#,
                             String(pid), application.path]
        return process
    }

    static func now() throws {
        try opener(of: Bundle.main.bundleURL, after: ProcessInfo.processInfo.processIdentifier).run()
        NSApp.perform(#selector(NSApplication.terminate(_:)), with: nil, afterDelay: 0)
    }
}
