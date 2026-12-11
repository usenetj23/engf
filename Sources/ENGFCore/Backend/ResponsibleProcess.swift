import Foundation
import Darwin

public enum ResponsibleProcess {
    private typealias Lookup = @convention(c) (pid_t) -> pid_t

    private static let lookup: Lookup? = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "responsibility_get_pid_responsible_for_pid")
        .map { unsafeBitCast($0, to: Lookup.self) }

    public static func executable(for pid: Int32) -> String? {
        self.pid(for: pid).flatMap(AppIdentityResolver.executablePath(pid:))
    }

    public static func pid(for pid: Int32) -> Int32? {
        guard let lookup else { return nil }
        let responsible = lookup(pid)
        return responsible > 1 && responsible != pid ? responsible : nil
    }
}
