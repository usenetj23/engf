import Foundation

public enum AccountHome {
    public static let path: String? = {
        var buffer = [CChar](repeating: 0, count: 4096)
        var record = passwd()
        var found: UnsafeMutablePointer<passwd>?
        var status = getpwuid_r(getuid(), &record, &buffer, buffer.count, &found)
        while status == ERANGE, buffer.count < 1 << 20 {
            buffer = [CChar](repeating: 0, count: buffer.count * 2)
            status = getpwuid_r(getuid(), &record, &buffer, buffer.count, &found)
        }
        guard status == 0, found != nil, let folder = record.pw_dir, folder.pointee != 0 else { return nil }
        return String(cString: folder)
    }()

    public static var dataFolder: URL { dataFolder(accountHome: path) }

    static func dataFolder(accountHome: String?) -> URL {
        URL(fileURLWithPath: accountHome ?? unavailable, isDirectory: true)
            .appendingPathComponent("Library/Application Support/eNGF", isDirectory: true)
    }

    static let unavailable = "/dev/null/eNGF-no-account"

    public static func isUsed(by home: String, account: String? = path) -> Bool {
        guard let account, !account.isEmpty, !home.isEmpty else { return false }
        func resolved(_ path: String) -> String { URL(fileURLWithPath: path, isDirectory: true).resolvingSymlinksInPath().path }
        return resolved(home) == resolved(account)
    }
}
