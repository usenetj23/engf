import Foundation
import os

final class CheckedPrograms: Sendable {
    struct State: Hashable, Sendable {
        var device: Int32, inode: UInt64, size: Int64
        var modified: [Int], statusChanged: [Int]

        init(_ info: stat) {
            device = info.st_dev; inode = info.st_ino; size = info.st_size
            modified = [info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec]
            statusChanged = [info.st_ctimespec.tv_sec, info.st_ctimespec.tv_nsec]
        }

        init?(path: String) {
            var info = stat()
            guard stat(path, &info) == 0 else { return nil }
            self.init(info)
        }

        static func ofProgram(at path: String) -> [State?]? {
            guard let program = State(path: path) else { return nil }
            let folder = (path as NSString).deletingLastPathComponent
            guard folder.hasSuffix("/Contents/MacOS") else { return [program] }
            let contents = (folder as NSString).deletingLastPathComponent
            return [program, State(path: contents + "/Info.plist"), State(path: contents + "/_CodeSignature/CodeResources")]
        }
    }

    private struct Checked: Sendable {
        var state: [State?], signing: CodeSigning, at: ContinuousClock.Instant
    }

    static let lifetime: Duration = .seconds(3600)
    private let known = OSAllocatedUnfairLock<[String: Checked]>(initialState: [:])

    func signing(of path: String, now: ContinuousClock.Instant = .now, check: () -> CodeSigning) -> CodeSigning {
        guard let state = State.ofProgram(at: path) else { return check() }
        let isFresh = { @Sendable (checked: Checked) in checked.at.duration(to: now) < Self.lifetime }
        if let checked = known.withLock({ $0[path] }), checked.state == state, isFresh(checked) { return checked.signing }
        let signing = check()
        let isKept = signing.kind != .unsigned && State.ofProgram(at: path) == state
        known.withLock { all in
            all = all.filter { isFresh($0.value) }
            all[path] = isKept ? Checked(state: state, signing: signing, at: now) : nil
        }
        return signing
    }
}
