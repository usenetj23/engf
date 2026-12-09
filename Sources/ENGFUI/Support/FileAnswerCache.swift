import Foundation

final class FileAnswerCache<Answer> {
    private struct Stamp: Equatable {
        var inode: UInt64
        var size: Int64
        var seconds: Int
        var nanoseconds: Int
    }

    private var entries: [String: (stamp: Stamp, answer: Answer)] = [:]

    func answer(for path: String, _ work: (String) -> Answer) -> Answer {
        var info = stat()
        guard stat(path, &info) == 0 else {
            entries[path] = nil
            return work(path)
        }
        let stamp = Stamp(inode: UInt64(info.st_ino), size: Int64(info.st_size),
                          seconds: info.st_mtimespec.tv_sec, nanoseconds: info.st_mtimespec.tv_nsec)
        if let entry = entries[path], entry.stamp == stamp { return entry.answer }
        let answer = work(path)
        entries[path] = (stamp, answer)
        return answer
    }
}
