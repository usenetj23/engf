import Foundation

final class FileAnswerCache<Answer> {
    private var entries: [String: (stamp: FileStamp, answer: Answer)] = [:]

    func answer(for path: String, _ work: (String) -> Answer) -> Answer {
        guard let stamp = FileStamp(path) else {
            entries[path] = nil
            return work(path)
        }
        if let entry = entries[path], entry.stamp == stamp { return entry.answer }
        let answer = work(path)
        entries[path] = (stamp, answer)
        return answer
    }
}

final class BackgroundFileAnswers<Answer: Sendable> {
    private var entries: [String: (stamp: FileStamp, answer: Answer)] = [:]
    private var working: Set<String> = []
    private let work: @Sendable (String) -> Answer
    var learned: () -> Void = {}
    private lazy var announce = Coalesced { [weak self] in self?.learned() }

    init(_ work: @escaping @Sendable (String) -> Answer) { self.work = work }

    func answer(for path: String) -> Answer? {
        guard let stamp = FileStamp(path) else { entries[path] = nil; return nil }
        if let entry = entries[path], entry.stamp == stamp { return entry.answer }
        guard working.insert(path).inserted else { return nil }
        let work = self.work
        Task {
            let answer = await Task.detached(priority: .utility) { work(path) }.value
            working.remove(path)
            entries[path] = (stamp, answer)
            announce.signal()
        }
        return nil
    }
}

final class Coalesced {
    private let action: () -> Void
    private var isScheduled = false

    init(_ action: @escaping () -> Void) { self.action = action }

    func signal() {
        guard !isScheduled else { return }
        isScheduled = true
        Task {
            isScheduled = false
            action()
        }
    }
}

struct FileStamp: Equatable {
    var inode: UInt64
    var size: Int64
    var seconds: Int
    var nanoseconds: Int

    init?(_ path: String) {
        var info = stat()
        guard stat(path, &info) == 0 else { return nil }
        inode = UInt64(info.st_ino); size = Int64(info.st_size)
        seconds = info.st_mtimespec.tv_sec; nanoseconds = info.st_mtimespec.tv_nsec
    }
}
