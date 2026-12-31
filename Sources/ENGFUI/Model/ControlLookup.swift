import AppKit
import ENGFCore

nonisolated struct ControlNames: Sendable, Equatable {
    var programs: Set<String> = [], scripts: Set<String> = []
    var byPath: Set<String> = []

    init(programs: Set<String> = [], scripts: Set<String> = [], byPath: Set<String> = []) {
        self.programs = programs; self.scripts = scripts; self.byPath = byPath
    }

    init(_ text: RulePaste.Text) { self.init(programs: text.programs, scripts: text.scripts, byPath: text.byPath) }

    var isEmpty: Bool { programs.isEmpty && scripts.isEmpty }
}

nonisolated struct ControlPrograms: Sendable {
    private(set) var programs: [String: AppRef?] = [:]
    private(set) var scripts: [String: ScriptRef?] = [:]
    private(set) var hashes: [String: String] = [:]

    init(_ names: ControlNames) {
        for name in names.programs {
            let ref = Self.program(name)
            programs[name] = .some(ref)
            guard let path = ref?.path, hashes[path] == nil, ref?.identifyBy == .path || names.byPath.contains(name) else { continue }
            hashes[path] = AppIdentityResolver.codeHash(executablePath: path)
        }
        for name in names.scripts { scripts[name] = .some(ScriptRef.file(at: name)) }
    }

    private static func program(_ written: String) -> AppRef? {
        let url = written.hasPrefix("/") ? URL(fileURLWithPath: written) : NSWorkspace.shared.urlForApplication(withBundleIdentifier: written)
        guard let url, FileManager.default.fileExists(atPath: url.path), let found = AppCatalog.candidate(forFileAt: url) else { return nil }
        var info = stat()
        guard found.path.map({ stat($0, &info) == 0 && info.st_mode & S_IFMT == S_IFREG }) ?? true else { return nil }
        return found.ref()
    }
}

final class ControlLookup {
    enum Result: Sendable {
        case found(ControlPrograms)
        case tookTooLong
        case busy
    }

    var seconds = ControlLookups.runningSeconds, waitingSeconds = ControlLookups.waitingSeconds
    var read: @Sendable (ControlNames) -> ControlPrograms = { ControlPrograms($0) }

    private struct Job {
        var names: ControlNames
        var answer: CheckedContinuation<Result, Never>
    }

    private let lookups = ControlLookups()
    private var jobs: [UInt64: Job] = [:]
    var stuck: Int { lookups.stuck }

    func programs(_ names: ControlNames) async -> Result {
        if names.isEmpty { return .found(ControlPrograms(names)) }
        guard let id = lookups.add() else { return .busy }
        return await withCheckedContinuation { continuation in
            jobs[id] = Job(names: names, answer: continuation)
            after(waitingSeconds) { $0.note(.gaveUp, id, .busy) }
            startNext()
        }
    }

    private func startNext() {
        while let (id, isRefused) = lookups.turn() {
            guard !isRefused, let names = jobs[id]?.names else {
                jobs.removeValue(forKey: id)?.answer.resume(returning: .busy)
                continue
            }
            let read = read
            DispatchQueue(label: "engf.control-lookup", qos: .userInitiated).async {
                let found = read(names)
                DispatchQueue.main.async { self.note(.finished, id, .found(found)) }
            }
            after(seconds) { $0.note(.ranOut, id, .tookTooLong) }
        }
    }

    private func note(_ event: ControlLookups.Event, _ id: UInt64, _ result: Result) {
        if lookups.note(event, id) { jobs.removeValue(forKey: id)?.answer.resume(returning: result) }
        startNext()
    }

    private func after(_ seconds: TimeInterval, _ act: @escaping @MainActor (ControlLookup) -> Void) {
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { act(self) }
    }
}
