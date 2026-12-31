import Darwin
import Foundation
import ENGFCore

extension AppModel {
    var pausedPrograms: [EncryptionEvent] { paused.events }

    func noteEncryption(_ event: EncryptionEvent) -> SecurityAlert {
        if event.isPaused { paused.add([event]) }
        return finding(for: event)
    }

    public func setPausedPrograms(_ events: [EncryptionEvent]) {
        let known = Set(pausedPrograms.map(\.execution))
        let new = events.filter { event in !known.contains(event.execution) && !(event.execution.map(settledPrograms.contains) ?? true) }
        guard !new.isEmpty else { return }
        paused.add(new)
        refreshSecurityIntelligence(now: clock())
    }

    func pausedProgramFindings() -> [SecurityAlert] {
        guard !paused.events.isEmpty else { return [] }
        paused.refresh(programState)
        return pausedPrograms.map(finding(for:))
    }

    private func finding(for event: EncryptionEvent) -> SecurityAlert {
        SystemNoticeFindings.finding(for: event, program: Self.programName(event.process.path))
    }

    func pausedProgram(of alert: SecurityAlert) -> EncryptionEvent? {
        guard alert.kind == .filesEncrypted else { return nil }
        return pausedPrograms.last { SystemNoticeFindings.entity(of: $0) == alert.entity }
    }

    @discardableResult func resumeProgram(_ event: EncryptionEvent) -> String? { settle(event, with: SIGCONT, "\(Self.programName(event.process.path)), paused by eNGF, went on.") }

    @discardableResult func endPausedProgram(_ event: EncryptionEvent) -> String? { settle(event, with: SIGKILL, "\(Self.programName(event.process.path)), paused by eNGF, was ended.") }

    func allowPausedProgram(_ event: EncryptionEvent) -> String? {
        setCaptureAccessRule(for: event.process, allow: true, in: .encryption, fromFinding: true)
    }

    func resumePausedPrograms() {
        for event in pausedPrograms { resumeProgram(event) }
    }

    private func settle(_ event: EncryptionEvent, with signal: Int32, _ done: String) -> String? {
        let result = event.execution.map { signalProgram($0, signal) } ?? ESRCH
        guard result == 0 || result == ESRCH else { return tr("macOS refused it: \(String(cString: strerror(result))).") }
        paused.remove { $0.execution == event.execution }
        if let execution = event.execution { settledPrograms = (settledPrograms + [execution]).suffix(100) }
        let name = Self.programName(event.process.path)
        auditLog?.append("files encrypted", result == 0 ? done : "\(name), paused by eNGF, had already ended.", at: clock())
        return nil
    }
}
