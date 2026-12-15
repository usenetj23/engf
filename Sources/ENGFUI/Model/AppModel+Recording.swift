import Foundation
import ENGFCore

extension AppModel {
    public func canRecord(_ app: AppIdentity) -> Bool { recording == nil && !isHidden(app) }

    public func startRecording(_ app: AppIdentity, duration: TimeInterval) {
        guard canRecord(app), AppRecording.durations.contains(duration) else { return }
        recording = AppRecording(app: app, started: clock(), duration: duration, connections: Array(flows.values))
    }

    public func stopRecording() { finishRecording(now: clock()) }

    public func cancelRecording() { recording = nil }

    func finishRecordingIfDue(now: Date) {
        guard let recording, recording.isDue(at: now) else { return }
        finishRecording(now: now)
    }

    func finishRecording(now: Date) {
        guard let current = recording else { return }
        recording = nil
        finishedRecording = current.report(connections: Array(flows.values), ended: now)
        if settings.notificationsEnabled {
            postNotification("Recording finished", "\(current.app.name): choose where to save the report in eNGF.", "notice")
        }
    }
}
