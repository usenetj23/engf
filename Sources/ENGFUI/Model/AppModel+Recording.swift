import Foundation
import ENGFCore

extension AppModel {
    public func canRecord(_ app: AppIdentity) -> Bool { recording == nil && !isHidden(app) }

    public func startRecording(_ app: AppIdentity, duration: TimeInterval) {
        guard canRecord(app), AppRecording.durations.contains(duration) else { return }
        recordingActivity = [:]
        recording = AppRecording(app: app, started: clock(), duration: duration, connections: Array(flows.values))
    }

    func noteRecordingActivity(_ c: Connection, at: Date) {
        guard let recording, c.app.id == recording.app.id else { return }
        recordingActivity[c.id] = recording.firstActivity(recordingActivity[c.id], at: at)
    }

    public func stopRecording() { finishRecording(now: clock()) }

    public func cancelRecording() {
        recording = nil
        recordingActivity = [:]
    }

    func finishRecordingIfDue(now: Date) {
        guard let recording, recording.isDue(at: now) else { return }
        finishRecording(now: now)
    }

    func finishRecording(now: Date) {
        guard let current = recording else { return }
        recording = nil
        finishedRecording = current.report(connections: Array(flows.values), ended: now, activity: recordingActivity)
        recordingActivity = [:]
        if settings.notificationsEnabled {
            postNotification(tr("Recording finished"), tr("\(current.app.name): choose where to save the report in eNGF."), "notice")
        }
    }
}
