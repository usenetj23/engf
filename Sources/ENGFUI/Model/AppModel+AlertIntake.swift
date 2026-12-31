import Foundation
import ENGFCore

extension AppModel {
    func enqueueAlert(_ alert: PendingAlert) {
        guard let queue = alertQueue else { return }
        watchIfNew(alert.app, since: alert.createdAt)
        if isLetThroughWhileWatched(alert) {
            tellFilter([alert], AlertDecision(action: .allow, remember: .once, origin: .watched), after: configurationSent)
            return
        }
        if let reason = reasonNotToAsk() { releaseUnasked([alert], origin: reason); return }
        var located = alert
        if located.endpoint.geo == nil { located.endpoint.geo = geoIP?.lookup(ip: located.endpoint.ip) }
        let waiting = queue.alerts.count
        queue.enqueue(located)
        guard queue.alerts.count > waiting else { return }
        overflowNoticed = false
        notifyPrompt(located)
        playAlertSoundOncePerBurst()
    }

    private func reasonNotToAsk() -> AlertDecision.Origin? {
        if !settings.showAlerts { return .alertsOff }
        if hasReadSettings, !settings.hasCompletedOnboarding, isOnboardingShown { return .firstStart }
        return nil
    }

    private func playAlertSoundOncePerBurst() {
        guard settings.playAlertSound else { return }
        let now = Date()
        guard Due.isDue(lastAlertSoundAt, every: Self.alertSoundInterval, now: now) else { return }
        lastAlertSoundAt = now
        alertSound()
    }

    public func alertQueueOverflowed(_ alert: PendingAlert) {
        if !overflowNoticed {
            overflowNoticed = true
            lastError = ModelError(title: tr("Too many alerts are waiting"),
                                   message: tr("\(pendingAlerts.count) connections are waiting for an answer, so eNGF is denying new ones without asking, starting with one from \(alert.app.name). Answer the waiting alerts, or switch to Silent Allow or Silent Deny."))
        }
        tellFilter([alert], AlertDecision(action: .deny, remember: .once, origin: .queueFull))
    }

    func releaseUnasked(_ alerts: [PendingAlert], origin: AlertDecision.Origin = .alertsOff) {
        tellFilter(held(alerts), AlertDecision(action: .allow, remember: .once, origin: origin))
    }

    private func tellFilter(_ alerts: [PendingAlert], _ decision: AlertDecision, after sent: Task<Void, Never>? = nil) {
        guard let filter = backend, !alerts.isEmpty else { return }
        Task {
            await sent?.value
            for alert in alerts { await filter.resolve(alert: alert, decision: decision) }
        }
    }
}
