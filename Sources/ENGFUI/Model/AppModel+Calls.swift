import Foundation
import ENGFCore

extension AppModel {
    private static let callPollSeconds = 3

    func pollCall(tick: Int) {
        guard tick % Self.callPollSeconds == 0, settings.callProfileID != nil || isOnCall || profileBeforeCall != nil, !isReadingMicrophone else { return }
        isReadingMicrophone = true
        Task { [weak self] in
            let inUse = await Task.detached(priority: .utility) { MicrophoneState.isInUse() }.value
            guard let self else { return }
            self.isReadingMicrophone = false
            self.observeMicrophone(inUse: inUse, at: self.clock())
        }
    }

    static let callStateKey = "callState"

    private struct CallState: Codable {
        var before: UUID
        var call: UUID
    }

    func restoreCallState(_ raw: String?) {
        guard let raw, let state = try? JSONDecoder().decode(CallState.self, from: Data(raw.utf8)) else { return }
        profileBeforeCall = state.before
        callProfileUsed = state.call
    }

    var profileApartFromCall: UUID? { callProfileUsed == activeProfileID ? profileBeforeCall ?? activeProfileID : activeProfileID }

    func rememberCall(before: UUID?, call: UUID?) {
        profileBeforeCall = before
        callProfileUsed = call
        let json = before.flatMap { b in call.map { CallState(before: b, call: $0) } }
            .flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) }
        persist(.setting(Self.callStateKey, json ?? ""))
    }

    func observeMicrophone(inUse: Bool, at now: Date) {
        if !inUse, !isOnCall, profileBeforeCall != nil, !callTracker.isOnCall { endCall() }
        let wanted = settings.callProfileID != nil
        guard callTracker.observe(inUse: inUse && wanted, at: now) else { return }
        isOnCall = callTracker.isOnCall
        if isOnCall {
            guard let id = settings.callProfileID, let profile = profiles.first(where: { $0.id == id && isHere($0.machineID) }),
                  profile.id != activeProfileID else { return }
            rememberCall(before: activeProfileID, call: profile.id)
            switchProfile(profile.id)
            noticeCall(started: true, profile: profile)
        } else {
            endCall()
        }
    }

    private func endCall() {
        guard let before = profileBeforeCall else { return }
        let used = callProfileUsed
        rememberCall(before: nil, call: nil)
        guard let used, activeProfileID == used, used != before,
              let back = profiles.first(where: { $0.id == before }) else { return }
        switchProfile(back.id)
        noticeCall(started: false, profile: back)
    }
}
