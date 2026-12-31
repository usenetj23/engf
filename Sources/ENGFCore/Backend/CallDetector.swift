import Foundation
import CoreAudio

public enum MicrophoneState {
    public static func isInUse() -> Bool {
        inputDevices().contains { isRunning($0) }
    }

    private static func inputDevices() -> [AudioObjectID] {
        var address = AudioObjectPropertyAddress(mSelector: kAudioHardwarePropertyDevices, mScope: kAudioObjectPropertyScopeGlobal,
                                                 mElement: kAudioObjectPropertyElementMain)
        var size: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &address, 0, nil, &size) == noErr, size > 0 else { return [] }
        var devices = [AudioObjectID](repeating: 0, count: Int(size) / MemoryLayout<AudioObjectID>.size)
        guard AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &address, 0, nil, &size, &devices) == noErr else { return [] }
        return devices.filter(hasInput)
    }

    private static func hasInput(_ device: AudioObjectID) -> Bool {
        var address = AudioObjectPropertyAddress(mSelector: kAudioDevicePropertyStreams, mScope: kAudioDevicePropertyScopeInput,
                                                 mElement: kAudioObjectPropertyElementMain)
        var size: UInt32 = 0
        return AudioObjectGetPropertyDataSize(device, &address, 0, nil, &size) == noErr && size > 0
    }

    private static func isRunning(_ device: AudioObjectID) -> Bool {
        var address = AudioObjectPropertyAddress(mSelector: kAudioDevicePropertyDeviceIsRunningSomewhere, mScope: kAudioObjectPropertyScopeGlobal,
                                                 mElement: kAudioObjectPropertyElementMain)
        var running: UInt32 = 0
        var size = UInt32(MemoryLayout<UInt32>.size)
        return AudioObjectGetPropertyData(device, &address, 0, nil, &size, &running) == noErr && running != 0
    }
}

public struct CallTracker: Sendable {
    public static let startAfter: TimeInterval = 4
    public static let endAfter: TimeInterval = 30

    public private(set) var isOnCall = false
    private var differingSince: Date?

    public init() {}

    public mutating func observe(inUse: Bool, at now: Date) -> Bool {
        guard inUse != isOnCall else { differingSince = nil; return false }
        let since = min(differingSince ?? now, now)
        differingSince = since
        guard now.timeIntervalSince(since) >= (inUse ? Self.startAfter : Self.endAfter) else { return false }
        isOnCall = inUse
        differingSince = nil
        return true
    }

    public mutating func reset() { isOnCall = false; differingSince = nil }
}
