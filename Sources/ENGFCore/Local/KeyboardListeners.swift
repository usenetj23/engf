import CoreGraphics
import Foundation
import Security

public enum KeyboardListeners {
    static let keyEvents: CGEventMask = 1 << CGEventMask(CGEventType.keyDown.rawValue) | 1 << CGEventMask(CGEventType.keyUp.rawValue)
    static let maximumTaps = 256

    public static func processes() -> Set<Int32> {
        var count: UInt32 = 0
        guard CGGetEventTapList(0, nil, &count) == .success, count > 0 else { return [] }
        var taps = [CGEventTapInformation](repeating: CGEventTapInformation(), count: min(Int(count), maximumTaps))
        guard CGGetEventTapList(UInt32(taps.count), &taps, &count) == .success else { return [] }
        return listening(Array(taps.prefix(Int(count))))
    }

    static func listening(_ taps: [CGEventTapInformation]) -> Set<Int32> {
        Set(taps.filter { $0.enabled && $0.eventsOfInterest & keyEvents != 0 && $0.tappingProcess > 0 && $0.processBeingTapped != $0.tappingProcess }
            .map(\.tappingProcess))
    }

    public static func includes(pid: Int32?, path: String) -> Bool {
        let listeners = processes()
        guard !listeners.isEmpty else { return false }
        if let pid {
            if listeners.contains(pid) { return true }
            if let responsible = ResponsibleProcess.pid(for: pid), responsible != pid, listeners.contains(responsible),
               countsAsResponsible(runningSigning(pid: responsible)) { return true }
        }
        return listeners.contains { listener in
            if let pid, ResponsibleProcess.pid(for: listener) == pid { return true }
            guard let other = AppIdentityResolver.executablePath(pid: listener) else { return false }
            return isSameProgram(other, as: path)
        }
    }

    static func countsAsResponsible(_ signing: CodeSigning?) -> Bool {
        !(signing.map(TerminalApps.contains) ?? false)
    }

    static func runningSigning(pid: Int32) -> CodeSigning? {
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess, let code else { return nil }
        return CodeSignature.running(code)
    }

    static func isSameProgram(_ other: String, as path: String) -> Bool {
        guard path.hasPrefix("/"), other.hasPrefix("/") else { return false }
        if other == path { return true }
        guard let bundle = outermostBundle(of: path), outermostBundle(of: other) == bundle else { return false }
        return true
    }

    static func outermostBundle(of path: String) -> String? {
        path.range(of: ".app/").map { String(path[..<$0.lowerBound]) + ".app" }
    }
}
