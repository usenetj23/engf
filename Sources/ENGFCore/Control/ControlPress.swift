import ENGFRust
import Foundation

public final class ControlPress {
    public struct Event: Equatable {
        public enum Kind: UInt8 { case down, up, space, tab, focus, other }
        public var kind: Kind
        public var time: TimeInterval
        public var isHardware: Bool
        public var isOnButton: Bool

        public init(kind: Kind, time: TimeInterval, isHardware: Bool, isOnButton: Bool) {
            self.kind = kind; self.time = time; self.isHardware = isHardware; self.isOnButton = isOnButton
        }

        fileprivate var plain: EngfPressEvent { EngfPressEvent(time: time, kind: kind.rawValue, is_hardware: isHardware, is_on_button: isOnButton) }
    }

    public enum Verdict: UInt8 { case byHand, other, used, synthetic, offButton, tooEarly, noMouseDown, focusNotByTab }

    private let press = engf_press_new()

    public init() {}
    deinit { engf_press_free(press) }

    public func note(_ event: Event) { engf_press_note(press, event.plain) }

    public func judge(_ event: Event?, armedAt: TimeInterval) -> Verdict {
        let event = event ?? Event(kind: .other, time: 0, isHardware: false, isOnButton: false)
        return Verdict(rawValue: engf_press_judge(press, event.plain, armedAt)) ?? .other
    }
}
