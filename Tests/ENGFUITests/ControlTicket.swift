@testable import ENGFCore
@testable import ENGFUI
import Foundation

extension AppModel {
    func freshTicket() throws -> UInt64 {
        isScreenAvailable = { true }
        controlDesk = ControlDesk()
        return try controlDesk.open(for: [], controlNow(nil)).get()
    }
}

extension ControlDesk {
    func secondsLeft(at time: TimeInterval, for programs: [String]) -> Int {
        obstacle(for: programs, .init(time: time, isScreenThere: true)).flatMap { $0.message.split(separator: " ").compactMap { Int($0) }.first } ?? 0
    }
}
