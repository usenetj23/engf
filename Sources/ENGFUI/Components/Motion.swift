import SwiftUI

enum Motion {
    static let disclosure = Animation.easeInOut(duration: 0.18)

    static func animation(_ animation: Animation, reduceMotion: Bool) -> Animation? {
        reduceMotion ? nil : animation
    }
}
