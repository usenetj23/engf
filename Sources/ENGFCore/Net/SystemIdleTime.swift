import Foundation
import IOKit

public enum SystemIdleTime {
    public static func seconds() -> TimeInterval? {
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOHIDSystem"))
        guard service != 0 else { return nil }
        defer { IOObjectRelease(service) }
        guard let property = IORegistryEntryCreateCFProperty(service, "HIDIdleTime" as CFString,
                                                             kCFAllocatorDefault, 0)?.takeRetainedValue() as? UInt64 else { return nil }
        return TimeInterval(property) / 1_000_000_000
    }
}
