import Foundation

public enum WidgetText {
    public static var title: String { tr("eNGF Status") }
    public static var summary: String { tr("Filter status, mode and traffic of eNGF.") }
    public static var open: String { tr("Open eNGF") }
    public static var notUpdatedFor: String { tr("Not updated for") }
    public static func inLockdown(_ mode: String) -> String { tr("\(mode), Lockdown") }
    public static var denied: String { tr("Denied, 24 h") }
    public static var locked: String { tr("Locked") }
    public static var lockdown: String { tr("Lockdown") }
    public static var lockdownIsOn: String { tr("Lockdown on, open eNGF") }
    public static var protection: String { tr("Protection") }
    public static var topApplications: String { tr("Top applications, 24 h") }
    public static var noTraffic: String { tr("No traffic yet") }
    public static var noFindings: String { tr("No critical findings") }
    public static var collecting: String { tr("Collecting data") }
}
