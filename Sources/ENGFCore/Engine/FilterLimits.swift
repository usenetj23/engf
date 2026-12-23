import Foundation

public enum FilterLimits {

    public static let rules = 100_000
    public static let groups = 10_000
    public static let appGroups = 10_000
    public static let hostGroups = 10_000
    public static let portGroups = 10_000
    public static let schedules = 10_000
    public static let blocklists = 500
    public static let entriesPerGroup = 100_000
    public static let membersPerAppGroup = 100_000
    public static let bytePatterns = BytePattern.maximumInConfiguration


    public static let listBytes = 64 * 1024 * 1024
    public static let entriesParsedPerList = 1_000_000
    public static let entriesPerList = 20_000_000
    public static let entriesInAllLists = 40_000_000
    public static let updateBytes = 512 * 1_048_576


    public static let heldFlows = 2_000
    public static let inspectedFlows = 4_096
    public static let routeNotes = 512
    public static let closedFlows = 4_096
    public static let trackedFlows = 65_536
    public static let queriesPerFlow = 64
    public static let datagramPeers = 256
    public static let dnsInFlight = 512


    public static let alertQueue = 200
    public static let ipcBuffer = 5_000
    public static let sampleApps = 4_096
    public static let captureAccessQueue = 500
    public static let captureAccessDedup = 256
    public static let hiddenFlows = 5_000


    public static let evidenceFlows = 512
    public static let evidenceAge: TimeInterval = 120
    public static let evidenceBytes = 2 * 1024 * 1024
}
