import Foundation

public struct SystemNotice: Sendable, Codable, Hashable, Identifiable {
    public enum Kind: String, Sendable, Codable, Hashable, CaseIterable {
        case launchItem, remoteLogin, screenSharing, malware, gatekeeperOverride, signatureInvalid, permission, profile
    }

    public var id: UUID
    public var kind: Kind
    public var at: Date
    public var name: String
    public var path: String?
    public var signingID: String?
    public var teamID: String?
    public var addedBy: String?
    public var address: String?
    public var user: String?
    public var succeeded: Bool
    public var isManaged: Bool
    public var count: Int
    public var insertedLibraries: String?
    public var isEnvironmentUnreadable: Bool?

    public init(id: UUID = UUID(), kind: Kind, at: Date, name: String, path: String? = nil, signingID: String? = nil, teamID: String? = nil,
                addedBy: String? = nil, address: String? = nil, user: String? = nil, succeeded: Bool = true, isManaged: Bool = false,
                count: Int = 1, insertedLibraries: String? = nil, isEnvironmentUnreadable: Bool? = nil) {
        self.id = id; self.kind = kind; self.at = at; self.name = name; self.path = path; self.signingID = signingID
        self.teamID = teamID; self.addedBy = addedBy; self.address = address; self.user = user
        self.succeeded = succeeded; self.isManaged = isManaged; self.count = count; self.insertedLibraries = insertedLibraries
        self.isEnvironmentUnreadable = isEnvironmentUnreadable
    }

    var reported: SystemNotice {
        var copy = self
        copy.name = CaptureProcess.cut(name)
        copy.path = path.map(CaptureProcess.cut)
        copy.signingID = signingID.map(CaptureProcess.cut)
        copy.teamID = teamID.map(CaptureProcess.cut)
        copy.addedBy = addedBy.map(CaptureProcess.cut)
        copy.address = address.map(CaptureProcess.cut)
        copy.user = user.map(CaptureProcess.cut)
        copy.insertedLibraries = insertedLibraries.map(CaptureProcess.cut)
        return copy
    }

    var isPlausible: Bool {
        let texts = [name, path, signingID, teamID, addedBy, address, user, insertedLibraries].compactMap(\.self)
        return count > 0 && texts.allSatisfy { $0.utf8.count <= CaptureProcess.maximumReportedLength }
    }

    func repeats(_ other: SystemNotice) -> Bool {
        kind == other.kind && name == other.name && path == other.path && address == other.address && succeeded == other.succeeded
            && (succeeded ? user == other.user : true)
    }
}

public final class SystemNoticeQueue: @unchecked Sendable {
    private let lock = NSLock()
    private var waiting = ReportQueue<SystemNotice>()

    public init() {}

    public func add(_ notice: SystemNotice) {
        let notice = notice.reported
        lock.withLock {
            if !waiting.amend(where: notice.repeats, { $0.count += 1; $0.at = notice.at }) { waiting.append(notice) }
        }
    }

    public func drain() -> [SystemNotice] { lock.withLock { waiting.drain() } }
    public var dropped: Int { lock.withLock { waiting.dropped } }
}

public enum WatchedPermission: String, Sendable, CaseIterable {
    case fullDiskAccess = "kTCCServiceSystemPolicyAllFiles"
    case accessibility = "kTCCServiceAccessibility"
    case screenRecording = "kTCCServiceScreenCapture"
    case inputMonitoring = "kTCCServiceListenEvent"

    public var title: String {
        switch self {
        case .fullDiskAccess: stored("Full Disk Access")
        case .accessibility: stored("Accessibility")
        case .screenRecording: stored("Screen Recording")
        case .inputMonitoring: stored("Input Monitoring")
        }
    }
}

public struct EndpointReports: Sendable, Codable, Hashable {
    public var fileChanges: [FileProtectionEvent]
    public var notices: [SystemNotice]
    public var secretReads: [SecretReadEvent]
    public var canaryChanges: [CanaryEvent]
    public var autostartChanges: [AutostartEvent]
    public var launchDenials: [LaunchDenial]
    public var launchQuestions: [LaunchQuestion]
    public var tellingLaunches: [TellingLaunchEvent]
    public var encryptions: [EncryptionEvent]

    public init(fileChanges: [FileProtectionEvent] = [], notices: [SystemNotice] = [], secretReads: [SecretReadEvent] = [],
                canaryChanges: [CanaryEvent] = [], autostartChanges: [AutostartEvent] = [], launchDenials: [LaunchDenial] = [],
                launchQuestions: [LaunchQuestion] = [], tellingLaunches: [TellingLaunchEvent] = [],
                encryptions: [EncryptionEvent] = []) {
        self.fileChanges = fileChanges; self.notices = notices; self.secretReads = secretReads; self.canaryChanges = canaryChanges
        self.autostartChanges = autostartChanges; self.launchDenials = launchDenials; self.launchQuestions = launchQuestions
        self.tellingLaunches = tellingLaunches; self.encryptions = encryptions
    }

    enum CodingKeys: String, CodingKey { case fileChanges, notices, secretReads, canaryChanges, autostartChanges, launchDenials, launchQuestions, tellingLaunches, encryptions }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        fileChanges = try c.decode([FileProtectionEvent].self, forKey: .fileChanges)
        notices = try c.decode([SystemNotice].self, forKey: .notices)
        secretReads = try c.decode([SecretReadEvent].self, forKey: .secretReads)
        canaryChanges = try c.decodeIfPresent([CanaryEvent].self, forKey: .canaryChanges) ?? []
        autostartChanges = try c.decodeIfPresent([AutostartEvent].self, forKey: .autostartChanges) ?? []
        launchDenials = try c.decodeIfPresent([LaunchDenial].self, forKey: .launchDenials) ?? []
        launchQuestions = try c.decodeIfPresent([LaunchQuestion].self, forKey: .launchQuestions) ?? []
        tellingLaunches = try c.decodeIfPresent([TellingLaunchEvent].self, forKey: .tellingLaunches) ?? []
        encryptions = try c.decodeIfPresent([EncryptionEvent].self, forKey: .encryptions) ?? []
    }

    public var isEmpty: Bool { fileChanges.isEmpty && notices.isEmpty && secretReads.isEmpty && canaryChanges.isEmpty && autostartChanges.isEmpty && launchDenials.isEmpty && launchQuestions.isEmpty
        && tellingLaunches.isEmpty && encryptions.isEmpty }
    var count: Int { fileChanges.count + notices.count + secretReads.count + canaryChanges.count + autostartChanges.count + launchDenials.count + launchQuestions.count
        + tellingLaunches.count + encryptions.count }

    var kinds: [EndpointReports] {
        [EndpointReports(fileChanges: fileChanges), EndpointReports(notices: notices), EndpointReports(secretReads: secretReads),
         EndpointReports(canaryChanges: canaryChanges), EndpointReports(autostartChanges: autostartChanges), EndpointReports(launchDenials: launchDenials),
         EndpointReports(launchQuestions: launchQuestions), EndpointReports(tellingLaunches: tellingLaunches), EndpointReports(encryptions: encryptions)]
            .filter { !$0.isEmpty }
    }

    var halves: [EndpointReports] {
        func split<Report>(_ list: [Report]) -> ([Report], [Report]) { (Array(list[..<(list.count / 2)]), Array(list[(list.count / 2)...])) }
        let changes = split(fileChanges), notices = split(notices), reads = split(secretReads), canaries = split(canaryChanges)
        let starts = split(autostartChanges), launches = split(launchDenials), asked = split(launchQuestions)
        let telling = split(tellingLaunches), encrypted = split(encryptions)
        return [EndpointReports(fileChanges: changes.0, notices: notices.0, secretReads: reads.0, canaryChanges: canaries.0, autostartChanges: starts.0,
                                launchDenials: launches.0, launchQuestions: asked.0, tellingLaunches: telling.0, encryptions: encrypted.0),
                EndpointReports(fileChanges: changes.1, notices: notices.1, secretReads: reads.1, canaryChanges: canaries.1, autostartChanges: starts.1,
                                launchDenials: launches.1, launchQuestions: asked.1, tellingLaunches: telling.1, encryptions: encrypted.1)]
    }

    var isPlausible: Bool {
        fileChanges.count <= FilterLimits.captureAccessQueue && notices.count <= FilterLimits.captureAccessQueue
            && notices.allSatisfy(\.isPlausible) && secretReads.count <= FilterLimits.captureAccessQueue
            && secretReads.allSatisfy { EndpointIPC.isPlausible($0.process) && [$0.path, $0.subject, $0.place ?? "/", $0.startedBy ?? "/"].allSatisfy { !$0.isEmpty && $0.utf8.count <= EndpointIPC.maximumPathLength } }
            && fileChanges.allSatisfy { EndpointIPC.isPlausible($0.process) && !$0.path.isEmpty && $0.path.utf8.count <= EndpointIPC.maximumPathLength }
            && canaryChanges.count <= FilterLimits.captureAccessQueue && canaryChanges.allSatisfy(\.isPlausible)
            && autostartChanges.count <= FilterLimits.captureAccessQueue && autostartChanges.allSatisfy(\.isPlausible)
            && launchDenials.count <= FilterLimits.captureAccessQueue && launchDenials.allSatisfy(\.isPlausible)
            && launchQuestions.count <= FilterLimits.captureAccessQueue && launchQuestions.allSatisfy(\.isPlausible)
            && tellingLaunches.count <= FilterLimits.captureAccessQueue && tellingLaunches.allSatisfy(\.isPlausible)
            && encryptions.count <= FilterLimits.captureAccessQueue && encryptions.allSatisfy(\.isPlausible)
    }
}
