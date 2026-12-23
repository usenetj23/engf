import ENGFRust
import Foundation

public enum TellingLaunch: String, Sendable, Codable, Hashable, CaseIterable {
    case passwordDialog, gatekeeperOff, remoteLoginOn, passwordTried

    public var tool: String {
        switch self {
        case .passwordDialog: "/usr/bin/osascript"
        case .gatekeeperOff: "/usr/sbin/spctl"
        case .remoteLoginOn: "/usr/sbin/systemsetup"
        case .passwordTried: "/usr/bin/dscl"
        }
    }

    public struct Matcher {
        public let launch: TellingLaunch
        private let code: UInt8
        private var state: UInt8 = 0

        public init?(path: UnsafeRawBufferPointer) {
            code = engf_telling_find(path.baseAddress?.assumingMemoryBound(to: UInt8.self), path.count)
            let all: [TellingLaunch] = [.passwordDialog, .gatekeeperOff, .remoteLoginOn, .passwordTried]
            guard all.indices.contains(Int(code)) else { return nil }
            launch = all[Int(code)]
        }

        public mutating func matches(_ argument: UnsafeRawBufferPointer) -> Bool {
            state = engf_telling_step(code, state, argument.baseAddress?.assumingMemoryBound(to: UInt8.self), argument.count)
            return state == 2
        }
    }
}

public struct TellingLaunchEvent: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var launch: TellingLaunch
    public var startedBy: String
    public var responsible: String?
    public var at: Date

    public init(id: UUID = UUID(), launch: TellingLaunch, startedBy: String, responsible: String? = nil, at: Date) {
        self.id = id; self.launch = launch; self.startedBy = startedBy; self.responsible = responsible; self.at = at
    }

    var isLaunchItem: Bool { program == "/usr/libexec/xpcproxy" || program == "/sbin/launchd" }

    public var program: String { responsible ?? startedBy }

    var isPlausible: Bool { [startedBy, responsible ?? ""].allSatisfy { $0.utf8.count <= CaptureProcess.maximumReportedLength } }
}

public final class TellingLaunchEngine: @unchecked Sendable {
    public static let reportInterval: TimeInterval = 60

    private let lock = NSLock()
    private let recent = RecentReports(interval: reportInterval)
    private var reports = ReportQueue<TellingLaunchEvent>()

    public init() {}

    public func drain() -> [TellingLaunchEvent] { lock.withLock { reports.drain() } }
    public var dropped: Int { lock.withLock { reports.dropped } }

    public func note(_ launch: TellingLaunch, startedBy: String, responsible: String?, at now: Date = Date()) {
        let starter = CaptureProcess.cut(startedBy), app = responsible.map(CaptureProcess.cut).flatMap { $0.isEmpty || $0 == starter ? nil : $0 }
        let event = TellingLaunchEvent(launch: launch, startedBy: starter, responsible: app, at: now)
        lock.withLock {
            if recent.isDue("\(launch.rawValue)|\(event.program)", at: now) { reports.append(event) }
        }
    }
}
