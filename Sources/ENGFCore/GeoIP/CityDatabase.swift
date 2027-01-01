import Foundation
import Synchronization

public enum CityDatabase {
    public enum Edition: String, Sendable {
        case city, country, asn
        public var fileName: String { "dbip-\(rawValue)-lite.mmdb" }
    }

    public static let fileName = Edition.city.fileName
    public static let host = "download.db-ip.com"

    public static let maximumUnpacked: UInt64 = 512 << 20

    public enum Failure: Error, Equatable, Sendable, LocalizedError {
        case notPublished
        case http(Int)
        case notCityLevel(String)

        public var errorDescription: String? {
            switch self {
            case .notPublished: tr("DB-IP has not published a database for this month or last month.")
            case .http(let code): tr("The download server answered with status \(code).")
            case .notCityLevel(let type): tr("The downloaded file is a \(type) database, not a city database.")
            }
        }
    }


    private static let utc: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .gmt
        return calendar
    }()

    private static func name(year: Int, month: Int) -> String {
        let digits = { (number: Int, width: Int) in String(repeating: "0", count: max(0, width - String(number).count)) + String(number) }
        return "\(digits(year, 4))-\(digits(month, 2))"
    }

    public static func month(of date: Date) -> String {
        let parts = utc.dateComponents([.year, .month], from: date)
        return name(year: parts.year ?? 1970, month: parts.month ?? 1)
    }

    public static func candidateMonths(now: Date) -> [String] {
        let parts = utc.dateComponents([.year, .month], from: now)
        let year = parts.year ?? 1970, month = parts.month ?? 1
        return [name(year: year, month: month), month == 1 ? name(year: year - 1, month: 12) : name(year: year, month: month - 1)]
    }

    public static func isUpdateDue(installedBuild buildDate: Date, now: Date) -> Bool {
        month(of: now) > month(of: buildDate)
    }

    public static func url(month: String, edition: Edition = .city) -> URL {
        var parts = URLComponents()
        parts.scheme = "https"
        parts.host = host
        parts.path = "/free/dbip-\(edition.rawValue)-lite-\(month).mmdb.gz"
        return parts.url ?? URL(fileURLWithPath: "/")
    }


    public static func download(into folder: URL, edition: Edition = .city, now: Date = Date(), onlyMonth: String? = nil,
                                progress: @escaping @Sendable (Double) -> Void = { _ in }) async throws -> (url: URL, month: String) {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let months = onlyMonth.map { [$0] } ?? candidateMonths(now: now)
        for month in months {
            let (archive, status) = try await fetch(url(month: month, edition: edition), progress: progress)
            defer { try? FileManager.default.removeItem(at: archive) }
            if status == 404 { continue }
            guard (200..<300).contains(status) else { throw Failure.http(status) }
            return (try install(archive: archive, into: folder, edition: edition), month)
        }
        throw Failure.notPublished
    }

    public static func install(archive: URL, into folder: URL, edition: Edition = .city, limit: UInt64 = maximumUnpacked) throws -> URL {
        let unpacked = folder.appendingPathComponent(".\(edition.fileName).\(UUID().uuidString).partial")
        defer { try? FileManager.default.removeItem(at: unpacked) }
        try Gunzip.decompress(archive, to: unpacked, limit: limit)
        let kind = try MMDBReader(url: unpacked).metadata.databaseType
        guard kind.localizedCaseInsensitiveContains(edition.rawValue) else { throw Failure.notCityLevel(kind) }
        let destination = folder.appendingPathComponent(edition.fileName)
        if FileManager.default.fileExists(atPath: destination.path) {
            _ = try FileManager.default.replaceItemAt(destination, withItemAt: unpacked)
        } else {
            try FileManager.default.moveItem(at: unpacked, to: destination)
        }
        return destination
    }

    static func fetch(_ url: URL, limit: Int64 = Int64(maximumUnpacked), progress: @escaping @Sendable (Double) -> Void) async throws -> (file: URL, status: Int) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 60
        configuration.timeoutIntervalForResource = 3600
        let session = URLSession(configuration: configuration)
        defer { session.finishTasksAndInvalidate() }
        let waiting = Waiting()
        let task = session.downloadTask(with: url) { location, response, error in
            waiting.end(Result { try kept(location, response, error) })
        }
        let watch = PercentWatch(task.progress, report: progress)
        let size = task.observe(\.countOfBytesReceived) { task, _ in if task.countOfBytesReceived > limit { task.cancel() } }
        defer { size.invalidate(); withExtendedLifetime(watch) {} }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                waiting.start(continuation)
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
    }

    private static func kept(_ location: URL?, _ response: URLResponse?, _ error: Error?) throws -> (file: URL, status: Int) {
        if let error { throw error }
        guard let location else { throw URLError(.cannotCreateFile) }
        let kept = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString).mmdb.gz")
        try FileManager.default.moveItem(at: location, to: kept)
        return (kept, (response as? HTTPURLResponse)?.statusCode ?? 0)
    }

    private final class Waiting: Sendable {
        typealias Fetched = (file: URL, status: Int)
        private struct State {
            var continuation: CheckedContinuation<Fetched, Error>?
            var outcome: Result<Fetched, Error>?
        }

        private let state = Mutex(State())

        func start(_ continuation: CheckedContinuation<Fetched, Error>) {
            let early = state.withLock { state in
                if state.outcome == nil { state.continuation = continuation }
                return state.outcome
            }
            if let early { continuation.resume(with: early) }
        }

        func end(_ outcome: Result<Fetched, Error>) {
            let waiting = state.withLock { state in
                defer { state.continuation = nil }
                if state.continuation == nil { state.outcome = outcome }
                return state.continuation
            }
            waiting?.resume(with: outcome)
        }
    }

    final class PercentWatch: Sendable {
        private struct Seen: @unchecked Sendable {
            var observation: NSKeyValueObservation?
            var percent = -1
        }

        private let report: @Sendable (Double) -> Void
        private let seen = Mutex(Seen())

        init(_ progress: Progress, report: @escaping @Sendable (Double) -> Void) {
            self.report = report
            let observation = progress.observe(\.fractionCompleted) { [weak self] progress, _ in self?.moved(progress) }
            seen.withLock { $0.observation = observation }
        }

        private func moved(_ progress: Progress) {
            guard progress.totalUnitCount > 0 else { return }
            let fraction = progress.fractionCompleted
            let percent = Int(fraction * 100)
            let isNew = seen.withLock { seen in
                defer { seen.percent = percent }
                return seen.percent != percent
            }
            if isNew { report(fraction) }
        }
    }
}
