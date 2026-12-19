import Foundation

public struct ReportBenchmark: Sendable, Hashable {
    public struct Level: Sendable, Hashable {
        public var title: String
        public var percent: Int?
        public var passed: Int
        public var checked: Int
        public var unreadable: Int
    }

    public struct Failed: Sendable, Hashable {
        public var cis: String
        public var title: String
        public var level: Int
    }

    public var name: String
    public var checkedAt: Date
    public var levels: [Level]
    public var failed: [Failed]

    public static func build(_ report: MacBenchmarkReport) -> ReportBenchmark {
        let levels = MacBenchmarkLevel.allCases.map { level in
            let score = report.score(level)
            return Level(title: level.title, percent: score.percent, passed: score.passed, checked: score.checked, unreadable: score.unreadable)
        }
        let failed = report.checks.compactMap { check -> Failed? in
            guard report.state(of: check) == .fail, let reference = check.reference(for: report.benchmark) else { return nil }
            return Failed(cis: reference.cis, title: check.title, level: reference.level)
        }
        return ReportBenchmark(name: "\(report.benchmark.name) \(report.benchmark.version)", checkedAt: report.checkedAt, levels: levels,
                               failed: failed)
    }
}
